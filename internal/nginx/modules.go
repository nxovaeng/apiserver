package nginx

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"xray-panel-server/internal/models"
)

// Nginx module capability detection for the front-mode precheck.
//
// `nginx -V` configure arguments do not list every compiled module:
// ngx_http_grpc_module is built in by default whenever
// --with-http_v2_module is present, and only an explicit
// --without-http_grpc_module removes it (Debian/Ubuntu ship it
// statically inside nginx-core; there is no separate grpc package).
// Judging by substring presence of "http_grpc_module" therefore
// false-blocks stock distro nginx in http mode. Detection here is
// capability-based instead:
//
//   - configure arguments are tokenised (quoted values such as
//     --with-cc-opt='...' stay one token, so substrings inside them
//     cannot fake or hide a flag) and matched exactly, including the
//     =dynamic forms;
//   - http target: http_v2 present and grpc not explicitly disabled
//     means grpc_pass is available, confirmed when possible by an
//     isolated `nginx -t` probe of a throwaway config using
//     grpc_pass (never the live config);
//   - stream target: ssl_preread must be compiled, and when stream
//     is a dynamic module (--with-stream=dynamic, the Debian/Ubuntu
//     shape) it only takes effect via load_module, so the main
//     config include chain (including modules-enabled/*.conf) is
//     scanned for it. A compiled-but-not-loaded stream module is
//     reported as such, not as "module not compiled".

const httpModuleGuidance = "Debian/Ubuntu 请 apt install nginx（官方包中 grpc 随 http_v2 静态编入、无单独的 grpc 包）；" +
	"自编译需带 --with-http_v2_module 且不要加 --without-http_grpc_module"

const streamLoadGuidance = "Debian/Ubuntu 请 apt install libnginx-mod-stream，并确认 /etc/nginx/modules-enabled/ 下 " +
	"stream 模块已启用、主 nginx.conf 顶层 include 了 modules-enabled/*.conf" +
	"（或手动在主配置顶层加 load_module /usr/lib/nginx/modules/ngx_stream_module.so;）"

const streamModuleGuidance = "Debian/Ubuntu 请 apt install nginx libnginx-mod-stream 并确认 modules-enabled 已启用；" +
	"自编译需带 --with-stream --with-stream_ssl_preread_module"

// moduleState is one module's configure-argument state.
type moduleState int

const (
	moduleAbsent moduleState = iota
	moduleStatic
	moduleDynamic
	moduleDisabled // explicit --without-*
)

// NginxModules is the parsed module capability of an `nginx -V`
// output. HTTPGRPC already accounts for the implicit build-in:
// it is true when grpc is explicit or implied by http_v2, and false
// when explicitly disabled or when http_v2 is absent/disabled
// without an explicit grpc flag.
type NginxModules struct {
	HTTPV2          bool
	HTTPV2Dynamic   bool
	HTTPV2Disabled  bool
	HTTPGRPC        bool
	HTTPGRPCDynamic bool
	// HTTPGRPCExplicit distinguishes an explicit
	// --with-http_grpc_module from the http_v2-implied build-in.
	HTTPGRPCExplicit         bool
	HTTPGRPCDisabled         bool
	Stream                   bool
	StreamDynamic            bool
	StreamSSLPreread         bool
	StreamSSLPrereadDynamic  bool
	StreamSSLPrereadDisabled bool
}

// ParseNginxModules parses `nginx -V` output into module capability.
func ParseNginxModules(version string) NginxModules {
	tokens := parseConfigureTokens(version)
	v2 := flagState(tokens, "--with-http_v2_module", "--without-http_v2_module")
	grpc := flagState(tokens, "--with-http_grpc_module", "--without-http_grpc_module")
	stream := flagState(tokens, "--with-stream", "--without-stream")
	preread := flagState(tokens, "--with-stream_ssl_preread_module", "--without-stream_ssl_preread_module")

	m := NginxModules{
		HTTPV2:                   v2 == moduleStatic || v2 == moduleDynamic,
		HTTPV2Dynamic:            v2 == moduleDynamic,
		HTTPV2Disabled:           v2 == moduleDisabled,
		HTTPGRPCExplicit:         grpc == moduleStatic || grpc == moduleDynamic,
		HTTPGRPCDisabled:         grpc == moduleDisabled,
		Stream:                   stream == moduleStatic || stream == moduleDynamic,
		StreamDynamic:            stream == moduleDynamic,
		StreamSSLPreread:         preread == moduleStatic || preread == moduleDynamic,
		StreamSSLPrereadDynamic:  preread == moduleDynamic,
		StreamSSLPrereadDisabled: preread == moduleDisabled,
	}
	switch {
	case grpc == moduleStatic || grpc == moduleDynamic:
		m.HTTPGRPC = true
		m.HTTPGRPCDynamic = grpc == moduleDynamic
	case grpc == moduleDisabled:
		m.HTTPGRPC = false
	case m.HTTPV2:
		// ngx_http_grpc_module is built in by default with http_v2;
		// configure arguments do not list it separately.
		m.HTTPGRPC = true
		m.HTTPGRPCDynamic = m.HTTPV2Dynamic
	}
	if m.StreamSSLPreread && stream == moduleAbsent {
		// --with-stream_ssl_preread_module implies the stream module
		// itself is compiled in.
		m.Stream = true
	}
	return m
}

// flagState returns the state of one configure flag pair. Tokens are
// matched exactly (or with the =dynamic suffix) so a flag name
// embedded in another argument's value never counts. When a flag is
// repeated, the last occurrence wins, as in configure itself.
func flagState(tokens []string, withFlag, withoutFlag string) moduleState {
	state := moduleAbsent
	for _, tok := range tokens {
		switch tok {
		case withFlag:
			state = moduleStatic
		case withFlag + "=dynamic":
			state = moduleDynamic
		case withoutFlag:
			state = moduleDisabled
		}
	}
	return state
}

// parseConfigureTokens extracts and tokenises the configure
// arguments from `nginx -V` output. Quoted values (single or double
// quotes, e.g. --with-cc-opt='-g -O2 ...') stay a single token.
func parseConfigureTokens(version string) []string {
	s := version
	if idx := strings.Index(s, "configure arguments:"); idx >= 0 {
		s = s[idx+len("configure arguments:"):]
	}
	var tokens []string
	var cur strings.Builder
	inToken := false
	var quote byte
	flush := func() {
		if inToken {
			tokens = append(tokens, cur.String())
			cur.Reset()
			inToken = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else {
				cur.WriteByte(c)
			}
		case c == '\'' || c == '"':
			quote = c
			inToken = true
		case c == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
			inToken = true
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			flush()
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	flush()
	return tokens
}

// FrontModeModuleCheck is the nginx_module precheck verdict for one
// front-mode target. Status is "ok", "warning" or "error" (the
// precheck check vocabulary); only "error" blocks a switch.
type FrontModeModuleCheck struct {
	Status  string
	Message string
	Details []string
}

// CheckFrontModeModules judges whether this nginx can serve the
// target front mode, from its `nginx -V` output plus (for http) an
// isolated grpc_pass probe and (for a dynamic stream module) the
// main config's load_module chain.
func (g *ConfigGenerator) CheckFrontModeModules(target models.FrontMode, version string) FrontModeModuleCheck {
	mods := ParseNginxModules(version)
	if target == models.FrontModeHTTP {
		return g.checkHTTPModules(mods)
	}
	return g.checkStreamModules(mods)
}

func (g *ConfigGenerator) checkHTTPModules(mods NginxModules) FrontModeModuleCheck {
	if !mods.HTTPV2 {
		reason := "configure 参数无 --with-http_v2_module"
		if mods.HTTPV2Disabled {
			reason = "http_v2 被 --without-http_v2_module 显式禁用"
		}
		return FrontModeModuleCheck{
			Status:  "error",
			Message: "nginx 缺少 http 模式必需模块 http_v2_module（http2 on 需要，grpc 随 http_v2 编入、无 v2 时 grpc_pass 亦不可用）",
			Details: []string{reason, httpModuleGuidance},
		}
	}
	if mods.HTTPGRPCDisabled || !mods.HTTPGRPC {
		return FrontModeModuleCheck{
			Status:  "error",
			Message: "nginx 缺少 http 模式必需模块 http_grpc_module（xhttp/grpc 的 grpc_pass 需要）",
			Details: []string{
				"grpc 被 --without-http_grpc_module 显式禁用（有 http_v2 时 grpc 本应默认静态编入）",
				httpModuleGuidance,
			},
		}
	}

	var details []string
	if mods.HTTPGRPCExplicit {
		details = append(details, "configure 显式带 --with-http_grpc_module")
	} else {
		details = append(details, "grpc 随 --with-http_v2_module 默认静态编入（configure 参数不单独列出 http_grpc_module，属正常）")
	}
	if mods.HTTPV2Dynamic || mods.HTTPGRPCDynamic {
		details = append(details, "http_v2/grpc 为动态模块，需在主配置顶层 load_module 加载后才生效")
	}

	probe := g.probeGRPCPass()
	switch probe.state {
	case probeMissing:
		details = append(details, probe.detail)
		if mods.HTTPV2Dynamic || mods.HTTPGRPCDynamic {
			details = append(details, "动态模块未加载也会报 unknown directive：确认主配置顶层 load_module 了 ngx_http_v2_module/ngx_http_grpc_module（Debian/Ubuntu 经 modules-enabled/*.conf）")
		}
		return FrontModeModuleCheck{
			Status:  "error",
			Message: "nginx 实际缺少 http 模式必需模块（隔离探测报 unknown directive \"" + probe.directive + "\"）",
			Details: append(details, httpModuleGuidance),
		}
	case probeInconclusive:
		// Not evidence of a missing module: the staged nginx -t of
		// the candidate file set remains the final arbiter.
		return FrontModeModuleCheck{
			Status:  "warning",
			Message: "nginx 带 http_v2 + grpc（按 configure 参数判定），但 grpc_pass 隔离探测未得出结论，以切换前暂存 nginx -t 为最终裁决",
			Details: append(details, probe.detail),
		}
	case probeSkipped:
		details = append(details, "grpc_pass 隔离探测跳过: "+probe.detail)
	default: // probeAvailable
		details = append(details, "grpc_pass 隔离探测通过（临时配置 nginx -t，未碰现网配置）")
	}
	return FrontModeModuleCheck{
		Status:  "ok",
		Message: "nginx 带 http_v2 + grpc 模块（grpc_pass 可用）",
		Details: details,
	}
}

func (g *ConfigGenerator) checkStreamModules(mods NginxModules) FrontModeModuleCheck {
	if !mods.StreamSSLPreread {
		reason := "configure 参数无 --with-stream_ssl_preread_module"
		if mods.StreamSSLPrereadDisabled {
			reason = "ssl_preread 被 --without-stream_ssl_preread_module 显式禁用"
		}
		return FrontModeModuleCheck{
			Status:  "error",
			Message: "nginx 缺少 stream_ssl_preread_module（stream SNI 分流需要）",
			Details: []string{reason, streamModuleGuidance},
		}
	}

	// A dynamic stream (or ssl_preread) module is compiled but inert
	// until load_module pulls it in; Debian/Ubuntu do that from
	// /etc/nginx/modules-enabled/*.conf included at the top of
	// nginx.conf. Static builds need nothing.
	var required []string
	if mods.StreamDynamic {
		required = append(required, "ngx_stream_module")
	}
	if mods.StreamSSLPrereadDynamic {
		required = append(required, "ngx_stream_ssl_preread_module")
	}
	if len(required) == 0 {
		return FrontModeModuleCheck{
			Status:  "ok",
			Message: "nginx 带 stream + ssl_preread 模块（静态编入）",
			Details: []string{"configure 带 --with-stream 与 --with-stream_ssl_preread_module"},
		}
	}

	scan := g.scanLoadModules()
	var details []string
	var notLoaded []string
	for _, module := range required {
		if ref, found := scan.find(module); found {
			details = append(details, fmt.Sprintf("动态模块 %s 已由 %s 中的 load_module 加载", module, ref.file))
		} else {
			notLoaded = append(notLoaded, module)
		}
	}
	if len(notLoaded) > 0 {
		details = append(details,
			"主配置 "+g.MainConfig()+" 的 include 链（含 modules-enabled/*.conf）中未检测到 load_module "+
				strings.Join(notLoaded, "、")+"；模块已编译（--with-stream=dynamic，ssl_preread 在动态 stream 模块内），只是未加载",
			streamLoadGuidance)
		if scan.mainErr != nil {
			details = append(details, "主配置读取/解析失败，load_module 检测可能不完整: "+scan.mainErr.Error())
		}
		return FrontModeModuleCheck{
			Status:  "error",
			Message: "nginx 动态 stream 模块已编译但未 load_module 加载，stream SNI 分流不会生效",
			Details: details,
		}
	}
	return FrontModeModuleCheck{
		Status:  "ok",
		Message: "nginx 带动态 stream + ssl_preread 模块且已 load_module 加载",
		Details: details,
	}
}

// --- load_module include-chain scan ---------------------------------------

type loadModuleRef struct {
	arg  string // load_module argument as written
	file string // config file containing the directive
}

type loadModuleScan struct {
	refs    []loadModuleRef
	mainErr error
}

// find returns the load_module reference for a module base name such
// as "ngx_stream_module" (argument may be a relative or absolute
// path, with or without the .so suffix).
func (s loadModuleScan) find(module string) (loadModuleRef, bool) {
	for _, ref := range s.refs {
		base := filepath.Base(ref.arg)
		base = strings.TrimSuffix(base, ".so")
		if base == module {
			return ref, true
		}
	}
	return loadModuleRef{}, false
}

// scanLoadModules walks the main config's top-level include chain
// (the only context where load_module is valid), following globs
// such as Debian/Ubuntu's /etc/nginx/modules-enabled/*.conf.
func (g *ConfigGenerator) scanLoadModules() loadModuleScan {
	scan := loadModuleScan{}
	main := g.MainConfig()
	mainDir := filepath.Dir(main)
	visited := map[string]bool{}
	var walk func(path string, depth int) error
	walk = func(path string, depth int) error {
		if depth > 16 {
			return nil
		}
		key := path
		if resolved, err := filepath.EvalSymlinks(path); err == nil {
			key = resolved
		}
		if visited[key] {
			return nil
		}
		visited[key] = true
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		nodes, err := parseNginxConfig(string(raw))
		if err != nil {
			return err
		}
		for _, node := range nodes {
			if node.block || len(node.args) == 0 {
				continue
			}
			switch node.name {
			case "load_module":
				scan.refs = append(scan.refs, loadModuleRef{arg: node.args[0], file: path})
			case "include":
				for _, included := range resolveIncludeGlob(node.args[0], mainDir, filepath.Dir(path)) {
					// A broken/unreadable included file is for the
					// staged nginx -t to report; it must not hide
					// load_module lines in sibling files.
					_ = walk(included, depth+1)
				}
			}
		}
		return nil
	}
	scan.mainErr = walk(main, 0)
	return scan
}

// resolveIncludeGlob expands an include argument. Relative paths are
// tried against the main config directory (nginx resolves them
// against its prefix; the main config dir is the closest known
// anchor, matching equivalentStreamInclude) and against the
// including file's directory.
func resolveIncludeGlob(arg, mainDir, fileDir string) []string {
	if arg == "" || strings.Contains(arg, "$") {
		return nil
	}
	var patterns []string
	if filepath.IsAbs(arg) {
		patterns = []string{arg}
	} else {
		patterns = []string{filepath.Join(mainDir, arg)}
		if fileDir != mainDir {
			patterns = append(patterns, filepath.Join(fileDir, arg))
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		sort.Strings(matches)
		for _, match := range matches {
			if info, err := os.Stat(match); err != nil || info.IsDir() {
				continue
			}
			if !seen[match] {
				seen[match] = true
				out = append(out, match)
			}
		}
	}
	return out
}

// --- isolated grpc_pass probe ----------------------------------------------

type probeState int

const (
	probeAvailable probeState = iota
	probeMissing
	probeInconclusive
	probeSkipped
)

type grpcProbeResult struct {
	state     probeState
	directive string // unknown directive name when probeMissing
	detail    string
}

// probeGRPCPass runs `nginx -t` against a throwaway config in a temp
// directory that uses http2 + grpc_pass, without touching the live
// configuration. It follows the same skip rules as the staged
// file-set validation (test_cmd disabled, non-system config dir, or
// no nginx command): then capability rests on the configure
// arguments alone. Only an explicit unknown-directive report counts
// as a missing module; any other failure is inconclusive.
func (g *ConfigGenerator) probeGRPCPass() grpcProbeResult {
	if reason := g.fileSetValidationSkipReason(); reason != "" {
		return grpcProbeResult{state: probeSkipped, detail: reason}
	}
	parts := strings.Fields(strings.TrimSpace(g.testCmd))
	if len(parts) == 0 {
		return grpcProbeResult{state: probeSkipped, detail: "test_cmd 已禁用"}
	}
	binary := parts[0]
	if _, err := exec.LookPath(binary); err != nil {
		return grpcProbeResult{state: probeSkipped, detail: "未找到 " + binary + " 命令"}
	}

	staging, err := os.MkdirTemp("", "xray-panel-nginx-probe-*")
	if err != nil {
		return grpcProbeResult{state: probeInconclusive, detail: "创建探测临时目录失败: " + err.Error()}
	}
	defer os.RemoveAll(staging)

	// Dynamic http modules only answer the probe when loaded the
	// same way the live config loads them.
	var loadLines strings.Builder
	seenLoad := map[string]bool{}
	for _, ref := range g.scanLoadModules().refs {
		base := strings.TrimSuffix(filepath.Base(ref.arg), ".so")
		if base != "ngx_http_v2_module" && base != "ngx_http_grpc_module" {
			continue
		}
		arg := g.resolveLoadModuleArg(ref.arg)
		if seenLoad[arg] {
			continue
		}
		seenLoad[arg] = true
		loadLines.WriteString("load_module " + arg + ";\n")
	}

	probeConf := loadLines.String() + `events {}
http {
    access_log off;
    server {
        listen 127.0.0.1:18080;
        location / {
            grpc_pass grpc://127.0.0.1:9;
        }
    }
}
`
	probePath := filepath.Join(staging, "nginx.conf")
	if err := os.WriteFile(probePath, []byte(probeConf), 0644); err != nil {
		return grpcProbeResult{state: probeInconclusive, detail: "写入探测配置失败: " + err.Error()}
	}

	args := append([]string{}, parts[1:]...)
	hasT, hasC, hasG, hasP := false, false, false, false
	for i, arg := range args {
		switch arg {
		case "-t":
			hasT = true
		case "-c":
			hasC = true
			if i+1 < len(args) {
				args[i+1] = probePath
			}
		case "-g":
			hasG = true
			if i+1 < len(args) {
				args[i+1] = "pid " + filepath.Join(staging, "nginx.pid") +
					"; error_log " + filepath.Join(staging, "error.log") + ";"
			}
		case "-p":
			hasP = true
			if i+1 < len(args) {
				args[i+1] = staging
			}
		}
	}
	if !hasT {
		args = append([]string{"-t"}, args...)
	}
	if !hasC {
		args = append(args, "-c", probePath)
	}
	if !hasP {
		args = append(args, "-p", staging)
	}
	if !hasG {
		args = append(args, "-g", "pid "+filepath.Join(staging, "nginx.pid")+
			"; error_log "+filepath.Join(staging, "error.log")+";")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
	if err == nil {
		return grpcProbeResult{state: probeAvailable}
	}
	output := strings.TrimSpace(string(out))
	if strings.Contains(output, `unknown directive "grpc_pass"`) {
		return grpcProbeResult{
			state:     probeMissing,
			directive: "grpc_pass",
			detail:    "隔离探测（临时配置 nginx -t）报 unknown directive \"grpc_pass\"",
		}
	}
	if output == "" {
		output = err.Error()
	}
	return grpcProbeResult{
		state:  probeInconclusive,
		detail: "隔离探测失败但非 unknown directive，不判为缺模块: " + output,
	}
}

// resolveLoadModuleArg turns a relative load_module argument into an
// existing absolute path when one can be found (the probe runs with
// a temp prefix, so the live relative resolution would break).
// Unresolvable arguments are returned as written; a load failure in
// the probe is inconclusive, never a missing-module verdict.
func (g *ConfigGenerator) resolveLoadModuleArg(arg string) string {
	if filepath.IsAbs(arg) {
		return arg
	}
	candidates := []string{
		filepath.Join(filepath.Dir(g.MainConfig()), arg),
		filepath.Join("/usr/lib/nginx/modules", filepath.Base(arg)),
		filepath.Join("/usr/lib64/nginx/modules", filepath.Base(arg)),
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return arg
}
