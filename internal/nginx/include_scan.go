package nginx

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"xray-panel-server/internal/models"
)

// Recursive include scanning for 443 conflict detection.
//
// The main nginx.conf rarely holds the conflicting server itself:
// Debian/Ubuntu put sites in http { include /etc/nginx/sites-enabled/*; }
// and conf.d/*.conf, stream servers in stream.d/*.conf. Reporting
// those includes as "未扫描" left the operator guessing, so the scan
// now expands includes recursively (absolute globs, relative paths,
// symlink dedupe + cycle guard) and reports the exact file:line of
// any listen 443. Only genuinely undecidable forms keep a warning:
// variable includes, unreadable/unparseable files, variable or
// service-name listen ports. Managed files are excluded — the plan
// replaces them, their 443 listener is the expected shape.

// scannedServer is one server block found by the recursive scan.
type scannedServer struct {
	context string // "http" | "stream" | "mail" | "top"
	info    httpServerInfo
	// listenLines parallels info.listen with source line numbers.
	listenLines []int
}

type includeScanResult struct {
	servers            []scannedServer
	warnings           []string
	streamIncludeFound bool
}

type includeScanner struct {
	g       *ConfigGenerator
	visited map[string]bool
	result  includeScanResult
}

// scanMainConfigIncludes parses the main config and recursively
// expands every include reachable from it.
func (g *ConfigGenerator) scanMainConfigIncludes() includeScanResult {
	sc := &includeScanner{g: g, visited: map[string]bool{}}
	main := g.MainConfig()
	raw, err := os.ReadFile(main)
	if err != nil {
		sc.result.warnings = append(sc.result.warnings,
			fmt.Sprintf("主配置 %s 不存在或不可读，未能扫描 443 监听: %v", main, err))
		return sc.result
	}
	nodes, err := parseNginxConfig(string(raw))
	if err != nil {
		sc.result.warnings = append(sc.result.warnings,
			fmt.Sprintf("主配置 %s 解析失败，未能扫描 443 监听: %v", main, err))
		return sc.result
	}
	if resolved, err := filepath.EvalSymlinks(main); err == nil {
		sc.visited["top|"+resolved] = true
	} else {
		sc.visited["top|"+filepath.Clean(main)] = true
	}
	sc.walk(nodes, "top", main, 0)
	return sc.result
}

// walk processes nodes in a context: "top", "http", "stream", "mail",
// or "server:<parent>" inside a server block.
func (sc *includeScanner) walk(nodes []*nginxNode, context, file string, depth int) {
	for _, node := range nodes {
		switch {
		case node.block && (node.name == "http" || node.name == "stream" || node.name == "mail"):
			sc.walk(node.children, node.name, file, depth)
		case node.block && node.name == "server":
			parent := context
			if strings.HasPrefix(context, "server:") {
				parent = strings.TrimPrefix(context, "server:")
			}
			info := serverInfoFromNode(node, file, !sc.g.isManagedFile(file))
			srv := scannedServer{context: parent, info: info}
			for _, child := range node.children {
				if !child.block && child.name == "listen" {
					srv.listenLines = append(srv.listenLines, child.line)
				}
			}
			sc.result.servers = append(sc.result.servers, srv)
			// Includes inside a server can carry listen? No — listen
			// is only valid directly in server, but an included
			// fragment may hold it, so keep walking in server ctx.
			sc.walk(node.children, "server:"+parent, file, depth)
		case node.block:
			// location/upstream/events/map/...: keep context so an
			// include nested inside still resolves; listen only
			// counts in server context (handled below via servers).
			sc.walk(node.children, context, file, depth)
		case node.name == "include" && len(node.args) > 0:
			sc.expandInclude(node, context, file, depth)
		case node.name == "listen" && context == "top":
			sc.result.warnings = append(sc.result.warnings,
				fmt.Sprintf("%s:%d 顶层 listen 指令不在 http/stream 块内，无法判断是否占用 443", file, node.line))
		}
	}
}

func (sc *includeScanner) expandInclude(node *nginxNode, context, file string, depth int) {
	arg := node.args[0]
	if knownParamIncludes[filepath.Base(arg)] {
		return // mime.types & friends never carry server blocks
	}
	if strings.Contains(arg, "$") {
		sc.result.warnings = append(sc.result.warnings,
			fmt.Sprintf("%s:%d %s 块 include %s 含变量，无法展开扫描，其中若有 listen 443 会与前置模式冲突（应用时以 nginx -t 兜底校验）",
				file, node.line, contextLabel(context), arg))
		return
	}
	equivalent := sc.g.equivalentStreamInclude(arg)
	if equivalent {
		if context == "stream" {
			sc.result.streamIncludeFound = true
		} else {
			sc.result.warnings = append(sc.result.warnings,
				fmt.Sprintf("%s:%d %s 块 include 了 stream 文件 %s，在该上下文里不会生效", file, node.line, contextLabel(context), arg))
			return
		}
	}
	if depth >= 16 {
		sc.result.warnings = append(sc.result.warnings,
			fmt.Sprintf("%s:%d include %s 嵌套过深（>16 层），停止展开，未能完整扫描 443 监听（应用时以 nginx -t 兜底校验）", file, node.line, arg))
		return
	}
	mainDir := filepath.Dir(sc.g.MainConfig())
	files := resolveIncludeGlob(arg, mainDir, filepath.Dir(file))
	if len(files) == 0 {
		if strings.ContainsAny(arg, "*?[") {
			return // empty glob: scanned, nothing there — nginx accepts it too
		}
		sc.result.warnings = append(sc.result.warnings,
			fmt.Sprintf("%s:%d include %s 不存在或不可读，未能扫描其中 443 监听（应用时以 nginx -t 兜底校验）", file, node.line, arg))
		return
	}
	for _, included := range files {
		if sc.g.isManagedFile(included) || filepath.Clean(included) == filepath.Clean(sc.g.StreamConfigPath()) {
			continue // managed: replaced by the plan, 443 is expected
		}
		key := context + "|" + included
		if resolved, err := filepath.EvalSymlinks(included); err == nil {
			key = context + "|" + resolved
		}
		if sc.visited[key] {
			continue // dedupe + include-cycle guard
		}
		sc.visited[key] = true
		raw, err := os.ReadFile(included)
		if err != nil {
			sc.result.warnings = append(sc.result.warnings,
				fmt.Sprintf("include 文件 %s 不可读，未能扫描其中 443 监听: %v（应用时以 nginx -t 兜底校验）", included, err))
			continue
		}
		nodes, err := parseNginxConfig(string(raw))
		if err != nil {
			sc.result.warnings = append(sc.result.warnings,
				fmt.Sprintf("include 文件 %s 解析失败，未能扫描其中 443 监听: %v（应用时以 nginx -t 兜底校验）", included, err))
			continue
		}
		sc.walk(nodes, context, included, depth+1)
	}
}

func contextLabel(context string) string {
	if strings.HasPrefix(context, "server:") {
		return strings.TrimPrefix(context, "server:") + " server"
	}
	if context == "top" {
		return "顶层"
	}
	return context
}

// conflictsFor derives definite 443 conflicts (and undecidable-listen
// warnings) from the scan for a target front mode: http 443 collides
// only in stream mode; stream/mail 443 collides in both (a second
// stream listener, or stream vs http on one socket). Managed servers
// never reach the scan (excluded at include expansion; main-config
// servers are manual by definition).
func (r includeScanResult) conflictsFor(mode models.FrontMode) (conflicts, warnings []string) {
	warnings = append(warnings, r.warnings...)
	for _, srv := range r.servers {
		for i, l := range srv.info.listen {
			line := 0
			if i < len(srv.listenLines) {
				line = srv.listenLines[i]
			}
			node := &nginxNode{args: strings.Fields(l), line: line}
			c, w := listen443Conflict(node, srv.context+" server")
			if w != "" {
				warnings = append(warnings, fmt.Sprintf("%s:%d %s", srv.info.file, line,
					strings.TrimPrefix(w, fmt.Sprintf("%s server 第 %d 行 ", srv.context, line))))
				continue
			}
			if c == "" {
				continue
			}
			if srv.context == "http" && mode == models.FrontModeHTTP {
				continue // http 443 is the expected shape; manual sites coexist
			}
			conflicts = append(conflicts, fmt.Sprintf("%s:%d %s server listen %s 占用 443，与 %s 前置模式冲突",
				srv.info.file, line, srv.context, l, mode))
		}
	}
	return conflicts, warnings
}
