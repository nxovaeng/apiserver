package nginx

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// FileSetSnapshot captures the prior state (content + permissions,
// or absence) of a set of files so a failed multi-file change can be
// rolled back exactly, including deleting files the change created.
type FileSetSnapshot struct {
	files map[string]*snapshotFile
}

type snapshotFile struct {
	content []byte
	perm    os.FileMode
}

// SnapshotFiles records the current state of paths. Missing files
// are recorded as absent.
func SnapshotFiles(paths ...string) (*FileSetSnapshot, error) {
	snap := &FileSetSnapshot{files: map[string]*snapshotFile{}}
	for _, path := range paths {
		if path == "" {
			continue
		}
		if _, done := snap.files[path]; done {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				snap.files[path] = nil
				continue
			}
			return nil, err
		}
		perm := os.FileMode(0644)
		if info, err := os.Stat(path); err == nil {
			perm = info.Mode().Perm()
		}
		snap.files[path] = &snapshotFile{content: data, perm: perm}
	}
	return snap, nil
}

// Restore puts every snapshotted file back: absent files are
// removed, present files rewritten atomically when changed.
func (s *FileSetSnapshot) Restore() error {
	var errs []string
	paths := make([]string, 0, len(s.files))
	for path := range s.files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		want := s.files[path]
		if want == nil {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				errs = append(errs, fmt.Sprintf("删除 %s: %v", path, err))
			}
			continue
		}
		if current, err := os.ReadFile(path); err == nil && string(current) == string(want.content) {
			continue
		}
		if err := writeFileAtomically(path, want.content, want.perm); err != nil {
			errs = append(errs, fmt.Sprintf("恢复 %s: %v", path, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "；"))
	}
	return nil
}

// writeFileAtomically writes via a same-directory temp file + rename.
func writeFileAtomically(path string, content []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".xray-panel-stage-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

// ApplyFilePlan atomically writes files (full content) and deletes
// stale managed files. It refuses to overwrite or delete a manual
// (unmanaged) file that appeared after the plan was built.
func (g *ConfigGenerator) ApplyFilePlan(files map[string]string, deletes []string) error {
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		content := files[path]
		if existing, err := os.ReadFile(path); err == nil {
			if string(existing) == content {
				continue
			}
			if !g.isManagedFile(path) {
				return fmt.Errorf("文件 %s 已存在且不是面板受管文件，拒绝覆盖", path)
			}
		}
		if err := writeFileAtomically(path, []byte(content), 0644); err != nil {
			return fmt.Errorf("写入 %s: %w", path, err)
		}
	}
	for _, path := range deletes {
		if _, desired := files[path]; desired {
			continue
		}
		if !g.isManagedFile(path) {
			continue
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("删除 %s: %w", path, err)
		}
	}
	return nil
}

// fileSetValidationSkipReason mirrors TestConfig's guard: with the
// default `nginx -t` command against a non-system config dir (tests)
// or a mocked reload, host nginx is never invoked.
func (g *ConfigGenerator) fileSetValidationSkipReason() string {
	testCmd := strings.TrimSpace(g.testCmd)
	if testCmd == "" || testCmd == "true" || testCmd == "none" {
		return "test_cmd 已禁用"
	}
	if testCmd == "nginx -t" {
		if strings.TrimSpace(g.reloadCmd) == "true" || filepath.Clean(g.configDir) != "/etc/nginx/conf.d" {
			return "非系统 nginx 配置目录，跳过主机 nginx -t"
		}
		if _, err := exec.LookPath("nginx"); err != nil {
			return "未找到 nginx 命令"
		}
	}
	return ""
}

// FileSetValidationSkipped reports whether ValidateFileSet will skip
// the staged nginx -t, and why (precheck warning surface).
func (g *ConfigGenerator) FileSetValidationSkipped() (bool, string) {
	reason := g.fileSetValidationSkipReason()
	return reason != "", reason
}

// ValidateFileSet stages the desired file set in a temp directory
// (mirroring conf.d/stream.d with the plan applied) and runs
// `nginx -t` against a candidate main config whose conf.d/stream.d
// includes point at the staging copy. Live files are not touched, so
// a validation failure needs no rollback. Manual files are mirrored
// unchanged, so duplicate server_name / listen conflicts with manual
// config surface here as well as in the explicit conflict checks.
func (g *ConfigGenerator) ValidateFileSet(files map[string]string, deletes []string) error {
	if g.fileSetValidationSkipReason() != "" {
		return nil
	}
	staging, err := os.MkdirTemp("", "xray-panel-nginx-stage-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	stageConf := filepath.Join(staging, "conf.d")
	stageStream := filepath.Join(staging, "stream.d")
	for _, dir := range []string{stageConf, stageStream} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	mirror := func(srcDir, dstDir string) error {
		entries, err := os.ReadDir(srcDir)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(srcDir, e.Name()))
			if err != nil {
				continue
			}
			if err := os.WriteFile(filepath.Join(dstDir, e.Name()), data, 0644); err != nil {
				return err
			}
		}
		return nil
	}
	if err := mirror(g.configDir, stageConf); err != nil {
		return err
	}
	if g.StreamDir() != "" {
		if err := mirror(g.streamDir, stageStream); err != nil {
			return err
		}
	}
	stagePath := func(path string) string {
		switch filepath.Clean(filepath.Dir(path)) {
		case filepath.Clean(g.configDir):
			return filepath.Join(stageConf, filepath.Base(path))
		case filepath.Clean(g.streamDir):
			return filepath.Join(stageStream, filepath.Base(path))
		}
		return ""
	}
	for _, path := range deletes {
		if staged := stagePath(path); staged != "" {
			_ = os.Remove(staged)
		}
	}
	for path, content := range files {
		if staged := stagePath(path); staged != "" {
			if err := os.WriteFile(staged, []byte(content), 0644); err != nil {
				return err
			}
		}
	}

	candidate, err := g.stagedMainConfig(stageConf, stageStream, staging)
	if err != nil {
		return err
	}
	candidatePath := filepath.Join(staging, "nginx.conf")
	if err := os.WriteFile(candidatePath, []byte(candidate), 0644); err != nil {
		return err
	}

	// No -g pid/error_log injection: the staged copy already carries
	// top-level pid/error_log rewritten into the staging dir (see
	// stagedMainConfig). Injecting them via -g duplicates the
	// singleton pid directive every distro nginx.conf ships
	// (Ubuntu: `pid /run/nginx.pid;`), which nginx -t rejects.
	parts := strings.Fields(strings.TrimSpace(g.testCmd))
	args := stagedTestArgs(parts, candidatePath)
	if _, err := exec.LookPath(parts[0]); err != nil {
		return fmt.Errorf("未找到 %s 命令，无法校验候选配置: %w", parts[0], err)
	}
	out, err := exec.Command(parts[0], args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %s: %w", parts[0], strings.Join(args, " "), strings.TrimSpace(string(out)), err)
	}
	return nil
}

// stagedTestArgs builds the argv for validating a staged candidate
// config: the user's test command with -c pointed at the candidate
// and any pid/error_log directives stripped from a user-supplied -g.
// The candidate itself carries exactly one top-level pid/error_log
// (rewritten into the staging dir, or the live values for the
// same-directory stream-include candidate), so a -g copy would be a
// duplicate singleton directive. Other -g directives pass through.
func stagedTestArgs(parts []string, candidatePath string) []string {
	if len(parts) == 0 {
		return nil
	}
	var args []string
	replaced := false
	for i := 1; i < len(parts); i++ {
		switch parts[i] {
		case "-c":
			if i+1 < len(parts) {
				args = append(args, "-c", candidatePath)
				i++
				replaced = true
			}
		case "-g":
			if i+1 < len(parts) {
				if kept := stripGlobalPidErrorLog(parts[i+1]); kept != "" {
					args = append(args, "-g", kept)
				}
				i++
			}
		default:
			args = append(args, parts[i])
		}
	}
	if !replaced {
		args = append(args, "-c", candidatePath)
	}
	return args
}

// stripGlobalPidErrorLog removes pid/error_log directives from a -g
// value, keeping the rest verbatim. Unparseable values are returned
// unchanged so nginx reports the real problem.
func stripGlobalPidErrorLog(value string) string {
	nodes, err := parseNginxConfig(value)
	if err != nil {
		return value
	}
	var kept []string
	for _, node := range nodes {
		if node.name == "pid" || node.name == "error_log" {
			continue
		}
		kept = append(kept, value[node.start:node.end])
	}
	return strings.Join(kept, " ")
}

// stagedMainConfig builds the candidate main config: the real main
// config with conf.d/stream.d includes rewritten to the staging
// copies (inserting the includes when absent) and top-level
// pid/error_log rewritten into the staging dir, or a synthetic main
// config when the real one is unreadable. Rewriting in the copy —
// instead of injecting via -g — keeps exactly one pid/error_log:
// distro configs already ship both (Ubuntu nginx.conf line 4 is
// `pid /run/nginx.pid;`), and pid is a singleton directive.
func (g *ConfigGenerator) stagedMainConfig(stageConf, stageStream, staging string) (string, error) {
	confInclude := "include " + strconv.Quote(filepath.Join(stageConf, "*.conf")) + ";"
	streamInclude := "include " + strconv.Quote(filepath.Join(stageStream, "*.conf")) + ";"
	pidLine := "pid " + strconv.Quote(filepath.Join(staging, "nginx.pid")) + ";\n"
	errorLogLine := "error_log " + strconv.Quote(filepath.Join(staging, "error.log")) + ";\n"
	raw, err := os.ReadFile(g.MainConfig())
	if err != nil {
		return pidLine + errorLogLine + "events {}\nhttp {\n    " + confInclude + "\n}\nstream {\n    " + streamInclude + "\n}\n", nil
	}
	content := string(raw)
	nodes, err := parseNginxConfig(content)
	if err != nil {
		return "", fmt.Errorf("主配置 %s 解析失败，拒绝校验候选配置: %v", g.MainConfig(), err)
	}
	type edit struct {
		start, end int
		text       string
	}
	var edits []edit
	confFound, streamFound := false, false
	var httpBlock, streamBlock *nginxNode

	rewriteIncludes := func(block *nginxNode, kind string) {
		for _, child := range block.children {
			if child.block || child.name != "include" || len(child.args) == 0 || len(child.argToks) == 0 {
				continue
			}
			arg := child.args[0]
			resolved := arg
			if !filepath.IsAbs(resolved) {
				resolved = filepath.Join(filepath.Dir(g.MainConfig()), resolved)
			}
			resolved = filepath.Clean(resolved)
			replace := ""
			switch {
			case kind == "http" && isUnderDirPattern(resolved, g.configDir):
				replace = filepath.Join(stageConf, filepath.Base(resolved))
				confFound = true
			case kind == "stream" && g.StreamDir() != "" && isUnderDirPattern(resolved, g.streamDir):
				replace = filepath.Join(stageStream, filepath.Base(resolved))
				streamFound = true
			}
			if replace != "" {
				tok := child.argToks[0]
				edits = append(edits, edit{tok.start, tok.end, strconv.Quote(replace)})
			}
		}
	}
	// Top-level pid/error_log: rewrite the first occurrence's path
	// into the staging dir, drop any duplicates (already invalid
	// live, but the candidate must not fail on our account), and
	// prepend whichever is absent so validation never touches the
	// live pid file or error log. Only top level is touched —
	// http/stream/server error_log stays as written, and comments
	// or quoted strings mentioning pid are not directives.
	seenPid, seenErrorLog := false, false
	for _, top := range nodes {
		if top.block || (top.name != "pid" && top.name != "error_log") {
			continue
		}
		seen := &seenPid
		target := filepath.Join(staging, "nginx.pid")
		if top.name == "error_log" {
			seen = &seenErrorLog
			target = filepath.Join(staging, "error.log")
		}
		if *seen {
			edits = append(edits, edit{top.start, top.end, ""})
			continue
		}
		*seen = true
		if len(top.argToks) > 0 {
			tok := top.argToks[0]
			edits = append(edits, edit{tok.start, tok.end, strconv.Quote(target)})
		} else {
			at := top.start + len(top.name)
			edits = append(edits, edit{at, at, " " + strconv.Quote(target)})
		}
	}
	if !seenPid {
		edits = append(edits, edit{0, 0, pidLine})
	}
	if !seenErrorLog {
		edits = append(edits, edit{0, 0, errorLogLine})
	}
	for _, top := range nodes {
		if !top.block {
			continue
		}
		switch top.name {
		case "http":
			httpBlock = top
			rewriteIncludes(top, "http")
		case "stream":
			streamBlock = top
			rewriteIncludes(top, "stream")
		}
	}
	if !confFound {
		if httpBlock != nil {
			edits = append(edits, edit{httpBlock.openBrace + 1, httpBlock.openBrace + 1, "\n    " + confInclude + "\n"})
		} else {
			edits = append(edits, edit{len(content), len(content), "\nhttp {\n    " + confInclude + "\n}\n"})
		}
	}
	if !streamFound && g.StreamDir() != "" {
		if streamBlock != nil {
			edits = append(edits, edit{streamBlock.openBrace + 1, streamBlock.openBrace + 1, "\n    " + streamInclude + "\n"})
		} else {
			edits = append(edits, edit{len(content), len(content), "\nstream {\n    " + streamInclude + "\n}\n"})
		}
	}
	sort.Slice(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	for _, e := range edits {
		content = content[:e.start] + e.text + content[e.end:]
	}
	return content, nil
}

// isUnderDirPattern reports whether an include argument (possibly a
// glob) points into dir.
func isUnderDirPattern(resolved, dir string) bool {
	if dir == "" {
		return false
	}
	dir = filepath.Clean(dir)
	if filepath.Dir(resolved) == dir {
		return true
	}
	return strings.HasPrefix(resolved, dir+string(filepath.Separator))
}

// SetNginxVersionFunc overrides `nginx -V` output for module
// detection (tests / non-standard installs).
func (g *ConfigGenerator) SetNginxVersionFunc(fn func() ([]byte, error)) {
	g.nginxVersion = fn
}

// NginxVersion returns `nginx -V` output (configure arguments), used
// for grpc/stream module detection in the front-mode precheck.
func (g *ConfigGenerator) NginxVersion() (string, error) {
	if g.nginxVersion != nil {
		out, err := g.nginxVersion()
		return string(out), err
	}
	binary := "nginx"
	if parts := strings.Fields(strings.TrimSpace(g.testCmd)); len(parts) > 0 &&
		parts[0] != "true" && parts[0] != "none" {
		binary = parts[0]
	}
	out, err := exec.Command(binary, "-V").CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s -V: %w", binary, err)
	}
	return string(out), nil
}

// Restart restarts nginx, derived from the reload command
// (systemctl reload nginx -> systemctl restart nginx). A front-mode
// switch changes the 443 listener type (stream vs http ssl), which a
// reload cannot swap: the new worker would fail to bind 443 while
// the old worker still holds it. Custom commands without a reload
// token run as-is; mocked true/none are no-ops.
func (g *ConfigGenerator) Restart() error {
	cmd := strings.TrimSpace(g.reloadCmd)
	if cmd == "" || cmd == "true" || cmd == "none" {
		return nil
	}
	parts := strings.Fields(cmd)
	for i, part := range parts {
		if part == "reload" {
			parts[i] = "restart"
			break
		}
	}
	out, err := exec.Command(parts[0], parts[1:]...).CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("%s: %w", msg, err)
		}
		return err
	}
	return nil
}
