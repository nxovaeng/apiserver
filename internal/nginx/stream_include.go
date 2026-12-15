package nginx

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Managed stream include markers written into the main nginx.conf. The
// whole 443-sharing design depends on the top level of the main config
// carrying `stream { include <stream_dir>/*.conf; }`; without it the
// managed stream file is written but never loaded. The panel therefore
// offers a preview/apply fix that inserts exactly one marked block (or
// one marked include line inside an existing stream block) and refuses
// to touch the file when a 443 conflict makes the result ambiguous.
const (
	ManagedStreamBeginMarker = "# BEGIN xray-panel managed stream"
	ManagedStreamEndMarker   = "# END xray-panel managed stream"
	// managedStreamLineMarker tags the include line inserted into an
	// existing stream block, where a BEGIN/END block cannot wrap it.
	managedStreamLineMarker = "xray-panel managed stream"
)

// Stream include detection outcomes (API contract values).
const (
	StreamIncludeReady    = "ready"
	StreamIncludeMissing  = "missing"
	StreamIncludeConflict = "conflict"
	StreamIncludeUnknown  = "unknown"
)

// DefaultMainConfig is used when no main_config was injected.
const DefaultMainConfig = "/etc/nginx/nginx.conf"

// StreamIncludeStatus is the detection result for the main nginx.conf.
type StreamIncludeStatus struct {
	Status     string
	MainConfig string
	StreamDir  string
	Managed    bool
	Conflicts  []string
	Warnings   []string
	Message    string
}

// StreamIncludePreview describes the change Apply would make, without
// writing anything. Diff is a unified-diff-like rendering of the
// inserted snippet with a few context lines.
type StreamIncludePreview struct {
	Status         string
	MainConfig     string
	Diff           string
	Snippet        string
	InsertPosition string
	Conflicts      []string
	Warnings       []string
	Message        string
}

// StreamIncludeApplyResult is the outcome of ApplyStreamInclude. Domain
// outcomes (already ready, conflict, unknown, nginx -t failure, reload
// failure) are reported here rather than as Go errors so the API can
// always return the contract fields.
type StreamIncludeApplyResult struct {
	Status     string
	Applied    bool
	MainConfig string
	BackupPath string
	Reloaded   bool
	Warnings   []string
	Message    string
}

// MainConfig returns the injected main nginx.conf path.
func (g *ConfigGenerator) MainConfig() string {
	if p := strings.TrimSpace(g.mainConfig); p != "" {
		return p
	}
	return DefaultMainConfig
}

// SetStreamIncludeTestFunc overrides the `nginx -t -c <tempfile>`
// validation used by ApplyStreamInclude (tests). The function receives
// the temporary candidate file in the same directory as the main
// config. Nil means derive the command from test_cmd.
func (g *ConfigGenerator) SetStreamIncludeTestFunc(fn func(path string) error) {
	g.streamIncludeTestFunc = fn
}

// --- nginx main-config parsing -------------------------------------------
//
// A small tokenizer + recursive-descent parser for the subset of nginx
// syntax needed here: directives ending in ';' and blocks delimited by
// braces, skipping comments and quoted strings. Regex-based scanning
// would misjudge `stream`/`listen 443` appearing inside comments,
// quoted log formats, or map values, so detection works on the parsed
// tree with line numbers for conflict reporting.

type nginxToken struct {
	kind  byte // 'w' word, '{', '}', ';'
	value string
	start int
	end   int
	line  int
}

type nginxNode struct {
	name       string
	args       []string
	argToks    []nginxToken
	children   []*nginxNode
	block      bool
	line       int
	start      int
	end        int // offset just past ';' (directives) or '}' (blocks)
	openBrace  int // offset of '{', -1 for directives
	closeBrace int // offset of '}', -1 for directives
}

func tokenizeNginx(content string) ([]nginxToken, error) {
	var toks []nginxToken
	line := 1
	i := 0
	for i < len(content) {
		c := content[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#' && (i == 0 || strings.ContainsRune(" \t\r\n;{}", rune(content[i-1]))):
			// Comment to end of line. A '#' glued to a word (foo#bar)
			// is part of that word, matching nginx tokenisation.
			for i < len(content) && content[i] != '\n' {
				i++
			}
		case c == '{' || c == '}' || c == ';':
			toks = append(toks, nginxToken{kind: c, value: string(c), start: i, end: i + 1, line: line})
			i++
		case c == '"' || c == '\'':
			start, startLine := i, line
			quote := c
			i++
			var sb strings.Builder
			closed := false
			for i < len(content) {
				ch := content[i]
				if ch == '\\' && i+1 < len(content) {
					if content[i+1] == '\n' {
						line++
					}
					sb.WriteByte(content[i+1])
					i += 2
					continue
				}
				if ch == quote {
					closed = true
					i++
					break
				}
				if ch == '\n' {
					line++
				}
				sb.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("第 %d 行引号未闭合", startLine)
			}
			toks = append(toks, nginxToken{kind: 'w', value: sb.String(), start: start, end: i, line: startLine})
		default:
			start, startLine := i, line
			for i < len(content) {
				ch := content[i]
				if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ';' || ch == '{' || ch == '}' {
					// ${var} is a single word despite the braces.
					if ch == '{' && i > start && content[i-1] == '$' {
						depth := 0
						for i < len(content) {
							if content[i] == '{' {
								depth++
							} else if content[i] == '}' {
								depth--
								i++
								if depth == 0 {
									break
								}
								continue
							} else if content[i] == '\n' {
								line++
							}
							i++
						}
						continue
					}
					break
				}
				i++
			}
			toks = append(toks, nginxToken{kind: 'w', value: content[start:i], start: start, end: i, line: startLine})
		}
	}
	return toks, nil
}

// parseNginxNodes parses statements until EOF (top level) or the
// closing brace of the enclosing block. It returns the nodes and the
// index of the token after the consumed input ('}' consumed when
// nested).
func parseNginxNodes(toks []nginxToken, pos int, top bool) ([]*nginxNode, int, error) {
	var nodes []*nginxNode
	for pos < len(toks) {
		if toks[pos].kind == '}' {
			if top {
				return nil, pos, fmt.Errorf("第 %d 行出现多余的 }", toks[pos].line)
			}
			return nodes, pos + 1, nil
		}
		if toks[pos].kind == ';' {
			pos++ // stray empty statement; nginx tolerates it in places
			continue
		}
		if toks[pos].kind == '{' {
			return nil, pos, fmt.Errorf("第 %d 行 { 前缺少指令名", toks[pos].line)
		}
		var words []nginxToken
		for pos < len(toks) && toks[pos].kind == 'w' {
			words = append(words, toks[pos])
			pos++
		}
		if pos >= len(toks) {
			return nil, pos, fmt.Errorf("第 %d 行指令 %q 未以 ; 或 { 结尾（文件提前结束）", words[0].line, words[0].value)
		}
		node := &nginxNode{
			name:       words[0].value,
			line:       words[0].line,
			start:      words[0].start,
			openBrace:  -1,
			closeBrace: -1,
		}
		for _, w := range words[1:] {
			node.args = append(node.args, w.value)
			node.argToks = append(node.argToks, w)
		}
		switch toks[pos].kind {
		case ';':
			node.end = toks[pos].end
			pos++
			nodes = append(nodes, node)
		case '{':
			node.block = true
			node.openBrace = toks[pos].start
			pos++
			children, next, err := parseNginxNodes(toks, pos, false)
			if err != nil {
				return nil, next, err
			}
			if next == pos || next > len(toks) || toks[next-1].kind != '}' {
				return nil, next, fmt.Errorf("第 %d 行 %s 块缺少闭合 }", node.line, node.name)
			}
			node.children = children
			node.closeBrace = toks[next-1].start
			node.end = toks[next-1].end
			pos = next
			nodes = append(nodes, node)
		case '}':
			return nil, pos, fmt.Errorf("第 %d 行指令 %q 未以 ; 结尾", words[0].line, words[0].value)
		}
	}
	if !top {
		return nil, pos, fmt.Errorf("块缺少闭合 }（文件提前结束）")
	}
	return nodes, pos, nil
}

func parseNginxConfig(content string) ([]*nginxNode, error) {
	toks, err := tokenizeNginx(content)
	if err != nil {
		return nil, err
	}
	nodes, _, err := parseNginxNodes(toks, 0, true)
	return nodes, err
}

// --- analysis -------------------------------------------------------------

type streamIncludeAnalysis struct {
	status     string
	frontMode  string
	managed    bool
	conflicts  []string
	warnings   []string
	message    string
	content    string
	perm       os.FileMode
	snippet    string
	insertText string
	insertAt   int
	insertPos  string
}

func (g *ConfigGenerator) includeSnippet() string {
	dir := strings.TrimRight(g.StreamDir(), "/")
	if dir == "" {
		dir = g.StreamDir()
	}
	target := dir + "/*.conf"
	if strings.ContainsAny(target, " \t;{}$'\"#") {
		target = `"` + strings.ReplaceAll(target, `"`, `\"`) + `"`
	}
	return "include " + target + ";"
}

// equivalentStreamInclude reports whether an include argument, resolved
// relative to the main config directory (nginx resolves relative
// includes against the config prefix, i.e. the main config's
// directory), would load the managed stream file: the exact file, a
// glob in stream_dir matching it, or any glob pattern matching its
// full path.
func (g *ConfigGenerator) equivalentStreamInclude(arg string) bool {
	mainDir := filepath.Dir(g.MainConfig())
	resolve := func(p string) string {
		if !filepath.IsAbs(p) {
			p = filepath.Join(mainDir, p)
		}
		return filepath.Clean(p)
	}
	streamFile := filepath.Join(resolve(g.StreamDir()), StreamConfigFileName)
	norm := resolve(arg)
	if norm == streamFile {
		return true
	}
	if matched, err := filepath.Match(norm, streamFile); err == nil && matched {
		return true
	}
	return false
}

// listen443Conflict checks one listen directive. It returns a conflict
// description, a warning for undecidable forms, or neither. UDP
// listeners (stream `udp`, http `quic`) do not collide with the TCP
// 443 stream listener.
func listen443Conflict(node *nginxNode, context string) (conflict, warning string) {
	if len(node.args) == 0 {
		return "", fmt.Sprintf("%s 第 %d 行 listen 缺少地址参数，无法判断是否占用 443", context, node.line)
	}
	for _, a := range node.args[1:] {
		if strings.EqualFold(a, "udp") || strings.EqualFold(a, "quic") {
			return "", ""
		}
	}
	addr := node.args[0]
	if strings.Contains(addr, "$") {
		return "", fmt.Sprintf("%s 第 %d 行 listen %s 含变量，无法判断是否占用 443", context, node.line, addr)
	}
	port := addr
	if idx := strings.LastIndex(addr, ":"); idx >= 0 {
		port = addr[idx+1:]
	}
	if port == "443" {
		return fmt.Sprintf("%s 第 %d 行 listen %s 占用 443，与 stream SNI 的 443 冲突", context, node.line, strings.Join(node.args, " ")), ""
	}
	if port != "" && (port[0] < '0' || port[0] > '9') && !strings.HasPrefix(addr, "unix:") {
		return "", fmt.Sprintf("%s 第 %d 行 listen %s 使用服务名端口，无法判断是否占用 443", context, node.line, addr)
	}
	return "", ""
}

// knownParamIncludes are http includes that never carry server blocks.
var knownParamIncludes = map[string]bool{
	"mime.types": true, "fastcgi_params": true, "fastcgi.conf": true,
	"proxy_params": true, "scgi_params": true, "uwsgi_params": true,
	"koi-utf": true, "koi-win": true, "win-utf": true,
}

func (g *ConfigGenerator) analyzeStreamInclude() streamIncludeAnalysis {
	a := streamIncludeAnalysis{
		conflicts: []string{},
		warnings:  []string{},
		insertAt:  -1,
		frontMode: string(g.frontMode()),
	}
	main := g.MainConfig()
	if g.StreamDir() == "" && a.frontMode != "http" {
		a.status = StreamIncludeUnknown
		a.message = "nginx stream_dir 未配置（apiserver 配置 nginx.stream_dir），无法判断 stream include"
		return a
	}
	if info, lerr := os.Lstat(main); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		// Atomic rename would replace the symlink itself and leave the
		// real config untouched; refuse instead of silently forking it.
		a.status = StreamIncludeUnknown
		a.message = fmt.Sprintf("主配置 %s 是符号链接，拒绝自动修改；请将 nginx.main_config 指向真实文件", main)
		return a
	}
	raw, err := os.ReadFile(main)
	if err != nil {
		a.status = StreamIncludeUnknown
		a.message = fmt.Sprintf("主配置 %s 不存在或不可读: %v", main, err)
		return a
	}
	if info, statErr := os.Stat(main); statErr == nil {
		a.perm = info.Mode().Perm()
	} else {
		a.perm = 0644
	}
	a.content = string(raw)

	nodes, err := parseNginxConfig(a.content)
	if err != nil {
		a.status = StreamIncludeUnknown
		a.message = fmt.Sprintf("主配置 %s 解析失败，拒绝自动修改: %v", main, err)
		return a
	}

	// Managed markers (raw lines; they are comments by design).
	beginLine, endLine := -1, -1
	for idx, line := range strings.Split(a.content, "\n") {
		trimmed := strings.TrimSpace(line)
		switch trimmed {
		case ManagedStreamBeginMarker:
			if beginLine < 0 {
				beginLine = idx + 1
			}
			a.managed = true
		case ManagedStreamEndMarker:
			if endLine < 0 {
				endLine = idx + 1
			}
			a.managed = true
		default:
			if strings.Contains(line, "# "+managedStreamLineMarker) || strings.Contains(line, "#"+managedStreamLineMarker) {
				a.managed = true
			}
		}
	}
	if beginLine > 0 && endLine < 0 {
		a.warnings = append(a.warnings, fmt.Sprintf("第 %d 行有受管标记 BEGIN 但缺少 END 标记", beginLine))
	}
	if endLine > 0 && beginLine < 0 {
		a.warnings = append(a.warnings, fmt.Sprintf("第 %d 行有受管标记 END 但缺少 BEGIN 标记", endLine))
	}

	var streamBlocks, httpBlocks, mailBlocks []*nginxNode
	for _, n := range nodes {
		switch {
		case n.block && n.name == "stream":
			streamBlocks = append(streamBlocks, n)
		case n.block && n.name == "http":
			httpBlocks = append(httpBlocks, n)
		case n.block && n.name == "mail":
			mailBlocks = append(mailBlocks, n)
		case !n.block && n.name == "listen":
			a.warnings = append(a.warnings, fmt.Sprintf("顶层第 %d 行有 listen 指令（不在 http/stream 块内），无法判断是否占用 443", n.line))
		case !n.block && n.name == "include" && len(n.args) > 0 && g.equivalentStreamInclude(n.args[0]):
			a.warnings = append(a.warnings, fmt.Sprintf("第 %d 行的 stream include 在 stream 块外，不会加载 stream 配置", n.line))
		}
	}
	if len(streamBlocks) > 1 {
		lines := make([]string, 0, len(streamBlocks))
		for _, b := range streamBlocks {
			lines = append(lines, fmt.Sprintf("第 %d 行", b.line))
		}
		a.conflicts = append(a.conflicts, fmt.Sprintf("主配置有多个顶层 stream 块（%s），nginx 只允许一个，拒绝自动修改", strings.Join(lines, "、")))
	}
	if len(httpBlocks) > 1 {
		a.warnings = append(a.warnings, "主配置有多个顶层 http 块，nginx 只允许一个，请人工核对")
	}

	// Equivalent include inside a top-level stream block = ready.
	includeFound := false
	for _, sb := range streamBlocks {
		for _, child := range sb.children {
			if child.block || child.name != "include" || len(child.args) == 0 {
				continue
			}
			arg := child.args[0]
			if strings.Contains(arg, "$") {
				a.warnings = append(a.warnings, fmt.Sprintf("stream 块第 %d 行 include %s 含变量，无法判断是否加载受管 stream 文件", child.line, arg))
				continue
			}
			if g.equivalentStreamInclude(arg) {
				includeFound = true
			} else {
				a.warnings = append(a.warnings, fmt.Sprintf("stream 块第 %d 行 include %s 未扫描，其中若有 listen 443 的 stream server 会与 SNI 路由冲突（应用时以 nginx -t 兜底校验）", child.line, arg))
			}
		}
		// Any stream server written directly in the main config is not
		// ours (ours lives in stream_dir/xray-panel-stream.conf).
		for _, child := range sb.children {
			if !child.block || child.name != "server" {
				continue
			}
			for _, d := range child.children {
				if d.block || d.name != "listen" {
					continue
				}
				if c, w := listen443Conflict(d, "非受管 stream server"); c != "" {
					a.conflicts = append(a.conflicts, c)
				} else if w != "" {
					a.warnings = append(a.warnings, w)
				}
			}
		}
	}

	for _, hb := range httpBlocks {
		for _, child := range hb.children {
			switch {
			case child.block && child.name == "server":
				for _, d := range child.children {
					if d.block || d.name != "listen" {
						continue
					}
					// Http front mode: http 443 is the expected shape,
					// only a stream 443 server collides.
					if a.frontMode == "http" {
						continue
					}
					if c, w := listen443Conflict(d, "http server"); c != "" {
						a.conflicts = append(a.conflicts, c)
					} else if w != "" {
						a.warnings = append(a.warnings, w)
					}
				}
			case !child.block && child.name == "include" && len(child.args) > 0:
				arg := child.args[0]
				if g.equivalentStreamInclude(arg) {
					a.warnings = append(a.warnings, fmt.Sprintf("http 块第 %d 行 include 了 stream 文件，在 http 上下文里不会生效", child.line))
				} else if !knownParamIncludes[filepath.Base(arg)] {
					a.warnings = append(a.warnings, fmt.Sprintf("http 块第 %d 行 include %s 未扫描，其中若有 listen 443 的 http server 会与 stream SNI 冲突（应用时以 nginx -t 兜底校验）", child.line, arg))
				}
			}
		}
	}
	for _, mb := range mailBlocks {
		for _, child := range mb.children {
			if !child.block || child.name != "server" {
				continue
			}
			for _, d := range child.children {
				if d.block || d.name != "listen" {
					continue
				}
				if c, w := listen443Conflict(d, "mail server"); c != "" {
					a.conflicts = append(a.conflicts, c)
				} else if w != "" {
					a.warnings = append(a.warnings, w)
				}
			}
		}
	}

	switch {
	case len(a.conflicts) > 0:
		a.status = StreamIncludeConflict
		a.message = "检测到 443 冲突，拒绝自动修改主配置：" + strings.Join(a.conflicts, "；")
	case a.frontMode == "http":
		a.status = StreamIncludeReady
		a.message = "http 前置模式下 nginx http server 持有 443，不需要 stream include；stream 受管文件仅保留手动 map 条目"
	case includeFound:
		a.status = StreamIncludeReady
		if a.managed {
			a.message = "主配置已包含受管 stream include，stream 配置会被 nginx 加载"
		} else {
			a.message = "主配置已包含等价的 stream include（手动配置），无需修改"
		}
	default:
		a.status = StreamIncludeMissing
		if a.managed {
			a.warnings = append(a.warnings, "主配置有受管标记但未找到等价 stream include，标记块可能被改动过")
		}
		g.planStreamIncludeInsert(&a, streamBlocks, beginLine)
	}
	return a
}

// planStreamIncludeInsert fills snippet/insertText/insertAt for the
// missing case: into an existing stream block, between existing
// managed markers, or as a new managed block appended at EOF.
func (g *ConfigGenerator) planStreamIncludeInsert(a *streamIncludeAnalysis, streamBlocks []*nginxNode, beginLine int) {
	include := g.includeSnippet()
	if len(streamBlocks) == 1 {
		sb := streamBlocks[0]
		indent := "    "
		if len(sb.children) > 0 {
			child := sb.children[0]
			lineStart := strings.LastIndex(a.content[:child.start], "\n") + 1
			if prefix := a.content[lineStart:child.start]; strings.Trim(prefix, " \t") == "" && len(prefix) <= 16 {
				indent = prefix
			}
		}
		a.snippet = indent + include + " # " + managedStreamLineMarker
		// Insert after the line holding the opening brace when the
		// rest of that line is blank or a comment; otherwise right
		// after the brace (one-liner stream block).
		rest := a.content[sb.openBrace+1:]
		if nl := strings.Index(rest, "\n"); nl >= 0 && strings.TrimSpace(strings.SplitN(rest[:nl], "#", 2)[0]) == "" {
			a.insertAt = sb.openBrace + 1 + nl + 1
			a.insertText = a.snippet + "\n"
			a.insertPos = fmt.Sprintf("现有 stream 块（第 %d 行）内插入 include 行，位于块首行之后", sb.line)
		} else {
			a.insertAt = sb.openBrace + 1
			a.insertText = "\n" + a.snippet + "\n"
			a.insertPos = fmt.Sprintf("现有 stream 块（第 %d 行）内插入 include 行，位于 { 之后", sb.line)
		}
		a.message = fmt.Sprintf("主配置已有 stream 块（第 %d 行）但未 include %s，stream 配置不会被 nginx 加载", sb.line, g.StreamConfigPath())
		return
	}
	if beginLine > 0 {
		// Markers exist but the stream block inside was removed:
		// refill between the markers instead of appending a second pair.
		a.snippet = "stream {\n    " + include + "\n}"
		offset := 0
		for i := 1; i < beginLine; i++ {
			nl := strings.Index(a.content[offset:], "\n")
			if nl < 0 {
				break
			}
			offset += nl + 1
		}
		if nl := strings.Index(a.content[offset:], "\n"); nl >= 0 {
			a.insertAt = offset + nl + 1
		} else {
			a.insertAt = len(a.content)
		}
		a.insertText = a.snippet + "\n"
		a.insertPos = fmt.Sprintf("现有受管标记块内插入 stream 块（第 %d 行 BEGIN 标记之后）", beginLine)
		a.message = "受管标记块内缺少 stream 块，stream 配置不会被 nginx 加载"
		return
	}
	a.snippet = ManagedStreamBeginMarker + "\nstream {\n    " + include + "\n}\n" + ManagedStreamEndMarker
	a.insertAt = len(a.content)
	prefix := ""
	switch {
	case a.content == "":
	case strings.HasSuffix(a.content, "\n\n"):
	case strings.HasSuffix(a.content, "\n"):
		prefix = "\n"
	default:
		prefix = "\n\n"
	}
	a.insertText = prefix + a.snippet + "\n"
	if a.content == "" {
		a.insertPos = "文件末尾追加受管 stream 块（空文件）"
	} else {
		a.insertPos = fmt.Sprintf("文件末尾追加受管 stream 块（第 %d 行之后）", strings.Count(a.content, "\n")+boolToInt(!strings.HasSuffix(a.content, "\n")))
	}
	a.message = fmt.Sprintf("主配置缺少 stream include，%s 不会被 nginx 加载，SNI 路由不会生效", g.StreamConfigPath())
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (a *streamIncludeAnalysis) newContent() string {
	if a.insertAt < 0 {
		return a.content
	}
	return a.content[:a.insertAt] + a.insertText + a.content[a.insertAt:]
}

// diff renders a unified-diff-like view of the insertion: header, a
// few context lines, and the snippet lines prefixed with '+'.
func (a *streamIncludeAnalysis) diff(mainConfig string) string {
	if a.status != StreamIncludeMissing || a.snippet == "" {
		return ""
	}
	lines := strings.Split(a.content, "\n")
	insertLine := strings.Count(a.content[:a.insertAt], "\n") // 0-based line index of insertion point
	if a.insertAt >= len(a.content) && a.content != "" && !strings.HasSuffix(a.content, "\n") {
		insertLine = len(lines)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "--- %s（当前）\n", mainConfig)
	fmt.Fprintf(&b, "+++ %s（应用后）\n", mainConfig)
	fmt.Fprintf(&b, "@@ %s @@\n", a.insertPos)
	start := insertLine - 3
	if start < 0 {
		start = 0
	}
	for i := start; i < insertLine && i < len(lines); i++ {
		b.WriteString(" " + lines[i] + "\n")
	}
	for _, l := range strings.Split(a.snippet, "\n") {
		b.WriteString("+" + l + "\n")
	}
	for i := insertLine; i < len(lines) && i < insertLine+3; i++ {
		if i == len(lines)-1 && lines[i] == "" {
			break
		}
		b.WriteString(" " + lines[i] + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// StreamIncludeStatus detects whether the main config loads the
// managed stream file. Read-only.
func (g *ConfigGenerator) StreamIncludeStatus() StreamIncludeStatus {
	a := g.analyzeStreamInclude()
	return StreamIncludeStatus{
		Status:     a.status,
		MainConfig: g.MainConfig(),
		StreamDir:  g.StreamDir(),
		Managed:    a.managed,
		Conflicts:  a.conflicts,
		Warnings:   a.warnings,
		Message:    a.message,
	}
}

// PreviewStreamInclude describes the fix without writing any file.
func (g *ConfigGenerator) PreviewStreamInclude() StreamIncludePreview {
	a := g.analyzeStreamInclude()
	p := StreamIncludePreview{
		Status:     a.status,
		MainConfig: g.MainConfig(),
		Conflicts:  a.conflicts,
		Warnings:   a.warnings,
		Message:    a.message,
	}
	switch a.status {
	case StreamIncludeMissing:
		p.Snippet = a.snippet
		p.InsertPosition = a.insertPos
		p.Diff = a.diff(g.MainConfig())
	case StreamIncludeReady:
		p.InsertPosition = "已就绪无需修改"
	case StreamIncludeConflict:
		p.InsertPosition = "冲突拒绝：不自动修改（见 conflicts）"
	default:
		p.InsertPosition = "无法确定插入位置：" + a.message
	}
	return p
}

// testMainConfigFile validates a candidate main config file. The
// candidate lives in the same directory as the real main config, so
// nginx's config-prefix-relative includes (mime.types, conf.d/*.conf)
// resolve exactly as they will after the atomic rename; no -p/-g
// prefix override is wanted, since that would change the semantics of
// prefix-relative paths (root, logs) versus the production reload.
// stagedTestArgs still strips pid/error_log from a user-supplied -g:
// the candidate carries the live top-level pid, and a second one via
// -g is a duplicate singleton directive.
func (g *ConfigGenerator) testMainConfigFile(path string) error {
	if g.streamIncludeTestFunc != nil {
		return g.streamIncludeTestFunc(path)
	}
	testCmd := strings.TrimSpace(g.testCmd)
	if testCmd == "" || testCmd == "true" || testCmd == "none" {
		return nil
	}
	parts := strings.Fields(testCmd)
	args := stagedTestArgs(parts, path)
	if _, err := exec.LookPath(parts[0]); err != nil {
		return fmt.Errorf("未找到 %s 命令，无法校验候选配置: %w", parts[0], err)
	}
	out, err := exec.Command(parts[0], args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %s: %w", parts[0], strings.Join(args, " "), strings.TrimSpace(string(out)), err)
	}
	return nil
}

var streamIncludeApplyMu sync.Mutex

// ApplyStreamInclude idempotently inserts the managed stream include
// into the main config: backup first, validate a same-directory temp
// candidate with nginx -t -c, atomically rename over the main config
// (preserving its permissions), then reload via the existing reload
// command. A validation failure leaves the main config untouched
// (rollback) and keeps the backup for inspection. A reload failure
// keeps the validated file in place and reports reloaded=false, since
// the on-disk config is already correct for the next start/reload.
// Conflicts and unknown states are refused without writing.
func (g *ConfigGenerator) ApplyStreamInclude() StreamIncludeApplyResult {
	streamIncludeApplyMu.Lock()
	defer streamIncludeApplyMu.Unlock()

	if string(g.frontMode()) == "http" {
		return StreamIncludeApplyResult{
			Status:     StreamIncludeReady,
			MainConfig: g.MainConfig(),
			Warnings:   []string{},
			Message:    "http 前置模式不需要 stream include，未修改主配置",
		}
	}

	main := g.MainConfig()
	a := g.analyzeStreamInclude()
	res := StreamIncludeApplyResult{
		Status:     a.status,
		MainConfig: main,
		Warnings:   append([]string{}, a.warnings...),
	}
	switch a.status {
	case StreamIncludeReady:
		res.Message = "已就绪无需修改，未重复写入：" + a.message
		return res
	case StreamIncludeConflict:
		res.Message = "冲突拒绝，未修改主配置：" + strings.Join(a.conflicts, "；")
		return res
	case StreamIncludeUnknown:
		res.Message = "无法确定主配置状态，拒绝自动修改：" + a.message
		return res
	}

	// Backup before any change: <main>.bak.<timestamp>.
	stamp := time.Now().Format("20060102150405")
	backupPath := main + ".bak." + stamp
	for i := 1; ; i++ {
		f, err := os.OpenFile(backupPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, a.perm)
		if err != nil {
			if os.IsExist(err) && i < 100 {
				backupPath = fmt.Sprintf("%s.bak.%s.%d", main, stamp, i)
				continue
			}
			res.Message = fmt.Sprintf("备份主配置失败，未修改: %v", err)
			return res
		}
		if _, err := f.WriteString(a.content); err != nil {
			_ = f.Close()
			res.Message = fmt.Sprintf("备份主配置失败，未修改: %v", err)
			return res
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			res.Message = fmt.Sprintf("备份主配置失败，未修改: %v", err)
			return res
		}
		if err := f.Close(); err != nil {
			res.Message = fmt.Sprintf("备份主配置失败，未修改: %v", err)
			return res
		}
		_ = os.Chmod(backupPath, a.perm)
		break
	}
	res.BackupPath = backupPath

	// Candidate in the same directory: same filesystem for the atomic
	// rename, and the same config prefix for relative includes.
	tmp, err := os.CreateTemp(filepath.Dir(main), ".nginx.conf.xray-panel-*")
	if err != nil {
		res.Message = fmt.Sprintf("创建候选配置失败，未修改主配置（备份在 %s）: %v", backupPath, err)
		return res
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.WriteString(a.newContent()); err != nil {
		_ = tmp.Close()
		res.Message = fmt.Sprintf("写入候选配置失败，未修改主配置（备份在 %s）: %v", backupPath, err)
		return res
	}
	if err := tmp.Chmod(a.perm); err != nil {
		_ = tmp.Close()
		res.Message = fmt.Sprintf("设置候选配置权限失败，未修改主配置（备份在 %s）: %v", backupPath, err)
		return res
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		res.Message = fmt.Sprintf("写入候选配置失败，未修改主配置（备份在 %s）: %v", backupPath, err)
		return res
	}
	if err := tmp.Close(); err != nil {
		res.Message = fmt.Sprintf("写入候选配置失败，未修改主配置（备份在 %s）: %v", backupPath, err)
		return res
	}

	if err := g.testMainConfigFile(tmpPath); err != nil {
		// Rollback: the main config was never replaced.
		res.Message = fmt.Sprintf("nginx -t 校验失败，已回滚（主配置未改动，备份保留在 %s）: %v", backupPath, err)
		return res
	}
	if err := os.Rename(tmpPath, main); err != nil {
		res.Message = fmt.Sprintf("替换主配置失败，已回滚（备份保留在 %s）: %v", backupPath, err)
		return res
	}
	_ = os.Chmod(main, a.perm)
	res.Applied = true
	res.Status = StreamIncludeReady
	if err := g.Reload(); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("nginx reload 失败: %v", err))
		res.Message = fmt.Sprintf("已写入受管 stream include 并通过 nginx -t，但 reload 失败，请手动 reload nginx（备份在 %s）: %v", backupPath, err)
		return res
	}
	res.Reloaded = true
	res.Message = fmt.Sprintf("已写入受管 stream include，nginx -t 通过并已 reload（备份在 %s）", backupPath)
	return res
}
