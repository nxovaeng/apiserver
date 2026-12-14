package nginx

import (
	"os"
	"regexp"
	"strings"

	applogger "xray-panel-server/internal/logger"
)

// Markers delimiting the auto-generated routes inside the stream map.
// Entries outside the markers are manual: preserved verbatim (order and
// comments included) across regenerations. Entries inside are replaced
// wholesale with the current panel routes.
const (
	managedRoutesBegin = "# BEGIN xray-panel managed routes"
	managedRoutesEnd   = "# END xray-panel managed routes"
)

// LastStreamWarnings returns warnings from the most recent
// GenerateStreamConfig call (manual/auto route conflicts, unparseable
// manual lines kept as-is). Callers with a warnings channel (proxy
// enable) surface them; they are also logged.
func (g *ConfigGenerator) LastStreamWarnings() []string {
	return append([]string(nil), g.lastStreamWarnings...)
}

var streamMapEntryRe = regexp.MustCompile(`^(\S+)\s+(\S+);(\s*#.*)?$`)

// mergeManualStreamRoutes reads the existing stream file, extracts manual
// map entries (outside the managed markers; in a legacy file without
// markers, entries not identical to a current auto route), and returns
// them as a block to re-emit plus the auto routes to keep. A manual entry
// whose domain collides with an auto route at a different upstream wins:
// the auto route is dropped and a warning recorded, because silently
// overwriting a hand-written route is exactly what the markers exist to
// prevent, and a duplicate map key would make nginx refuse to load.
func (g *ConfigGenerator) mergeManualStreamRoutes(auto []streamRouteData) (string, []streamRouteData) {
	g.lastStreamWarnings = nil
	warn := func(msg string) {
		applogger.Warn("%s", msg)
		g.lastStreamWarnings = append(g.lastStreamWarnings, msg)
	}

	data, err := os.ReadFile(g.StreamConfigPath())
	if err != nil {
		return "", auto // first generation: nothing manual to preserve
	}
	body := extractStreamMapBody(string(data))
	if body == nil {
		if strings.TrimSpace(string(data)) != "" {
			warn("stream 配置文件存在但未找到 $ssl_preread_server_name map 段，已按面板路由重新生成；手动 stream server 请另建 stream.d 文件")
		}
		return "", auto
	}

	autoByKey := make(map[string]string, len(auto))
	for _, r := range auto {
		autoByKey[strings.ToLower(r.Domain)] = r.Upstream
	}
	droppedAuto := make(map[string]bool)
	manualKeys := make(map[string]bool)

	var manual []string
	inManaged := false
	for _, line := range body {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.Contains(trimmed, managedRoutesBegin):
			inManaged = true
			continue
		case strings.Contains(trimmed, managedRoutesEnd):
			inManaged = false
			continue
		case inManaged:
			continue // replaced wholesale below
		case trimmed == "hostnames;":
			continue // template emits it
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
			manual = append(manual, line) // comments/blank lines keep position
			continue
		}
		m := streamMapEntryRe.FindStringSubmatch(trimmed)
		if m == nil {
			warn("stream map 中无法解析的行已原样保留在手动区: " + trimmed)
			manual = append(manual, line)
			continue
		}
		key, upstream := strings.ToLower(m[1]), m[2]
		if autoUpstream, ok := autoByKey[key]; ok {
			if autoUpstream == upstream {
				continue // legacy unmarked auto entry: now lives in managed block
			}
			if !droppedAuto[key] {
				droppedAuto[key] = true
				warn("stream map 手动条目 " + m[1] + " -> " + upstream + " 与面板自动路由 " + autoUpstream + " 冲突，保留手动条目、跳过自动路由")
			}
		}
		if manualKeys[key] {
			warn("stream map 手动区存在重复域名条目 " + m[1] + "，已原样保留，nginx 可能拒绝加载，请手动清理")
		}
		manualKeys[key] = true
		manual = append(manual, line)
	}

	// Trim blank lines at the edges so repeated syncs are byte-stable.
	for len(manual) > 0 && strings.TrimSpace(manual[0]) == "" {
		manual = manual[1:]
	}
	for len(manual) > 0 && strings.TrimSpace(manual[len(manual)-1]) == "" {
		manual = manual[:len(manual)-1]
	}

	kept := auto[:0]
	for _, r := range auto {
		if !droppedAuto[strings.ToLower(r.Domain)] {
			kept = append(kept, r)
		}
	}
	if len(manual) == 0 {
		return "", kept
	}
	return strings.Join(manual, "\n") + "\n", kept
}

// extractStreamMapBody returns the lines inside the
// `map $ssl_preread_server_name ... { ... }` block, or nil if absent.
// Brace counting skips comments and quoted strings; regex keys with
// quantifier braces (e.g. ~^a{2}\.example\.com$) would miscount, in
// which case extraction stops early and later lines are treated as
// outside the map — such keys are rare and the failure mode is a
// warning plus regeneration, not silent loss of managed routes.
func extractStreamMapBody(content string) []string {
	lines := strings.Split(content, "\n")
	start := -1
	depth := 0
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if start < 0 {
			if strings.HasPrefix(trimmed, "map ") && strings.Contains(trimmed, "$ssl_preread_server_name") && strings.Contains(trimmed, "{") {
				start = i
				depth = braceDelta(line)
				if depth <= 0 {
					return []string{}
				}
			}
			continue
		}
		if depth+braceDelta(line) <= 0 {
			return lines[start+1 : i]
		}
		depth += braceDelta(line)
	}
	return nil
}

func braceDelta(line string) int {
	delta := 0
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			inQuote = c
		case '#':
			return delta
		case '{':
			delta++
		case '}':
			delta--
		}
	}
	return delta
}

// ManualStreamEntries returns the manual map entry lines (outside
// the managed markers) in the current stream file, for the
// front-mode precheck: switching to http keeps them in the file but
// no stream server references the map any more.
func (g *ConfigGenerator) ManualStreamEntries() []string {
	data, err := os.ReadFile(g.StreamConfigPath())
	if err != nil {
		return nil
	}
	body := extractStreamMapBody(string(data))
	if body == nil {
		return nil
	}
	var entries []string
	inManaged := false
	for _, line := range body {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.Contains(trimmed, managedRoutesBegin):
			inManaged = true
		case strings.Contains(trimmed, managedRoutesEnd):
			inManaged = false
		case inManaged, trimmed == "", trimmed == "hostnames;", strings.HasPrefix(trimmed, "#"):
		default:
			entries = append(entries, trimmed)
		}
	}
	return entries
}
