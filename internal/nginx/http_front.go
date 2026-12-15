package nginx

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"xray-panel-server/internal/models"
)

// Http front mode: nginx owns public 443 as an http server, terminates
// TLS per domain, and routes by location — xhttp/grpc inbounds via
// grpc_pass (h2c upstream), ws inbounds via proxy_pass + Upgrade, and
// subscription / API / panel / speedtest locations merged into the
// same server block, so they may share a domain with node inbounds
// (impossible in stream mode, where one SNI goes to one upstream).
// One managed file per domain in conf.d (<domain>.conf, the same name
// the stream-mode endpoint/panel files use); only the location block
// between the managed markers is generated, manual locations outside
// the markers are preserved verbatim across regenerations.
const (
	ManagedLocationsBegin = "# BEGIN xray-panel managed locations"
	ManagedLocationsEnd   = "# END xray-panel managed locations"
	// HTTPFrontMarker tags a conf.d file as an http-front aggregated
	// server, so stale-file cleanup and mode conversion can tell it
	// apart from stream-mode endpoint/panel files.
	HTTPFrontMarker = "# xray-panel http front mode"
)

// HTTPFrontSpec is everything one aggregated http 443 server serves.
type HTTPFrontSpec struct {
	Domain   string
	CertPath string
	KeyPath  string
	// Inbounds are the enabled domain-bound inbounds on this domain.
	Inbounds []models.Inbound
	// SubPath, when non-empty, exposes the subscription endpoint
	// under SubPath + "/" (already normalised, no trailing slash).
	SubPath string
	// ExposeAPI exposes /api/v1/ to the panel.
	ExposeAPI bool
	// Panel exposes location / to the panel (fallback; node and
	// endpoint ^~ locations win by longest prefix).
	Panel bool
	// SpeedtestSubPath/SpeedtestFilePath expose the exact speedtest
	// file location when both are set.
	SpeedtestSubPath  string
	SpeedtestFilePath string
	// PreservedManagedLocations, when set, is emitted verbatim inside
	// the managed markers instead of generated locations. Only the
	// CLI panel command uses it, to add a panel location to an
	// existing aggregated file without knowing the DB-side spec; the
	// next regular sync regenerates the block from the DB.
	PreservedManagedLocations string
}

// LocationEntry is one prefix (or exact) location competing for a
// server block, for prefix-conflict validation.
type LocationEntry struct {
	Prefix string
	Label  string
	// Exact marks an `location = path` entry; Prefix holds the path.
	Exact bool
	// Fallback marks location / (panel / manual fallback site): it
	// coexists with longer ^~ prefixes by design and only conflicts
	// with another root location.
	Fallback bool
	// Regex marks a regex/named manual location, skipped by the
	// prefix check (nginx evaluates ^~ before regex anyway).
	Regex bool
}

// validLocationPath rejects paths that would break out of an nginx
// location directive or never match as written (whitespace,
// delimiters, variables, percent-encoding — nginx matches the decoded
// URI — and dot segments, which nginx normalises away).
func validLocationPath(p string) bool {
	if p == "" || !strings.HasPrefix(p, "/") {
		return false
	}
	if strings.ContainsAny(p, " \t\r\n;{}$'\"\\#?%<>") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	if strings.Contains(p, "//") {
		return false
	}
	return true
}

// InboundLocationEntry returns the nginx location prefix an inbound
// is reached at in http front mode: xhttp path with a trailing slash
// (covering /<session>/<seq> sub-paths), /<serviceName>/ for grpc,
// and the ws path verbatim.
func InboundLocationEntry(inb models.Inbound) (LocationEntry, error) {
	label := fmt.Sprintf("入站 %s (%s)", inb.Tag, inb.Transport)
	switch inb.Transport {
	case models.TransportXHTTP:
		p := strings.TrimSpace(inb.Path)
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if !validLocationPath(p) || p == "/" {
			return LocationEntry{}, fmt.Errorf("%s 的 xhttp path %q 不合法，http 前置模式无法生成 location", label, inb.Path)
		}
		if !strings.HasSuffix(p, "/") {
			p += "/"
		}
		return LocationEntry{Prefix: p, Label: label}, nil
	case models.TransportGRPC:
		svc := strings.TrimSpace(inb.ServiceName)
		if svc == "" || strings.ContainsAny(svc, " \t\r\n;{}$'\"\\/<>#?%") {
			return LocationEntry{}, fmt.Errorf("%s 的 grpc serviceName %q 不合法，http 前置模式无法生成 location", label, inb.ServiceName)
		}
		return LocationEntry{Prefix: "/" + svc + "/", Label: label}, nil
	case models.TransportWS:
		p := strings.TrimSpace(inb.Path)
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if !validLocationPath(p) {
			return LocationEntry{}, fmt.Errorf("%s 的 ws path %q 不合法，http 前置模式无法生成 location", label, inb.Path)
		}
		return LocationEntry{Prefix: p, Label: label}, nil
	default:
		return LocationEntry{}, fmt.Errorf("%s 的传输 %q 不支持 http 前置模式 location", label, inb.Transport)
	}
}

// CheckLocationPrefixConflicts rejects location prefixes that are
// equal or where one is a prefix of the other. Nginx itself would
// pick the longest ^~ match, but for node paths that silently steals
// session sub-paths from the shorter inbound, so the panel refuses
// the ambiguity at save/generation time instead.
func CheckLocationPrefixConflicts(entries []LocationEntry) error {
	for i := 0; i < len(entries); i++ {
		for j := i + 1; j < len(entries); j++ {
			a, b := entries[i], entries[j]
			if a.Regex || b.Regex {
				continue
			}
			if a.Fallback || b.Fallback {
				if a.Prefix == "/" && b.Prefix == "/" {
					return fmt.Errorf("location 冲突: %s 与 %s 都占用根路径 /", a.Label, b.Label)
				}
				continue
			}
			conflict := false
			switch {
			case a.Exact && b.Exact:
				conflict = a.Prefix == b.Prefix
			case a.Exact:
				conflict = strings.HasPrefix(a.Prefix, b.Prefix)
			case b.Exact:
				conflict = strings.HasPrefix(b.Prefix, a.Prefix)
			default:
				conflict = strings.HasPrefix(a.Prefix, b.Prefix) || strings.HasPrefix(b.Prefix, a.Prefix)
			}
			if conflict {
				return fmt.Errorf("location 前缀冲突: %s (%s) 与 %s (%s) 互为前缀，请改 path/serviceName 使其互不包含", a.Label, a.Prefix, b.Label, b.Prefix)
			}
		}
	}
	return nil
}

// specLocationEntries lists the managed locations a spec generates.
func specLocationEntries(spec HTTPFrontSpec) ([]LocationEntry, error) {
	var entries []LocationEntry
	for _, inb := range spec.Inbounds {
		e, err := InboundLocationEntry(inb)
		if err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	if spec.ExposeAPI {
		entries = append(entries, LocationEntry{Prefix: "/api/v1/", Label: "API 反代"})
	}
	if spec.SubPath != "" {
		entries = append(entries, LocationEntry{Prefix: spec.SubPath + "/", Label: "订阅反代"})
	}
	if spec.SpeedtestSubPath != "" && spec.SpeedtestFilePath != "" {
		entries = append(entries, LocationEntry{Prefix: spec.SpeedtestSubPath + "/50mb.bin", Label: "测速文件", Exact: true})
	}
	if spec.Panel {
		entries = append(entries, LocationEntry{Prefix: "/", Label: "面板", Fallback: true})
	}
	return entries, nil
}

// DomainConfigPath is the managed conf.d file for one domain.
func (g *ConfigGenerator) DomainConfigPath(domain string) string {
	return filepath.Join(g.configDir, domain+".conf")
}

// IsManagedFile reports whether path carries the panel managed header.
func (g *ConfigGenerator) IsManagedFile(path string) bool {
	return g.isManagedFile(path)
}

func validNginxToken(v string) bool {
	return v != "" && !strings.ContainsAny(v, " \t\r\n;{}$'\"\\")
}

// RenderHTTPFrontConfig renders one aggregated http 443 server file
// body (without the managed header; callers prepend ManagedHeader).
// Manual locations outside the markers in the existing file are
// preserved; on conversion from a stream-mode file (no markers),
// location blocks the spec does not generate are carried over as
// manual locations with a warning. A manual (unmanaged) file at the
// target path is refused, never overwritten.
func (g *ConfigGenerator) RenderHTTPFrontConfig(spec HTTPFrontSpec) (string, []string, error) {
	domain := strings.TrimSpace(spec.Domain)
	if !validStreamDomain(domain) || strings.Contains(domain, "*") {
		return "", nil, fmt.Errorf("invalid domain %q for http front server", spec.Domain)
	}
	if !validNginxToken(spec.CertPath) || !validNginxToken(spec.KeyPath) {
		return "", nil, fmt.Errorf("域名 %s 缺少证书/私钥路径：http 前置模式由 nginx 在 443 终结 TLS，需要该域名的证书", domain)
	}
	entries, err := specLocationEntries(spec)
	if err != nil {
		return "", nil, err
	}
	if err := CheckLocationPrefixConflicts(entries); err != nil {
		return "", nil, fmt.Errorf("域名 %s: %w", domain, err)
	}

	var warnings []string
	manual := ""
	path := g.DomainConfigPath(domain)
	if existing, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(existing)) != "" {
		if !g.isManagedFile(path) {
			return "", nil, fmt.Errorf("文件 %s 已存在且不是面板受管文件（手动同域名 server），拒绝接管；请手动合并 location 或移走该文件", path)
		}
		content := string(existing)
		if strings.Contains(content, ManagedLocationsBegin) {
			manual = extractManualSegment(content)
		} else {
			known := map[string]bool{"/": true}
			for _, e := range entries {
				known[e.Prefix] = true
			}
			manual = extractUnknownLocationBlocks(content, known)
			if manual != "" {
				warnings = append(warnings, fmt.Sprintf("域名 %s 的旧受管文件中有面板未生成的 location，已作为手动 location 保留在标记外，请核对", domain))
			}
		}
	}
	if manual != "" {
		if err := validateManualSegment(manual); err != nil {
			return "", nil, fmt.Errorf("域名 %s 的手动 location 段不合法: %w", domain, err)
		}
		manualEntries := manualLocationEntries(manual)
		if err := CheckLocationPrefixConflicts(append(append([]LocationEntry{}, entries...), manualEntries...)); err != nil {
			return "", nil, fmt.Errorf("域名 %s: %w", domain, err)
		}
	}

	var b strings.Builder
	b.WriteString(HTTPFrontMarker + ": nginx terminates TLS on 443 and routes by location\n")
	b.WriteString("# (xhttp/grpc via grpc_pass h2c, ws via proxy_pass Upgrade, xray plaintext on loopback).\n")
	b.WriteString("# Manual locations OUTSIDE the managed marker block are kept verbatim on regeneration;\n")
	b.WriteString("# locations INSIDE the markers are generated from the panel, do not edit them.\n")
	fmt.Fprintf(&b, "server {\n    listen 80;\n    listen [::]:80;\n    server_name %s;\n    return 301 https://$host$request_uri;\n}\n\n", domain)
	b.WriteString("server {\n")
	b.WriteString("    listen 443 ssl;\n    listen [::]:443 ssl;\n    http2 on;\n")
	fmt.Fprintf(&b, "    server_name %s;\n\n", domain)
	fmt.Fprintf(&b, "    ssl_certificate %s;\n    ssl_certificate_key %s;\n", spec.CertPath, spec.KeyPath)
	b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ciphers HIGH:!aNULL:!MD5;\n    ssl_prefer_server_ciphers on;\n    ssl_session_cache shared:SSL:10m;\n    ssl_session_timeout 10m;\n\n")
	// packet-up bodies and stream-up long POSTs must not hit the 1m default.
	b.WriteString("    client_max_body_size 0;\n\n")
	b.WriteString("    add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n")
	if spec.Panel {
		b.WriteString("    add_header X-Frame-Options \"SAMEORIGIN\" always;\n    add_header X-Content-Type-Options \"nosniff\" always;\n    add_header X-XSS-Protection \"1; mode=block\" always;\n")
	}
	b.WriteString("\n    " + ManagedLocationsBegin + "\n")
	if spec.PreservedManagedLocations != "" {
		b.WriteString(indentBlock(strings.TrimRight(spec.PreservedManagedLocations, "\n"), "    ") + "\n")
	} else {
		b.WriteString(g.renderManagedLocations(spec))
	}
	b.WriteString("    " + ManagedLocationsEnd + "\n")
	if manual != "" {
		b.WriteString("\n" + indentBlock(manual, "    ") + "\n")
	}
	if !spec.Panel && !manualHasRootLocation(manual) {
		b.WriteString("\n    location / {\n        return 404;\n    }\n")
	}
	b.WriteString("}\n")
	return b.String(), warnings, nil
}

// renderManagedLocations renders the generated location blocks for a
// spec, inbounds first (sorted by prefix for byte-stable output),
// then API / subscription / speedtest / panel.
func (g *ConfigGenerator) renderManagedLocations(spec HTTPFrontSpec) string {
	type inboundLoc struct {
		entry LocationEntry
		inb   models.Inbound
	}
	var locs []inboundLoc
	for _, inb := range spec.Inbounds {
		e, err := InboundLocationEntry(inb)
		if err != nil {
			continue // validated by caller
		}
		locs = append(locs, inboundLoc{e, inb})
	}
	sort.Slice(locs, func(i, j int) bool { return locs[i].entry.Prefix < locs[j].entry.Prefix })

	var b strings.Builder
	for _, loc := range locs {
		inb := loc.inb
		switch inb.Transport {
		case models.TransportXHTTP, models.TransportGRPC:
			fmt.Fprintf(&b, "    # %s (%s)\n", inb.Tag, inb.Transport)
			fmt.Fprintf(&b, "    location ^~ %s {\n", loc.entry.Prefix)
			fmt.Fprintf(&b, "        grpc_pass grpc://127.0.0.1:%d;\n", inb.Port)
			b.WriteString("        grpc_set_header Host $host;\n")
			b.WriteString("        grpc_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
			b.WriteString("        grpc_set_header CF-Connecting-IP $http_cf_connecting_ip;\n")
			b.WriteString("        grpc_connect_timeout 5s;\n")
			// Default 60s would kill idle long connections; align with
			// the stream-mode proxy_timeout 2h.
			b.WriteString("        grpc_read_timeout 2h;\n")
			b.WriteString("        grpc_send_timeout 2h;\n")
			b.WriteString("        grpc_buffer_size 64k;\n")
			b.WriteString("        grpc_socket_keepalive on;\n")
			b.WriteString("        client_max_body_size 0;\n")
			b.WriteString("    }\n")
		case models.TransportWS:
			fmt.Fprintf(&b, "    # %s (ws)\n", inb.Tag)
			fmt.Fprintf(&b, "    location ^~ %s {\n", loc.entry.Prefix)
			fmt.Fprintf(&b, "        proxy_pass http://127.0.0.1:%d;\n", inb.Port)
			b.WriteString("        proxy_http_version 1.1;\n")
			b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
			b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
			b.WriteString("        proxy_set_header Host $host;\n")
			b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
			b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
			b.WriteString("        proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;\n")
			b.WriteString("        proxy_buffering off;\n")
			b.WriteString("        proxy_cache off;\n")
			b.WriteString("        proxy_connect_timeout 5s;\n")
			b.WriteString("        proxy_read_timeout 2h;\n")
			b.WriteString("        proxy_send_timeout 2h;\n")
			b.WriteString("        proxy_socket_keepalive on;\n")
			b.WriteString("        client_max_body_size 0;\n")
			b.WriteString("    }\n")
		}
	}
	if spec.ExposeAPI {
		b.WriteString(renderAPILocation(g.panelTarget()))
	}
	if spec.SubPath != "" {
		b.WriteString(renderSubLocation(spec.SubPath, g.panelTarget()))
	}
	if spec.SpeedtestSubPath != "" && spec.SpeedtestFilePath != "" {
		b.WriteString(renderSpeedtestLocation(spec.SpeedtestSubPath, spec.SpeedtestFilePath))
	}
	if spec.Panel {
		b.WriteString(renderPanelLocation(g.panelTarget()))
	}
	return b.String()
}

func renderAPILocation(panelTarget string) string {
	return fmt.Sprintf(`    # Control-plane API reverse proxy (HTTPS / CDN compatible, SSE buffering disabled)
    location ^~ /api/v1/ {
        proxy_pass http://%s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 1h;
        client_max_body_size 32m;
    }
`, panelTarget)
}

func renderSubLocation(subPath, panelTarget string) string {
	return fmt.Sprintf(`    # Public subscription endpoint proxy
    location ^~ %s/ {
        proxy_pass http://%s;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
`, subPath, panelTarget)
}

func renderSpeedtestLocation(subPath, filePath string) string {
	return fmt.Sprintf(`    # Speedtest origin 50MB file
    location = %s/50mb.bin {
        alias %s;
        gzip off;
        add_header Cache-Control "no-store";
        add_header Access-Control-Allow-Origin "*";
    }
`, subPath, filePath)
}

func renderPanelLocation(panelTarget string) string {
	return fmt.Sprintf(`    # Panel reverse proxy (fallback; node/endpoint locations win by longest prefix)
    location / {
        proxy_pass http://%s;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }
`, panelTarget)
}

// indentBlock prefixes every non-empty line that does not already
// start with the indent. Manual segments are stored de-indented by
// one level on extraction so repeated renders are byte-stable.
func indentBlock(s, indent string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			lines[i] = ""
			continue
		}
		if !strings.HasPrefix(line, indent) {
			lines[i] = indent + line
		}
	}
	return strings.Join(lines, "\n")
}

func dedentBlock(s string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimPrefix(line, "    ")
	}
	return strings.Join(lines, "\n")
}

// extractManualSegment returns the manual segment of an http-front
// file: everything inside the 443 server after the END marker, minus
// the generated default `location / { return 404; }`, de-indented.
func extractManualSegment(content string) string {
	lines := strings.Split(content, "\n")
	endIdx := -1
	for i, line := range lines {
		if strings.Contains(line, ManagedLocationsEnd) {
			endIdx = i
			break
		}
	}
	if endIdx < 0 {
		return ""
	}
	var seg []string
	depth := 1 // inside the server block
	for _, line := range lines[endIdx+1:] {
		if depth+braceDelta(line) <= 0 {
			break // server close brace
		}
		depth += braceDelta(line)
		seg = append(seg, line)
	}
	manual := dedentBlock(strings.Join(seg, "\n"))
	manual = removeDefault404Location(manual)
	return strings.Trim(manual, "\n")
}

// removeDefault404Location strips the generated fallback block so it
// is not mistaken for a manual root location on regeneration.
func removeDefault404Location(s string) string {
	lines := strings.Split(s, "\n")
	var out []string
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "location / {" &&
			i+2 < len(lines) &&
			strings.TrimSpace(lines[i+1]) == "return 404;" &&
			strings.TrimSpace(lines[i+2]) == "}" {
			i += 2
			continue
		}
		out = append(out, lines[i])
	}
	return strings.Join(out, "\n")
}

// HasManualLocations reports whether an http-front file body carries
// a non-empty manual segment (used for switch-back loss warnings).
func HasManualLocations(content string) bool {
	return strings.TrimSpace(extractManualSegment(content)) != ""
}

// extractUnknownLocationBlocks carries location blocks a spec does
// not generate out of a stream-mode managed file (conversion path).
func extractUnknownLocationBlocks(content string, known map[string]bool) string {
	nodes, err := parseNginxConfig(content)
	if err != nil {
		return ""
	}
	var blocks []string
	for _, srv := range nodes {
		if !srv.block || srv.name != "server" {
			continue
		}
		for _, child := range srv.children {
			if !child.block || child.name != "location" || len(child.args) == 0 {
				continue
			}
			path := child.args[len(child.args)-1]
			if known[path] {
				continue
			}
			if child.closeBrace < 0 || child.start < 0 || child.closeBrace+1 > len(content) {
				continue
			}
			blocks = append(blocks, dedentBlock(strings.TrimRight(content[child.start:child.closeBrace+1], " \t")))
		}
	}
	return strings.Join(blocks, "\n")
}

// validateManualSegment rejects server-level directives that would
// break the aggregated server (listen/server_name/ssl/http2 are
// generated); location blocks and other directives pass through.
func validateManualSegment(manual string) error {
	nodes, err := parseNginxConfig("server {\n" + manual + "\n}\n")
	if err != nil {
		return fmt.Errorf("解析失败: %v", err)
	}
	if len(nodes) == 0 {
		return nil
	}
	for _, child := range nodes[0].children {
		if child.block {
			if child.name == "server" {
				return fmt.Errorf("手动段里不能嵌套 server 块")
			}
			continue
		}
		switch child.name {
		case "listen", "server_name", "ssl_certificate", "ssl_certificate_key", "http2":
			return fmt.Errorf("手动段里不能写 %s（由面板生成），请只保留 location 等手动配置", child.name)
		}
	}
	return nil
}

// manualLocationEntries parses location directives out of a manual
// segment for prefix-conflict checks.
func manualLocationEntries(manual string) []LocationEntry {
	nodes, err := parseNginxConfig("server {\n" + manual + "\n}\n")
	if err != nil || len(nodes) == 0 {
		return nil
	}
	var entries []LocationEntry
	for _, child := range nodes[0].children {
		if !child.block || child.name != "location" || len(child.args) == 0 {
			continue
		}
		path := child.args[len(child.args)-1]
		modifier := ""
		if len(child.args) > 1 {
			modifier = child.args[0]
		}
		e := LocationEntry{Prefix: path, Label: "手动 location " + path}
		switch modifier {
		case "=":
			e.Exact = true
		case "~", "~*":
			e.Regex = true
		}
		if strings.HasPrefix(path, "@") {
			e.Regex = true
		}
		if path == "/" && modifier == "" {
			e.Fallback = true
		}
		entries = append(entries, e)
	}
	return entries
}

func manualHasRootLocation(manual string) bool {
	for _, e := range manualLocationEntries(manual) {
		if e.Prefix == "/" && !e.Exact && !e.Regex {
			return true
		}
	}
	return false
}

// --- manual server scanning -------------------------------------------

type httpServerInfo struct {
	names  []string
	listen []string // raw listen args joined, e.g. "443 ssl"
	file   string
	manual bool
}

// listenPort extracts the TCP port from a listen directive's args,
// or "" for unix/variable/service-name forms.
func listenPort(args []string) string {
	if len(args) == 0 {
		return ""
	}
	for _, a := range args[1:] {
		if strings.EqualFold(a, "udp") || strings.EqualFold(a, "quic") {
			return ""
		}
	}
	addr := args[0]
	if strings.Contains(addr, "$") || strings.HasPrefix(addr, "unix:") {
		return ""
	}
	port := addr
	if idx := strings.LastIndex(addr, ":"); idx >= 0 {
		port = addr[idx+1:]
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return port
}

func serverInfoFromNode(srv *nginxNode, file string, manual bool) httpServerInfo {
	info := httpServerInfo{file: file, manual: manual}
	for _, child := range srv.children {
		if child.block {
			continue
		}
		switch child.name {
		case "server_name":
			info.names = append(info.names, child.args...)
		case "listen":
			info.listen = append(info.listen, strings.Join(child.args, " "))
		}
	}
	return info
}

// scanConfDServers parses every conf.d/*.conf top-level server block.
func (g *ConfigGenerator) scanConfDServers() []httpServerInfo {
	var out []httpServerInfo
	entries, err := os.ReadDir(g.configDir)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		path := filepath.Join(g.configDir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		nodes, err := parseNginxConfig(string(data))
		if err != nil {
			continue
		}
		manual := !g.isManagedFile(path)
		for _, srv := range nodes {
			if srv.block && srv.name == "server" {
				out = append(out, serverInfoFromNode(srv, path, manual))
			}
		}
	}
	return out
}

// scanMainConfigServers returns http/stream/mail servers reachable
// from the main config, recursively expanding includes
// (sites-enabled/*, conf.d/*.conf, stream.d/*.conf), grouped by
// context. Managed files are excluded by the scanner.
func (g *ConfigGenerator) scanMainConfigServers() map[string][]httpServerInfo {
	out := map[string][]httpServerInfo{}
	for _, srv := range g.scanMainConfigIncludes().servers {
		out[srv.context] = append(out[srv.context], srv.info)
	}
	return out
}

// ManualSameDomain443Conflicts lists manual http servers (conf.d
// unmanaged files and main-config http servers) that already listen
// on 443 for one of the given domains. Taking over such a domain
// would duplicate the server_name on 443, so generation/precheck
// refuse instead of overwriting hand-written config.
func (g *ConfigGenerator) ManualSameDomain443Conflicts(domains []string) []string {
	want := make(map[string]bool, len(domains))
	for _, d := range domains {
		want[strings.ToLower(strings.TrimSpace(d))] = true
	}
	var conflicts []string
	scan := func(infos []httpServerInfo) {
		for _, info := range infos {
			if !info.manual {
				continue
			}
			on443 := false
			for _, l := range info.listen {
				if listenPort(strings.Fields(l)) == "443" {
					on443 = true
				}
			}
			if !on443 {
				continue
			}
			for _, name := range info.names {
				if want[strings.ToLower(name)] {
					conflicts = append(conflicts, fmt.Sprintf("手动 http server %s 已在 443 监听域名 %s，拒绝接管同域名（请手动合并 location 或改名）", info.file, name))
				}
			}
		}
	}
	seen := map[string]bool{}
	dedupe := func(infos []httpServerInfo) []httpServerInfo {
		var out []httpServerInfo
		for _, info := range infos {
			key := info.file + "|" + strings.Join(info.names, ",") + "|" + strings.Join(info.listen, ",")
			if resolved, err := filepath.EvalSymlinks(info.file); err == nil {
				key = resolved + "|" + strings.Join(info.names, ",") + "|" + strings.Join(info.listen, ",")
			}
			if !seen[key] {
				seen[key] = true
				out = append(out, info)
			}
		}
		return out
	}
	scan(dedupe(g.scanConfDServers()))
	scan(dedupe(g.scanMainConfigServers()["http"]))
	return conflicts
}

// Listen443Conflicts reports 443 listeners that collide with the
// target front mode. See Listen443Scan.
func (g *ConfigGenerator) Listen443Conflicts(mode models.FrontMode) []string {
	conflicts, _ := g.Listen443Scan(mode)
	return conflicts
}

// Listen443Scan reports definite 443 conflicts for the target front
// mode plus undecidable-scan warnings. The口径 inverts by mode: in
// stream mode any http 443 server collides with the stream listener;
// in http mode http 443 is the expected shape and a stream 443
// server is the collision. The main config is scanned recursively
// through its includes (sites-enabled/* included), so a manual site
// is reported with file:line instead of an "未扫描" guess. Managed
// files are excluded (the plan replaces them); manual conf.d and
// unmanaged stream.d files not reachable via include are checked
// too, deduped against the include scan.
func (g *ConfigGenerator) Listen443Scan(mode models.FrontMode) (conflicts, warnings []string) {
	conflicts, warnings = g.scanMainConfigIncludes().conflictsFor(mode)
	seen := map[string]bool{}
	for _, c := range conflicts {
		seen[c] = true
	}
	add := func(context string, infos []httpServerInfo) {
		for _, info := range infos {
			for _, l := range info.listen {
				if listenPort(strings.Fields(l)) != "443" {
					continue
				}
				msg := fmt.Sprintf("%s %s listen %s 占用 443，与 %s 前置模式冲突", context, info.file, l, mode)
				// Dedupe against the include scan, which reports the
				// same listener as file:line.
				dup := false
				for _, c := range conflicts {
					if strings.HasPrefix(c, info.file+":") && strings.Contains(c, "listen "+l+" ") {
						dup = true
						break
					}
				}
				if !dup && !seen[msg] {
					seen[msg] = true
					conflicts = append(conflicts, msg)
				}
			}
		}
	}
	if mode == models.FrontModeStream {
		var manual []httpServerInfo
		for _, info := range g.scanConfDServers() {
			if info.manual {
				manual = append(manual, info)
			}
		}
		add("手动 conf.d http server", manual)
	}
	// Unmanaged stream.d files with a 443 server collide in both modes.
	if entries, err := os.ReadDir(g.streamDir); err == nil {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") && e.Name() != StreamConfigFileName {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			path := filepath.Join(g.streamDir, name)
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			nodes, err := parseNginxConfig(string(data))
			if err != nil {
				continue
			}
			for _, srv := range nodes {
				if srv.block && srv.name == "server" {
					add("stream.d 手动 server", []httpServerInfo{serverInfoFromNode(srv, path, true)})
				}
			}
		}
	}
	return conflicts, warnings
}

// --- panel discovery ---------------------------------------------------

// PanelDiscovery is a panel location found in an existing managed
// conf.d file. The panel domain has no DB row (CLI-generated), so
// sync discovers it from disk and folds it into the aggregated spec;
// deleting the file is how the panel domain is removed.
type PanelDiscovery struct {
	Domain     string
	CertPath   string
	KeyPath    string
	File       string
	Aggregated bool // file already is an http-front aggregated server
}

// DiscoverPanelDomains scans managed conf.d files for a panel
// location / proxying to the panel listen address.
func (g *ConfigGenerator) DiscoverPanelDomains() map[string]PanelDiscovery {
	out := map[string]PanelDiscovery{}
	entries, err := os.ReadDir(g.configDir)
	if err != nil {
		return out
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		path := filepath.Join(g.configDir, name)
		if !g.isManagedFile(path) {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		content := string(data)
		nodes, err := parseNginxConfig(content)
		if err != nil {
			continue
		}
		for _, srv := range nodes {
			if !srv.block || srv.name != "server" {
				continue
			}
			info := serverInfoFromNode(srv, path, false)
			if len(info.names) == 0 {
				continue
			}
			cert, key := "", ""
			isPanel := false
			for _, child := range srv.children {
				if child.block {
					if child.name == "location" && len(child.args) == 1 && child.args[0] == "/" {
						if g.locationProxiesToPanel(content, child) {
							isPanel = true
						}
					}
					continue
				}
				switch child.name {
				case "ssl_certificate":
					if len(child.args) > 0 {
						cert = child.args[0]
					}
				case "ssl_certificate_key":
					if len(child.args) > 0 {
						key = child.args[0]
					}
				}
			}
			if !isPanel {
				continue
			}
			domain := info.names[0]
			key2 := strings.ToLower(domain)
			if _, exists := out[key2]; !exists {
				out[key2] = PanelDiscovery{
					Domain: domain, CertPath: cert, KeyPath: key, File: path,
					Aggregated: strings.Contains(content, HTTPFrontMarker),
				}
			}
		}
	}
	return out
}

// locationProxiesToPanel reports whether a location / block proxies
// to the panel: exact panel target match, or a loopback proxy in a
// file carrying the panel template's X-Frame-Options header (covers
// a panel listen change since the file was generated).
func (g *ConfigGenerator) locationProxiesToPanel(content string, loc *nginxNode) bool {
	for _, child := range loc.children {
		if child.block || child.name != "proxy_pass" || len(child.args) == 0 {
			continue
		}
		target := strings.TrimPrefix(child.args[0], "http://")
		target = strings.TrimSuffix(target, "/")
		if target == g.panelTarget() {
			return true
		}
		if (strings.HasPrefix(target, "127.0.0.1:") || strings.HasPrefix(target, "[::1]:")) &&
			strings.Contains(content, "X-Frame-Options") {
			return true
		}
	}
	return false
}

// ManagedConfDFiles lists managed conf.d/*.conf paths, sorted.
func (g *ConfigGenerator) ManagedConfDFiles() []string {
	var out []string
	entries, err := os.ReadDir(g.configDir)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		p := filepath.Join(g.configDir, e.Name())
		if g.isManagedFile(p) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// FileContainsMarker reports whether a file contains the marker text.
func FileContainsMarker(path, marker string) bool {
	data, err := os.ReadFile(path)
	return err == nil && strings.Contains(string(data), marker)
}

// ExtractManagedLocations returns the verbatim content between the
// managed location markers, or "" when absent.
func ExtractManagedLocations(content string) string {
	lines := strings.Split(content, "\n")
	var inner []string
	in := false
	for _, line := range lines {
		switch {
		case strings.Contains(line, ManagedLocationsBegin):
			in = true
		case strings.Contains(line, ManagedLocationsEnd):
			return strings.Join(inner, "\n")
		case in:
			inner = append(inner, line)
		}
	}
	return ""
}

// ManualLocationPrefixes returns, per http-front aggregated file,
// the manual location prefixes outside the managed markers. The
// front-mode precheck warns these are lost when switching back to
// stream (stream files have nowhere to keep http locations).
func (g *ConfigGenerator) ManualLocationPrefixes() map[string][]string {
	out := map[string][]string{}
	for _, path := range g.ManagedConfDFiles() {
		data, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(data), HTTPFrontMarker) {
			continue
		}
		manual := extractManualSegment(string(data))
		if strings.TrimSpace(manual) == "" {
			continue
		}
		var prefixes []string
		for _, e := range manualLocationEntries(manual) {
			prefixes = append(prefixes, e.Prefix)
		}
		if len(prefixes) == 0 {
			prefixes = []string{"(手动段)"}
		}
		out[path] = prefixes
	}
	return out
}
