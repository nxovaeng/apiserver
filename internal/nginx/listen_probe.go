package nginx

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"xray-panel-server/internal/models"
)

// Live 443 listener evidence.
//
// Config scanning says who *would* listen on 443; the socket table
// says who *does*. The two together distinguish the cases that used
// to collapse into one vague warning:
//   - nginx holds 443 and the scan confirms an opposing listener in
//     config -> definite conflict (file:line + pid).
//   - nginx holds 443 and the scan is clean -> the current front
//     mode's own listener, expected; a switch restarts nginx and
//     rebinds. Not a conflict.
//   - nginx holds 443 but the scan has undecidable items -> warning,
//     occupancy type unconfirmed, nginx -t remains the backstop.
//   - a non-nginx process holds 443 -> switching will fail to bind;
//     definite conflict naming the process.
//   - probe unavailable (no ss, no /proc, no permission) -> degrade
//     to a warning, never block on the probe itself.

// Port443Listener is one TCP listener on port 443.
type Port443Listener struct {
	Address string // as reported, e.g. 0.0.0.0:443, [::]:443, *:443
	Family  string // "ipv4" | "ipv6"
	Process string // "" when unknown (no permission)
	PID     int    // 0 when unknown
}

func (l Port443Listener) describe() string {
	proc := l.Process
	if proc == "" {
		proc = "未知进程"
	}
	if l.PID > 0 {
		return fmt.Sprintf("%s %s（%s, pid %d）", l.Address, l.Family, proc, l.PID)
	}
	return fmt.Sprintf("%s %s（%s）", l.Address, l.Family, proc)
}

// Listen443Probe is the socket-table query result. Skipped means the
// probe was not run (non-system config paths in tests); Err means it
// ran and failed — both degrade, neither blocks.
type Listen443Probe struct {
	Listeners []Port443Listener
	Source    string // "ss" | "/proc/net/tcp"
	Skipped   bool
	Err       string
}

// SetListen443ProbeFunc overrides the live 443 probe (tests).
func (g *ConfigGenerator) SetListen443ProbeFunc(fn func() Listen443Probe) {
	g.listen443Probe = fn
}

// Probe443Listeners queries the current TCP 443 listeners. Against
// non-system config paths (tests, sandboxes) it skips unless a probe
// was injected, so temp-dir tests never inspect the host.
func (g *ConfigGenerator) Probe443Listeners() Listen443Probe {
	if g.listen443Probe != nil {
		return g.listen443Probe()
	}
	if filepath.Clean(g.configDir) != "/etc/nginx/conf.d" &&
		filepath.Clean(g.MainConfig()) != DefaultMainConfig {
		return Listen443Probe{Skipped: true}
	}
	if out, err := runSS443(); err == nil {
		return Listen443Probe{Listeners: parseSS443(out), Source: "ss"}
	}
	listeners, err := procNetTCP443()
	if err != nil {
		return Listen443Probe{Err: fmt.Sprintf("ss 不可用且 /proc/net/tcp 读取失败: %v", err)}
	}
	return Listen443Probe{Listeners: listeners, Source: "/proc/net/tcp"}
}

func runSS443() (string, error) {
	path, err := exec.LookPath("ss")
	if err != nil {
		return "", err
	}
	cmd := exec.Command(path, "-ltnp")
	done := make(chan error, 1)
	var out []byte
	go func() {
		var runErr error
		out, runErr = cmd.Output()
		done <- runErr
	}()
	select {
	case err := <-done:
		return string(out), err
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		return "", fmt.Errorf("ss -ltnp 超时")
	}
}

var ssUsersRe = regexp.MustCompile(`users:\(\("([^"]+)",pid=(\d+)`)

// parseSS443 extracts port-443 TCP listeners from `ss -ltnp` output.
func parseSS443(out string) []Port443Listener {
	var listeners []Port443Listener
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "LISTEN" {
			continue
		}
		local := fields[3]
		if !strings.HasSuffix(local, ":443") {
			continue
		}
		l := Port443Listener{Address: local, Family: "ipv4"}
		if strings.HasPrefix(local, "[") {
			l.Family = "ipv6"
		}
		if m := ssUsersRe.FindStringSubmatch(line); m != nil {
			l.Process = m[1]
			l.PID, _ = strconv.Atoi(m[2])
		}
		listeners = append(listeners, l)
	}
	return listeners
}

// procNetTCP443 parses /proc/net/tcp{,6} for LISTEN sockets on 443
// and best-effort maps socket inodes to processes via /proc/*/fd.
func procNetTCP443() ([]Port443Listener, error) {
	type sock struct {
		addr   string
		family string
		inode  string
	}
	var socks []sock
	var lastErr error
	readAny := false
	for _, tc := range []struct{ path, family string }{
		{"/proc/net/tcp", "ipv4"}, {"/proc/net/tcp6", "ipv6"},
	} {
		raw, err := os.ReadFile(tc.path)
		if err != nil {
			lastErr = err
			continue
		}
		readAny = true
		for _, line := range strings.Split(string(raw), "\n")[1:] {
			fields := strings.Fields(line)
			// sl local rem st tx:rx tr:tm retrnsmt uid timeout inode
			if len(fields) < 10 || fields[3] != "0A" { // 0A = LISTEN
				continue
			}
			local := fields[1]
			colon := strings.LastIndex(local, ":")
			if colon < 0 || local[colon+1:] != "01BB" { // 443 hex
				continue
			}
			ip := decodeProcIP(local[:colon], tc.family)
			addr := ip + ":443"
			if tc.family == "ipv6" {
				addr = "[" + ip + "]:443"
			}
			socks = append(socks, sock{addr: addr, family: tc.family, inode: fields[9]})
		}
	}
	if !readAny {
		return nil, lastErr
	}
	owners := procSocketOwners()
	listeners := make([]Port443Listener, 0, len(socks))
	for _, s := range socks {
		l := Port443Listener{Address: s.addr, Family: s.family}
		if owner, ok := owners[s.inode]; ok {
			l.Process, l.PID = owner.process, owner.pid
		}
		listeners = append(listeners, l)
	}
	return listeners, nil
}

func decodeProcIP(hexIP, family string) string {
	raw := make([]byte, 0, len(hexIP)/2)
	for i := 0; i+2 <= len(hexIP); i += 2 {
		b, err := strconv.ParseUint(hexIP[i:i+2], 16, 8)
		if err != nil {
			return hexIP
		}
		raw = append(raw, byte(b))
	}
	if family == "ipv4" && len(raw) == 4 {
		return net.IPv4(raw[3], raw[2], raw[1], raw[0]).String()
	}
	if family == "ipv6" && len(raw) == 16 {
		// /proc/net/tcp6 prints four 32-bit words, each byte-reversed.
		ip := make(net.IP, 16)
		for w := 0; w < 4; w++ {
			for b := 0; b < 4; b++ {
				ip[w*4+b] = raw[w*4+3-b]
			}
		}
		return ip.String()
	}
	return hexIP
}

type procOwner struct {
	process string
	pid     int
}

// procSocketOwners maps socket inode -> owning process by scanning
// /proc/*/fd. Permission failures just leave owners unknown.
func procSocketOwners() map[string]procOwner {
	owners := map[string]procOwner{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return owners
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		fdDir := filepath.Join("/proc", e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		comm := ""
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			if _, dup := owners[inode]; dup {
				continue
			}
			if comm == "" {
				if raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm")); err == nil {
					comm = strings.TrimSpace(string(raw))
				}
			}
			owners[inode] = procOwner{process: comm, pid: pid}
		}
	}
	return owners
}

// Assess443Listeners combines live occupancy with the config scan.
// switching=false (already in target mode) downgrades a foreign
// occupant to a warning: nothing will rebind, but nginx plainly is
// not serving 443.
func Assess443Listeners(probe Listen443Probe, current, target models.FrontMode, switching bool, scanConflicts, scanWarnings []string) (status, message string, details []string) {
	if probe.Skipped {
		return "ok", "443 监听查询跳过（非系统配置路径），以配置扫描与 nginx -t 为准", nil
	}
	if probe.Err != "" {
		return "warning", "无法查询当前 443 监听，以配置扫描与 nginx -t 兜底为准", []string{probe.Err}
	}
	if len(probe.Listeners) == 0 {
		return "ok", fmt.Sprintf("443 当前无监听（%s 查询），切换时可直接绑定", probe.Source), nil
	}
	for _, l := range probe.Listeners {
		details = append(details, "当前监听: "+l.describe())
	}
	var foreign, unknown []Port443Listener
	nginxHolds := false
	for _, l := range probe.Listeners {
		switch {
		case l.Process == "nginx":
			nginxHolds = true
		case l.Process == "":
			unknown = append(unknown, l)
		default:
			foreign = append(foreign, l)
		}
	}
	switch {
	case len(foreign) > 0:
		names := make([]string, 0, len(foreign))
		for _, l := range foreign {
			names = append(names, l.describe())
		}
		msg := "443 被非 nginx 进程占用: " + strings.Join(names, "；") + "，nginx 无法绑定 443"
		if switching {
			return "error", msg + "，切换将被拒绝（先停掉该进程或改其端口）", details
		}
		return "warning", msg, details
	case len(scanConflicts) > 0 && nginxHolds:
		return "error", "443 当前由 nginx 监听，且配置扫描已确认冲突监听（见 443 监听冲突项的文件:行号），须先移除冲突 server 再切换", details
	case len(unknown) > 0:
		return "warning", "443 有监听但进程未知（权限不足无法确认是否为 nginx），占用类型未确认，应用时以 nginx -t 与重启结果兜底", details
	case len(scanWarnings) > 0 && nginxHolds:
		return "warning", fmt.Sprintf("443 当前由 nginx 监听，但配置扫描有 %d 项未确定（变量 include/不可读文件等），无法确认占用类型，应用时以 nginx -t 兜底校验", len(scanWarnings)), details
	case nginxHolds && switching:
		return "ok", fmt.Sprintf("443 当前由 nginx 监听（%s 模式的预期占用），切换时 restart nginx 释放并按 %s 模式重绑", current, target), details
	case nginxHolds:
		return "ok", fmt.Sprintf("443 当前由 nginx 监听，与当前 %s 模式一致", current), details
	default:
		return "warning", "443 监听状态未确定，应用时以 nginx -t 兜底校验", details
	}
}
