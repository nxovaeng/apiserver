package service

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"xray-panel-server/internal/dto"
	"xray-panel-server/internal/models"
	"xray-panel-server/internal/nginx"
)

// Xray service-user handling (方案 A: xray runs as root).
//
// The panel has always assumed the xray unit runs as root: in
// stream mode xray terminates TLS itself and must read the inbound
// certificate private keys, which are typically 0600 root (acme.sh
// install-cert, manual installs under /etc/cert). A hand-installed
// xray-core unit usually runs as nobody (or DynamicUser), so the
// first stream-mode start dies with
//
//	failed to parse key > open /etc/cert/x.key: permission denied
//
// The precheck now detects that shape up front, and a one-click
// fix writes a systemd drop-in override (User=root/Group=root),
// daemon-reloads and restarts xray — only on explicit user
// confirmation, never silently. http mode is unaffected (nginx
// master reads the keys as root, xray serves plaintext loopback),
// so there it is only a warning.

// xrayUnitShowFunc returns `systemctl show xray` property output.
// Nil means probe for real (skipped against non-system config
// paths); tests inject it.
var xrayUnitShowFunc func() (string, error)

// xrayOverrideDir is where the root drop-in lives; tests point it
// at a temp dir.
var xrayOverrideDir = "/etc/systemd/system/xray.service.d"

// systemctlDaemonReload runs `systemctl daemon-reload`; tests mock.
var systemctlDaemonReload = func() error {
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("%s: %w", msg, err)
		}
		return err
	}
	return nil
}

// xrayServiceActive reports whether the xray unit is active after a
// restart; tests mock.
var xrayServiceActive = func() bool {
	out, err := exec.Command("systemctl", "is-active", "xray").Output()
	return err == nil && strings.TrimSpace(string(out)) == "active"
}

type xrayUnitInfo struct {
	user          string
	group         string
	supplementary []string
	dynamicUser   bool
	loadState     string
	uid           int // -1 when unknown (dynamic user / lookup failure)
	gids          map[int]bool
	identityKnown bool
}

func (u xrayUnitInfo) isRoot() bool {
	return !u.dynamicUser && (u.user == "" || u.user == "root" || u.user == "0")
}

func (u xrayUnitInfo) displayUser() string {
	if u.dynamicUser && u.user == "" {
		return "DynamicUser（动态用户）"
	}
	if u.user == "" {
		return "root（unit 未设置 User）"
	}
	return u.user
}

// parseXrayUnitShow parses `systemctl show xray -p User -p Group
// -p SupplementaryGroups -p DynamicUser -p LoadState` output and
// resolves the numeric identity used for permission judgement.
func parseXrayUnitShow(out string) xrayUnitInfo {
	info := xrayUnitInfo{uid: -1, gids: map[int]bool{}}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "User":
			info.user = strings.TrimSpace(value)
		case "Group":
			info.group = strings.TrimSpace(value)
		case "SupplementaryGroups":
			info.supplementary = strings.Fields(value)
		case "DynamicUser":
			info.dynamicUser = strings.TrimSpace(value) == "yes"
		case "LoadState":
			info.loadState = strings.TrimSpace(value)
		}
	}
	info.resolveIdentity()
	return info
}

func (u *xrayUnitInfo) resolveIdentity() {
	if u.isRoot() {
		u.uid = 0
		u.gids[0] = true
		u.identityKnown = true
		return
	}
	if u.dynamicUser && u.user == "" {
		// The dynamic uid is allocated per start and not knowable
		// from the unit; permission judgement falls back to the
		// other-bits only (conservative).
		return
	}
	if uid, err := strconv.Atoi(u.user); err == nil {
		u.uid = uid
		u.identityKnown = true
	} else if usr, err := user.Lookup(u.user); err == nil {
		if uid, err := strconv.Atoi(usr.Uid); err == nil {
			u.uid = uid
			u.identityKnown = true
		}
		if gid, err := strconv.Atoi(usr.Gid); err == nil {
			u.gids[gid] = true
		}
	}
	addGroup := func(name string) {
		if name == "" {
			return
		}
		if gid, err := strconv.Atoi(name); err == nil {
			u.gids[gid] = true
			return
		}
		if grp, err := user.LookupGroup(name); err == nil {
			if gid, err := strconv.Atoi(grp.Gid); err == nil {
				u.gids[gid] = true
			}
		}
	}
	addGroup(u.group)
	for _, g := range u.supplementary {
		addGroup(g)
	}
	// Supplementary groups of the user account itself also apply
	// when the unit does not restrict them; include them so a key
	// readable via the account's groups is not false-flagged.
	if u.identityKnown && u.user != "" {
		if usr, err := user.Lookup(u.user); err == nil {
			if gids, err := usr.GroupIds(); err == nil {
				for _, g := range gids {
					if gid, err := strconv.Atoi(g); err == nil {
						u.gids[gid] = true
					}
				}
			}
		}
	}
}

// readableByIdentity judges whether uid/gids can read path: every
// ancestor directory needs the applicable execute bit and the file
// the applicable read bit (owner/group/other by ownership). ACLs
// are not evaluated. Unknown identity (uid -1, dynamic user) only
// passes on other-bits.
func readableByIdentity(path string, uid int, gids map[int]bool) bool {
	if uid == 0 {
		return true
	}
	applicable := func(st *syscall.Stat_t, ownerBit, groupBit, otherBit uint32) bool {
		mode := st.Mode
		if uid >= 0 && int(st.Uid) == uid {
			return mode&ownerBit != 0
		}
		if gids[int(st.Gid)] {
			return mode&groupBit != 0
		}
		return mode&otherBit != 0
	}
	dir := filepath.Dir(path)
	for {
		fi, err := os.Stat(dir)
		if err != nil {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return false
		}
		if !applicable(st, 0100, 0010, 0001) {
			return false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return applicable(st, 0400, 0040, 0004)
}

// inboundKeyPaths collects the private-key paths xray itself must
// read in stream mode: enabled domain-bound proxy inbounds, with
// the same certificate resolution as config generation (bound
// record, else matching wildcard record).
func (s *SystemService) inboundKeyPaths() map[string][]string {
	var inbounds []models.Inbound
	_ = s.db.Preload("Domain").Where("enabled = ? AND domain_id <> ''", true).
		Order("id ASC").Find(&inbounds).Error
	out := map[string][]string{}
	for _, inb := range inbounds {
		if inb.Protocol == models.ProtocolWireGuard {
			continue
		}
		keyPath := ""
		if inb.Domain != nil {
			keyPath = strings.TrimSpace(inb.Domain.KeyPath)
		}
		if keyPath == "" {
			if certDom, _, err := findMatchingDomainCert(s.db, inboundEffectiveDomain(inb)); err == nil && certDom != nil {
				keyPath = strings.TrimSpace(certDom.KeyPath)
			}
		}
		if keyPath != "" {
			out[keyPath] = append(out[keyPath], inb.Tag)
		}
	}
	return out
}

// probeXrayUnit reads the xray unit identity. skipped=true against
// non-system config paths (tests/sandboxes) unless a probe was
// injected, mirroring Probe443Listeners.
func (s *SystemService) probeXrayUnit() (info xrayUnitInfo, skipped bool, err error) {
	if xrayUnitShowFunc != nil {
		out, err := xrayUnitShowFunc()
		if err != nil {
			return xrayUnitInfo{}, false, err
		}
		return parseXrayUnitShow(out), false, nil
	}
	if s.nginxGen != nil &&
		filepath.Clean(s.nginxGen.ConfigDir()) != "/etc/nginx/conf.d" &&
		filepath.Clean(s.nginxGen.MainConfig()) != nginx.DefaultMainConfig {
		return xrayUnitInfo{}, true, nil
	}
	out, cmdErr := exec.Command("systemctl", "show", "xray",
		"-p", "User", "-p", "Group", "-p", "SupplementaryGroups",
		"-p", "DynamicUser", "-p", "LoadState").CombinedOutput()
	if cmdErr != nil && strings.TrimSpace(string(out)) == "" {
		return xrayUnitInfo{}, false, fmt.Errorf("systemctl show xray 失败: %w", cmdErr)
	}
	return parseXrayUnitShow(string(out)), false, nil
}

// xrayServiceUserStatus builds the status DTO for the given mode
// (unreadable keys only bite in stream mode).
func (s *SystemService) xrayServiceUserStatus(mode models.FrontMode) *dto.XrayServiceUserStatus {
	st := &dto.XrayServiceUserStatus{UnreadableKeys: []string{}}
	info, skipped, err := s.probeXrayUnit()
	if skipped {
		st.Skipped = true
		st.Message = "非系统配置路径，跳过 xray 服务用户检测（测试/沙箱环境）"
		return st
	}
	if err != nil {
		st.Message = "无法确认 xray 服务用户（" + err.Error() + "）：stream 模式下 xray 自终结 TLS 需以 root 读证书私钥，非 root 会 permission denied"
		return st
	}
	st.Known = true
	st.User = info.displayUser()
	st.Group = info.group
	st.DynamicUser = info.dynamicUser
	st.IsRoot = info.isRoot()
	if info.loadState == "not-found" || info.loadState == "masked" {
		st.Known = false
		st.Message = "未找到 xray systemd unit（LoadState=" + info.loadState + "），无法确认服务用户；stream 模式需 xray 以 root 读证书私钥"
		return st
	}
	if st.IsRoot {
		st.Message = "xray 以 root 运行，可读取证书私钥"
		return st
	}
	st.Fixable = true
	keys := s.inboundKeyPaths()
	paths := make([]string, 0, len(keys))
	for p := range keys {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if !readableByIdentity(p, info.uid, info.gids) {
			st.UnreadableKeys = append(st.UnreadableKeys,
				fmt.Sprintf("%s（入站 %s）", p, strings.Join(keys[p], ", ")))
		}
	}
	switch {
	case len(st.UnreadableKeys) > 0 && mode == models.FrontModeStream:
		st.Message = fmt.Sprintf("xray 服务用户为 %s，读不了证书私钥，stream 模式启动会 permission denied；可一键改 xray 为 root 运行（写 systemd override）", st.User)
	case len(st.UnreadableKeys) > 0:
		st.Message = fmt.Sprintf("xray 服务用户为 %s 且读不了证书私钥；http 模式由 nginx 终结 TLS 不受影响，切回 stream 前需改 xray 为 root 运行", st.User)
	case len(paths) > 0:
		st.Message = fmt.Sprintf("xray 服务用户为 %s，当前证书私钥可读；面板按 root 假设设计，续期重写私钥后可能再遇 permission denied，可一键改 root", st.User)
	default:
		st.Message = fmt.Sprintf("xray 服务用户为 %s（无绑域名入站证书需读）；面板按 root 假设设计，可一键改 root", st.User)
	}
	return st
}

// xrayServiceUserCheck is the front-mode precheck item for the
// target mode: stream + non-root + unreadable key blocks the
// switch (xray would fail to start and the transaction would roll
// back anyway — say so up front with the fix), http only warns.
func (s *SystemService) xrayServiceUserCheck(target models.FrontMode) (status, message string, details []string) {
	st := s.xrayServiceUserStatus(target)
	switch {
	case st.Skipped:
		return "ok", "xray 服务用户检测跳过（非系统配置路径）", nil
	case !st.Known:
		return "warning", st.Message, nil
	case st.IsRoot:
		return "ok", "xray 以 root 运行，stream 模式可读证书私钥", nil
	case len(st.UnreadableKeys) > 0 && target == models.FrontModeStream:
		return "error",
			fmt.Sprintf("xray 服务用户 %s 读不了证书私钥，stream 模式 xray 自终结 TLS 启动会 permission denied；请先在模式卡点「一键改 xray 为 root 运行」", st.User),
			st.UnreadableKeys
	case len(st.UnreadableKeys) > 0:
		return "warning",
			fmt.Sprintf("xray 服务用户 %s 读不了证书私钥（http 模式 nginx 终结 TLS 不受影响，切回 stream 前需改 root）", st.User),
			st.UnreadableKeys
	default:
		return "warning", st.Message, nil
	}
}

// certPermissionHint appends the fix pointer to failure messages
// that carry a certificate permission-denied, so Apply/switch
// failures name the button instead of a bare journal line.
func certPermissionHint(msg string) string {
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "permission denied") &&
		(strings.Contains(lower, ".key") || strings.Contains(lower, "cert") || strings.Contains(lower, "tls")) &&
		!strings.Contains(msg, "一键改 xray 为 root") {
		return msg + "；疑似 xray 服务用户非 root 读不了证书私钥，可在设置页 443 前置模式卡点「一键改 xray 为 root 运行」修复"
	}
	return msg
}

// mergeRootOverride merges User=root/Group=root/DynamicUser=no
// into an existing systemd drop-in, preserving other sections,
// keys and comments. Duplicate User/Group/DynamicUser lines inside
// [Service] collapse to the first (rewritten) one.
func mergeRootOverride(existing string) string {
	want := []struct{ key, line string }{
		{"User", "User=root"},
		{"Group", "Group=root"},
		{"DynamicUser", "DynamicUser=no"},
	}
	lines := strings.Split(existing, "\n")
	// Drop the trailing empty element from a final newline; it is
	// re-added when joining.
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	seen := map[string]bool{}
	section := ""
	serviceHeader := -1
	out := make([]string, 0, len(lines)+4)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = trimmed
			if section == "[Service]" && serviceHeader < 0 {
				serviceHeader = len(out)
			}
			out = append(out, line)
			continue
		}
		if section == "[Service]" && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, ";") {
			if key, _, ok := strings.Cut(trimmed, "="); ok {
				key = strings.TrimSpace(key)
				matched := false
				for _, w := range want {
					if key == w.key {
						matched = true
						if !seen[key] {
							out = append(out, w.line)
							seen[key] = true
						}
						break
					}
				}
				if matched {
					continue
				}
			}
		}
		out = append(out, line)
	}
	var missing []string
	for _, w := range want {
		if !seen[w.key] {
			missing = append(missing, w.line)
		}
	}
	if len(missing) > 0 {
		if serviceHeader < 0 {
			if len(out) > 0 {
				out = append(out, "")
			}
			out = append(out, "[Service]")
			out = append(out, missing...)
		} else {
			merged := make([]string, 0, len(out)+len(missing))
			merged = append(merged, out[:serviceHeader+1]...)
			merged = append(merged, missing...)
			merged = append(merged, out[serviceHeader+1:]...)
			out = merged
		}
	}
	return strings.Join(out, "\n") + "\n"
}

// ApplyXrayRootOverride writes the root drop-in, daemon-reloads,
// restarts xray and verifies it is active. Any failure restores
// the previous override (or removes the new one), daemon-reloads
// and restarts xray again. Only ever called on explicit user
// confirmation from the desktop UI.
func (s *SystemService) ApplyXrayRootOverride() (*dto.XrayRootOverrideResponse, error) {
	overridePath := filepath.Join(xrayOverrideDir, "override.conf")
	resp := &dto.XrayRootOverrideResponse{
		OverridePath: overridePath,
		Warnings:     []string{},
	}
	info, skipped, err := s.probeXrayUnit()
	if skipped {
		resp.Message = "非系统配置路径，跳过 xray root override（测试/沙箱环境），未做任何改动"
		return resp, nil
	}
	if err != nil {
		return nil, NewSystemCommandError("无法确认 xray 服务用户，未做任何改动: "+err.Error(), err)
	}
	if info.loadState == "not-found" || info.loadState == "masked" {
		return nil, NewSystemCommandError(
			"未找到 xray systemd unit（LoadState="+info.loadState+"），未做任何改动", nil)
	}
	if info.isRoot() {
		resp.AlreadyRoot = true
		resp.Active = xrayServiceActive()
		resp.Message = "xray 已以 root 运行，无需 override"
		return resp, nil
	}

	existing, readErr := os.ReadFile(overridePath)
	hadExisting := readErr == nil
	if readErr != nil && !os.IsNotExist(readErr) {
		return nil, NewSystemCommandError("读取现有 override 失败，未做任何改动: "+readErr.Error(), readErr)
	}
	if err := os.MkdirAll(xrayOverrideDir, 0755); err != nil {
		return nil, NewSystemCommandError("创建 override 目录失败，未做任何改动: "+err.Error(), err)
	}
	if hadExisting {
		resp.BackupPath = overridePath + ".bak." + time.Now().Format("20060102-150405")
		if err := writeFileAtomically(resp.BackupPath, existing, 0644); err != nil {
			return nil, NewSystemCommandError("备份现有 override 失败，未做任何改动: "+err.Error(), err)
		}
	}
	merged := mergeRootOverride(string(existing))
	if err := writeFileAtomically(overridePath, []byte(merged), 0644); err != nil {
		return nil, NewSystemCommandError("写入 override 失败，未做任何改动: "+err.Error(), err)
	}

	rollback := func(reason string) (*dto.XrayRootOverrideResponse, error) {
		var issues []string
		if hadExisting {
			if err := writeFileAtomically(overridePath, existing, 0644); err != nil {
				issues = append(issues, "恢复原 override 失败: "+err.Error())
			}
		} else if err := os.Remove(overridePath); err != nil && !os.IsNotExist(err) {
			issues = append(issues, "删除新 override 失败: "+err.Error())
		}
		if err := systemctlDaemonReload(); err != nil {
			issues = append(issues, "回滚 daemon-reload 失败: "+err.Error())
		}
		if err := restartXrayService(); err != nil {
			issues = append(issues, "回滚后重启 xray 失败: "+err.Error())
		}
		resp.RolledBack = true
		resp.Active = xrayServiceActive()
		resp.Warnings = append(resp.Warnings, issues...)
		resp.Message = certPermissionHint(reason + "；已回滚 override 并重启 xray")
		if len(issues) > 0 {
			resp.Message += "；回滚警告: " + strings.Join(issues, "；")
		}
		return resp, nil
	}

	if err := systemctlDaemonReload(); err != nil {
		return rollback("systemctl daemon-reload 失败: " + err.Error())
	}
	if err := restartXrayService(); err != nil {
		return rollback("重启 xray 失败: " + err.Error())
	}
	resp.XrayRestarted = true
	if !xrayServiceActive() {
		return rollback("重启后 xray 未处于 active 状态")
	}
	resp.Applied = true
	resp.Active = true
	resp.Message = fmt.Sprintf("已写入 %s（User=root/Group=root），daemon-reload 并重启 xray 成功，服务 active；stream 模式可读证书私钥", overridePath)
	if resp.BackupPath != "" {
		resp.Message += "；原 override 备份在 " + resp.BackupPath
	}
	return resp, nil
}
