package service

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"xray-panel-server/internal/models"
)

func TestParseXrayUnitShow(t *testing.T) {
	root := parseXrayUnitShow("User=\nGroup=\nSupplementaryGroups=\nDynamicUser=no\nLoadState=loaded\n")
	if !root.isRoot() || root.uid != 0 {
		t.Fatalf("empty User must be root: %+v", root)
	}
	nobody := parseXrayUnitShow("User=nobody\nGroup=nogroup\nDynamicUser=no\nLoadState=loaded\n")
	if nobody.isRoot() {
		t.Fatalf("nobody must not be root: %+v", nobody)
	}
	if nobody.displayUser() != "nobody" {
		t.Fatalf("displayUser = %q", nobody.displayUser())
	}
	dyn := parseXrayUnitShow("User=\nDynamicUser=yes\nLoadState=loaded\n")
	if dyn.isRoot() || dyn.uid != -1 {
		t.Fatalf("DynamicUser must be non-root unknown uid: %+v", dyn)
	}
	numeric := parseXrayUnitShow("User=1000\nGroup=1000\nLoadState=loaded\n")
	if numeric.uid != 1000 || !numeric.gids[1000] {
		t.Fatalf("numeric identity: %+v", numeric)
	}
}

func TestReadableByIdentityMatrix(t *testing.T) {
	dir := t.TempDir()
	// t.TempDir is 0700; open it so other-uid/group judgement is
	// about the key file, not the test harness directory.
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(dir), 0755); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "cert")
	if err := os.MkdirAll(sub, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0755); err != nil { // umask may strip other-x
		t.Fatal(err)
	}
	key := filepath.Join(sub, "x.key")
	if err := os.WriteFile(key, []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}
	me := os.Getuid()
	// Owner read.
	if !readableByIdentity(key, me, nil) {
		t.Fatal("owner 0600 must be readable by owner")
	}
	// Root always.
	if !readableByIdentity(key, 0, nil) {
		t.Fatal("root must read 0600")
	}
	// Other uid, no group: 0600 unreadable (the nobody case).
	if readableByIdentity(key, me+100000, nil) {
		t.Fatal("0600 must be unreadable by other uid")
	}
	// Unknown identity (dynamic user): other-bits only.
	if readableByIdentity(key, -1, nil) {
		t.Fatal("0600 must be unreadable by unknown identity")
	}
	// Group read via gid.
	if err := os.Chmod(key, 0640); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(key)
	if err != nil {
		t.Fatal(err)
	}
	ownerGid := fileGid(t, st)
	if !readableByIdentity(key, me+100000, map[int]bool{ownerGid: true}) {
		t.Fatal("0640 must be readable via group")
	}
	if readableByIdentity(key, me+100000, map[int]bool{ownerGid + 100000: true}) {
		t.Fatal("0640 must be unreadable without the group")
	}
	// Other-readable file behind a non-traversable directory.
	if err := os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	if !readableByIdentity(key, -1, nil) {
		t.Fatal("0644 in 0755 dir must be readable by unknown identity")
	}
	if err := os.Chmod(sub, 0700); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(sub, 0755)
	if readableByIdentity(key, me+100000, nil) {
		t.Fatal("0700 ancestor dir must block other uid traversal")
	}
	if !readableByIdentity(key, me, nil) {
		t.Fatal("owner must traverse own 0700 dir")
	}
}

func fileGid(t *testing.T, fi os.FileInfo) int {
	t.Helper()
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("unexpected Sys type %T", fi.Sys())
	}
	return int(st.Gid)
}

func TestMergeRootOverride(t *testing.T) {
	// Fresh file.
	got := mergeRootOverride("")
	for _, want := range []string{"[Service]", "User=root", "Group=root", "DynamicUser=no"} {
		if !strings.Contains(got, want) {
			t.Fatalf("fresh override missing %q:\n%s", want, got)
		}
	}
	// Existing override: other sections/keys/comments preserved,
	// User/Group rewritten in place, duplicates collapsed.
	existing := "# keep me\n[Unit]\nDescription=x\n\n[Service]\nUser=nobody\nEnvironment=A=1\nUser=nobody\n#User=commented\nRestart=always\n\n[Install]\nWantedBy=multi-user.target\n"
	got = mergeRootOverride(existing)
	for _, want := range []string{"# keep me", "[Unit]", "Environment=A=1", "#User=commented", "Restart=always", "[Install]", "User=root", "Group=root", "DynamicUser=no"} {
		if !strings.Contains(got, want) {
			t.Fatalf("merged override missing %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "\nUser=") != 1 || strings.Contains(got, "User=nobody") {
		t.Fatalf("User lines not collapsed/rewritten:\n%s", got)
	}
	// [Service] without User: inserted under the header, not at EOF.
	got = mergeRootOverride("[Service]\nRestart=always\n\n[Install]\nWantedBy=x\n")
	svcAt := strings.Index(got, "[Service]")
	userAt := strings.Index(got, "User=root")
	installAt := strings.Index(got, "[Install]")
	if !(svcAt < userAt && userAt < installAt) {
		t.Fatalf("User=root must land inside [Service]:\n%s", got)
	}
	// Idempotent.
	if again := mergeRootOverride(got); again != got {
		t.Fatalf("merge not idempotent:\n%s\n---\n%s", got, again)
	}
}

func TestCertPermissionHint(t *testing.T) {
	msg := certPermissionHint("Failed to start: failed to parse key > open /etc/cert/x.key: permission denied")
	if !strings.Contains(msg, "一键改 xray 为 root") {
		t.Fatalf("hint missing: %s", msg)
	}
	if got := certPermissionHint("nginx -t failed: permission denied"); strings.Contains(got, "一键改") {
		t.Fatalf("unrelated permission denied must not get the cert hint: %s", got)
	}
	if got := certPermissionHint(msg); got != msg {
		t.Fatalf("hint must not duplicate: %s", got)
	}
}

// setupRootOverrideEnv wires the override fix against temp dirs and
// mocked systemctl pieces; the switch env provides DB + inbound.
func setupRootOverrideEnv(t *testing.T, unitShow string) (*SystemService, string, *int, *int) {
	t.Helper()
	svc, _, _, tmpDir, _ := setupSwitchEnv(t)
	overrideDir := filepath.Join(tmpDir, "xray.service.d")
	restarts, reloads := 0, 0
	oldShow, oldDir, oldReload, oldActive := xrayUnitShowFunc, xrayOverrideDir, systemctlDaemonReload, xrayServiceActive
	xrayUnitShowFunc = func() (string, error) { return unitShow, nil }
	xrayOverrideDir = overrideDir
	systemctlDaemonReload = func() error { reloads++; return nil }
	xrayServiceActive = func() bool { return true }
	oldRestart := restartXrayService
	restartXrayService = func() error { restarts++; return nil }
	t.Cleanup(func() {
		xrayUnitShowFunc, xrayOverrideDir = oldShow, oldDir
		systemctlDaemonReload, xrayServiceActive = oldReload, oldActive
		restartXrayService = oldRestart
	})
	return svc, overrideDir, &restarts, &reloads
}

func TestXrayServiceUserCheckStreamBlocksHTTPWarns(t *testing.T) {
	svc, _, _, _, _ := setupSwitchEnv(t)
	// Make the inbound key 0600 owned by us; nobody cannot read it.
	keys := svc.inboundKeyPaths()
	if len(keys) != 1 {
		t.Fatalf("expected one inbound key, got %v", keys)
	}
	for p := range keys {
		if err := os.Chmod(p, 0600); err != nil {
			t.Fatal(err)
		}
	}
	oldShow := xrayUnitShowFunc
	xrayUnitShowFunc = func() (string, error) {
		return "User=nobody\nGroup=nogroup\nDynamicUser=no\nLoadState=loaded\n", nil
	}
	t.Cleanup(func() { xrayUnitShowFunc = oldShow })

	status, message, details := svc.xrayServiceUserCheck(models.FrontModeStream)
	if status != "error" || !strings.Contains(message, "nobody") || len(details) != 1 {
		t.Fatalf("stream check = %s %q %v, want error naming nobody + key", status, message, details)
	}
	status, _, _ = svc.xrayServiceUserCheck(models.FrontModeHTTP)
	if status != "warning" {
		t.Fatalf("http check = %s, want warning", status)
	}
	// Precheck to stream carries the blocking check.
	report := svc.precheckFrontModeLocked(models.FrontModeStream)
	check := checkByKey(t, report, "xray_service_user")
	if check.Status != "error" || report.OK {
		t.Fatalf("precheck xray_service_user = %+v ok=%v, want error + not ok", check, report.OK)
	}
	// Status DTO: fixable with the unreadable key listed.
	st := svc.xrayServiceUserStatus(models.FrontModeStream)
	if !st.Fixable || st.IsRoot || len(st.UnreadableKeys) != 1 {
		t.Fatalf("status = %+v, want fixable non-root with one unreadable key", st)
	}
}

func TestApplyXrayRootOverrideSuccessAndAlreadyRoot(t *testing.T) {
	svc, overrideDir, restarts, reloads := setupRootOverrideEnv(t,
		"User=nobody\nGroup=nogroup\nDynamicUser=no\nLoadState=loaded\n")
	// Pre-existing override with other content must be preserved + backed up.
	if err := os.MkdirAll(overrideDir, 0755); err != nil {
		t.Fatal(err)
	}
	overridePath := filepath.Join(overrideDir, "override.conf")
	if err := os.WriteFile(overridePath, []byte("[Service]\nUser=nobody\nEnvironment=A=1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	resp, err := svc.ApplyXrayRootOverride()
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Applied || resp.RolledBack || !resp.Active || !resp.XrayRestarted {
		t.Fatalf("resp = %+v, want applied+active+restarted", resp)
	}
	if *restarts != 1 || *reloads != 1 {
		t.Fatalf("restarts=%d reloads=%d, want 1/1", *restarts, *reloads)
	}
	content, err := os.ReadFile(overridePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"User=root", "Group=root", "DynamicUser=no", "Environment=A=1"} {
		if !strings.Contains(string(content), want) {
			t.Fatalf("override missing %q:\n%s", want, content)
		}
	}
	if resp.BackupPath == "" {
		t.Fatal("existing override must be backed up")
	}
	backup, err := os.ReadFile(resp.BackupPath)
	if err != nil || !strings.Contains(string(backup), "User=nobody") {
		t.Fatalf("backup = %q err=%v", backup, err)
	}

	// Already root: no write, no restart.
	svc2, overrideDir2, restarts2, _ := setupRootOverrideEnv(t,
		"User=\nGroup=\nDynamicUser=no\nLoadState=loaded\n")
	resp2, err := svc2.ApplyXrayRootOverride()
	if err != nil {
		t.Fatal(err)
	}
	if !resp2.AlreadyRoot || resp2.Applied || *restarts2 != 0 {
		t.Fatalf("resp2 = %+v restarts=%d, want already_root no restart", resp2, *restarts2)
	}
	if _, err := os.Stat(filepath.Join(overrideDir2, "override.conf")); !os.IsNotExist(err) {
		t.Fatal("already-root must not write an override")
	}
}

func TestApplyXrayRootOverrideRollbackOnRestartFailure(t *testing.T) {
	svc, overrideDir, _, _ := setupRootOverrideEnv(t,
		"User=nobody\nGroup=nogroup\nDynamicUser=no\nLoadState=loaded\n")
	if err := os.MkdirAll(overrideDir, 0755); err != nil {
		t.Fatal(err)
	}
	overridePath := filepath.Join(overrideDir, "override.conf")
	original := "[Service]\nUser=nobody\nEnvironment=A=1\n"
	if err := os.WriteFile(overridePath, []byte(original), 0644); err != nil {
		t.Fatal(err)
	}
	calls := 0
	restartXrayService = func() error {
		calls++
		if calls == 1 {
			return errors.New("Failed to start: open /etc/cert/x.key: permission denied")
		}
		return nil
	}
	resp, err := svc.ApplyXrayRootOverride()
	if err != nil {
		t.Fatal(err)
	}
	if resp.Applied || !resp.RolledBack {
		t.Fatalf("resp = %+v, want rolled back", resp)
	}
	if !strings.Contains(resp.Message, "一键改 xray 为 root") {
		t.Fatalf("rollback message must carry the fix hint: %s", resp.Message)
	}
	content, err := os.ReadFile(overridePath)
	if err != nil || string(content) != original {
		t.Fatalf("override after rollback = %q err=%v, want original restored", content, err)
	}
	if calls != 2 {
		t.Fatalf("restart calls = %d, want failed attempt + rollback restart", calls)
	}

	// No pre-existing override: rollback removes the new file.
	svc2, overrideDir2, _, _ := setupRootOverrideEnv(t,
		"User=nobody\nDynamicUser=no\nLoadState=loaded\n")
	restartXrayService = func() error { return errors.New("boom") }
	resp2, err := svc2.ApplyXrayRootOverride()
	if err != nil {
		t.Fatal(err)
	}
	if !resp2.RolledBack {
		t.Fatalf("resp2 = %+v, want rolled back", resp2)
	}
	if _, err := os.Stat(filepath.Join(overrideDir2, "override.conf")); !os.IsNotExist(err) {
		t.Fatal("rollback must remove the newly written override")
	}
}
