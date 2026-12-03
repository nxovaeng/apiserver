package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// redirectTransport rewrites every request to the test server, so
// InstallBinary can be exercised without touching github.com.
type redirectTransport struct{ target string }

func (t redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	u, err := url.Parse(t.target)
	if err != nil {
		return nil, err
	}
	req2 := req.Clone(req.Context())
	req2.URL.Scheme = u.Scheme
	req2.URL.Host = u.Host
	return http.DefaultTransport.RoundTrip(req2)
}

type stubTunnelRunner struct{ installed bool }

func (r *stubTunnelRunner) LookPath(name string) (string, error) {
	if r.installed && name == "cloudflared" {
		return "/usr/local/bin/cloudflared", nil
	}
	return "", errors.New("not found")
}

func (r *stubTunnelRunner) Run(_ context.Context, _ string, _ ...string) (string, error) {
	return "cloudflared version 2026.11.2", nil
}

func (r *stubTunnelRunner) FileExists(_ string) bool { return false }

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestInstallBinaryVerifiesSHA256(t *testing.T) {
	fakeBinary := []byte("fake-cloudflared-binary")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "cloudflared-linux-") {
			t.Errorf("unexpected download path %q, want versioned cloudflared asset", r.URL.Path)
		}
		if strings.Contains(r.URL.Path, "latest") {
			t.Errorf("download used floating `latest` ref: %q", r.URL.Path)
		}
		_, _ = w.Write(fakeBinary)
	}))
	defer srv.Close()

	origPins := cloudflaredSHA256ByArch
	cloudflaredSHA256ByArch = map[string]string{
		"amd64": sha256HexBytes(fakeBinary),
		"arm64": sha256HexBytes(fakeBinary),
	}
	defer func() { cloudflaredSHA256ByArch = origPins }()

	dir := t.TempDir()
	svc := NewCFTunnelService(nil, nil)
	svc.SetRunner(&stubTunnelRunner{})
	svc.SetBinaryDest(filepath.Join(dir, "cloudflared"))
	svc.SetHTTPClient(&http.Client{Transport: redirectTransport{target: srv.URL}})

	res, err := svc.InstallBinary(context.Background())
	if err != nil {
		t.Fatalf("InstallBinary: %v", err)
	}
	if !res.Installed || res.BinaryPath != filepath.Join(dir, "cloudflared") {
		t.Fatalf("unexpected response: %+v", res)
	}
	got, err := os.ReadFile(filepath.Join(dir, "cloudflared"))
	if err != nil || string(got) != string(fakeBinary) {
		t.Fatalf("installed file = %q err=%v, want %q", got, err, fakeBinary)
	}
	if fi, err := os.Stat(filepath.Join(dir, "cloudflared")); err != nil || fi.Mode().Perm() != 0755 {
		t.Fatalf("installed file mode = %v err=%v, want 0755", fi.Mode().Perm(), err)
	}
}

func TestInstallBinaryRejectsBadHash(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tampered-binary"))
	}))
	defer srv.Close()

	origPins := cloudflaredSHA256ByArch
	cloudflaredSHA256ByArch = map[string]string{
		"amd64": sha256HexBytes([]byte("genuine-binary")),
		"arm64": sha256HexBytes([]byte("genuine-binary")),
	}
	defer func() { cloudflaredSHA256ByArch = origPins }()

	dir := t.TempDir()
	svc := NewCFTunnelService(nil, nil)
	svc.SetRunner(&stubTunnelRunner{})
	svc.SetBinaryDest(filepath.Join(dir, "cloudflared"))
	svc.SetHTTPClient(&http.Client{Transport: redirectTransport{target: srv.URL}})

	if _, err := svc.InstallBinary(context.Background()); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("InstallBinary err = %v, want SHA-256 mismatch error", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "cloudflared")); !os.IsNotExist(err) {
		t.Fatalf("tampered binary must not be installed, stat err=%v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func TestInstallBinarySkipsWhenInstalled(t *testing.T) {
	svc := NewCFTunnelService(nil, nil)
	svc.SetRunner(&stubTunnelRunner{installed: true})
	// No HTTP client set: any download attempt would fail loudly.
	res, err := svc.InstallBinary(context.Background())
	if err != nil || !res.Installed {
		t.Fatalf("InstallBinary installed path: res=%+v err=%v", res, err)
	}
}
