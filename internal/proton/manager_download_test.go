package proton

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// redirectTransport rewrites every request to the test server, so
// EnsureWireproxy can be exercised without touching github.com.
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

// makeWireproxyTarball builds a minimal tar.gz containing one file named
// "wireproxy" with the given content.
func makeWireproxyTarball(t *testing.T, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "wireproxy", Mode: 0755, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestEnsureWireproxyVerifiesSHA256(t *testing.T) {
	fakeBinary := []byte("fake-wireproxy-binary")
	archive := makeWireproxyTarball(t, fakeBinary)
	sum := sha256.Sum256(archive)
	archiveSHA := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "wireproxy_linux_") || !strings.HasSuffix(r.URL.Path, ".tar.gz") {
			t.Errorf("unexpected download path %q", r.URL.Path)
		}
		_, _ = w.Write(archive)
	}))
	defer srv.Close()

	origPins := wireproxySHA256ByArch
	wireproxySHA256ByArch = map[string]string{"amd64": archiveSHA, "arm64": archiveSHA}
	defer func() { wireproxySHA256ByArch = origPins }()

	dir := t.TempDir()
	mgr := NewManager(ManagerConfig{DataDir: dir}, nil)
	mgr.SetHTTPClient(&http.Client{Transport: redirectTransport{target: srv.URL}})

	installed, err := mgr.EnsureWireproxy(context.Background())
	if err != nil {
		t.Fatalf("EnsureWireproxy: %v", err)
	}
	got, err := os.ReadFile(installed)
	if err != nil || string(got) != string(fakeBinary) {
		t.Fatalf("installed file = %q err=%v, want %q", got, err, fakeBinary)
	}
	// The implementation copies to /usr/local/bin when writable; clean up
	// so the test never leaves a fake binary behind.
	if installed == "/usr/local/bin/wireproxy" {
		defer os.Remove(installed)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "wireproxy")); err != nil || string(got) != string(fakeBinary) {
		t.Fatalf("data-dir copy = %q err=%v, want %q", got, err, fakeBinary)
	}
	// No temp archive left behind.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "wireproxy-") && strings.HasSuffix(e.Name(), ".tar.gz") {
			t.Fatalf("temp archive left behind: %s", e.Name())
		}
	}
}

func TestEnsureWireproxyRejectsBadHash(t *testing.T) {
	archive := makeWireproxyTarball(t, []byte("tampered-wireproxy"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(archive)
	}))
	defer srv.Close()

	origPins := wireproxySHA256ByArch
	wireproxySHA256ByArch = map[string]string{"amd64": strings.Repeat("0", 64), "arm64": strings.Repeat("0", 64)}
	defer func() { wireproxySHA256ByArch = origPins }()

	dir := t.TempDir()
	mgr := NewManager(ManagerConfig{DataDir: dir}, nil)
	mgr.SetHTTPClient(&http.Client{Transport: redirectTransport{target: srv.URL}})

	if _, err := mgr.EnsureWireproxy(context.Background()); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("EnsureWireproxy err = %v, want SHA-256 mismatch error", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "wireproxy")); !os.IsNotExist(err) {
		t.Fatalf("tampered binary must not be installed, stat err=%v", err)
	}
}
