package utils

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestDownloadVerified(t *testing.T) {
	body := []byte("fake-binary-bytes")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write(body)
		case "/notfound":
			http.NotFound(w, r)
		case "/big":
			_, _ = w.Write(make([]byte, 1024))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()

	// Success: hash matches, file kept with exact content.
	p, err := DownloadVerified(context.Background(), nil, srv.URL+"/ok", sha256Hex(body), 64, dir, "dl-*.tmp")
	if err != nil {
		t.Fatalf("DownloadVerified ok: %v", err)
	}
	got, err := os.ReadFile(p)
	if err != nil || string(got) != string(body) {
		t.Fatalf("downloaded file = %q err=%v, want %q", got, err, body)
	}
	_ = os.Remove(p)

	// Hash mismatch: error and no temp file left behind.
	if _, err := DownloadVerified(context.Background(), nil, srv.URL+"/ok", sha256Hex([]byte("other")), 64, dir, "dl-*.tmp"); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("mismatch err = %v, want SHA-256 error", err)
	}
	// Over-limit body: error and no temp file left behind.
	if _, err := DownloadVerified(context.Background(), nil, srv.URL+"/big", sha256Hex(make([]byte, 1024)), 16, dir, "dl-*.tmp"); err == nil || !strings.Contains(err.Error(), "大小限制") {
		t.Fatalf("oversize err = %v, want size-limit error", err)
	}
	// Non-200: error.
	if _, err := DownloadVerified(context.Background(), nil, srv.URL+"/notfound", sha256Hex(body), 64, dir, "dl-*.tmp"); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("non-200 err = %v, want HTTP 404 error", err)
	}
	// Empty expected hash: refused outright.
	if _, err := DownloadVerified(context.Background(), nil, srv.URL+"/ok", "", 64, dir, "dl-*.tmp"); err == nil || !strings.Contains(err.Error(), "未提供 SHA-256") {
		t.Fatalf("empty hash err = %v, want refusal error", err)
	}

	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("temp dir not clean after failures: %v", names)
	}
}
