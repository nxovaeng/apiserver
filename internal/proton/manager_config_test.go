package proton

// Internal tests for the configurable IP/health-check endpoints
// (P2-16). These run in package proton so they can drive the manager
// with a stubbed child process and call the unexported health check.

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strconv"
	"sync/atomic"
	"testing"
)

func TestManager_CheckURLDefaults(t *testing.T) {
	mgr := NewManager(ManagerConfig{DataDir: t.TempDir()}, nil)
	if got := mgr.ipCheckURL(); got != DefaultIPCheckURL {
		t.Errorf("ipCheckURL() = %q, want default %q", got, DefaultIPCheckURL)
	}
	if got := mgr.healthCheckURL(); got != DefaultHealthCheckURL {
		t.Errorf("healthCheckURL() = %q, want default %q", got, DefaultHealthCheckURL)
	}

	custom := NewManager(ManagerConfig{
		DataDir:        t.TempDir(),
		IPCheckURL:     "https://example.com/ip",
		HealthCheckURL: "https://example.com/health",
	}, nil)
	if got := custom.ipCheckURL(); got != "https://example.com/ip" {
		t.Errorf("ipCheckURL() = %q, want custom URL", got)
	}
	if got := custom.healthCheckURL(); got != "https://example.com/health" {
		t.Errorf("healthCheckURL() = %q, want custom URL", got)
	}
}

// startTestSOCKS5 starts a minimal no-auth SOCKS5 proxy (CONNECT only)
// on a loopback port and returns its host, port and a close function.
func startTestSOCKS5(t *testing.T) (string, int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleTestSOCKS5Conn(c)
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return "127.0.0.1", port, func() { ln.Close() }
}

func handleTestSOCKS5Conn(c net.Conn) {
	defer c.Close()
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil {
		return
	}
	methods := make([]byte, int(buf[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	if hdr[1] != 0x01 { // CONNECT only
		return
	}
	var host string
	switch hdr[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(c, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return
		}
		d := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, d); err != nil {
			return
		}
		host = string(d)
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(c, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(c, portBytes); err != nil {
		return
	}
	port := int(portBytes[0])<<8 | int(portBytes[1])
	target, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	go io.Copy(target, c)
	io.Copy(c, target)
}

// markRunning pretends the manager has a live child process so
// IsRunning (and therefore GetRealIP) proceeds. The process is a plain
// sleep; it is killed by the caller via the returned cleanup.
func markRunning(t *testing.T, m *Manager) func() {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skipf("sleep not available: %v", err)
	}
	m.mu.Lock()
	m.cmd = cmd
	m.mu.Unlock()
	return func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
}

func TestManager_GetRealIPUsesConfiguredURL(t *testing.T) {
	var hits atomic.Int32
	ipServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ip": "203.0.113.7"})
	}))
	defer ipServer.Close()

	socksHost, socksPort, closeSocks := startTestSOCKS5(t)
	defer closeSocks()

	mgr := NewManager(ManagerConfig{
		DataDir:    t.TempDir(),
		SocksHost:  socksHost,
		SocksPort:  socksPort,
		IPCheckURL: ipServer.URL + "/json",
	}, nil)
	defer markRunning(t, mgr)()

	got := mgr.GetRealIP(context.Background())
	if got != "203.0.113.7" {
		t.Fatalf("GetRealIP() = %q, want 203.0.113.7 from the configured endpoint", got)
	}
	if hits.Load() != 1 {
		t.Errorf("configured IP endpoint hit %d times, want 1", hits.Load())
	}
}

func TestManager_HealthCheckUsesConfiguredURL(t *testing.T) {
	var hits atomic.Int32
	healthServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer healthServer.Close()

	socksHost, socksPort, closeSocks := startTestSOCKS5(t)
	defer closeSocks()

	mgr := NewManager(ManagerConfig{
		DataDir:        t.TempDir(),
		SocksHost:      socksHost,
		SocksPort:      socksPort,
		HealthCheckURL: healthServer.URL + "/generate_204",
	}, nil)
	mgr.mu.Lock()
	mgr.failCount = 2
	mgr.mu.Unlock()

	mgr.checkHealthAndFailover(context.Background())

	if hits.Load() != 1 {
		t.Fatalf("configured health endpoint hit %d times, want 1", hits.Load())
	}
	mgr.mu.RLock()
	fails := mgr.failCount
	mgr.mu.RUnlock()
	if fails != 0 {
		t.Errorf("failCount = %d after a 204 from the configured endpoint, want 0", fails)
	}
}
