package service

import "testing"

func TestRandomPortExcluding(t *testing.T) {
	for i := 0; i < 2000; i++ {
		if p := randomPortExcluding(61084, 61086, 61085); p == 61085 || p < 61084 || p > 61086 {
			t.Fatalf("randomPortExcluding = %d, want 61084 or 61086", p)
		}
		// WireGuard random range contains the default api port.
		if p := randomPortExcluding(51820, 61820, 61085); p == 61085 {
			t.Fatal("random port hit excluded api port")
		}
	}
}
