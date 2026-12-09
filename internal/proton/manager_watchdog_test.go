package proton

import (
	"testing"
	"time"
)

// certNeedsRenewal decides whether the watchdog should renew the stored
// session's WireGuard certificate. The nil-session case is the opt-in
// login guard: with no session at all there is nothing to renew, and the
// watchdog must never trigger an implicit guest login.
func TestCertNeedsRenewal(t *testing.T) {
	now := time.Now().Unix()
	tests := []struct {
		name string
		sess *Session
		want bool
	}{
		{"nil session never renews (no implicit login)", nil, false},
		{"missing certificate expiry renews", &Session{AccessToken: "tok", CertExpiresAt: 0}, true},
		{"expired certificate renews", &Session{AccessToken: "tok", CertExpiresAt: now - 60}, true},
		{"expiring within 2h renews", &Session{AccessToken: "tok", CertExpiresAt: now + 3600}, true},
		{"more than 2h left does not renew", &Session{AccessToken: "tok", CertExpiresAt: now + 3*3600}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := certNeedsRenewal(tt.sess, now); got != tt.want {
				t.Errorf("certNeedsRenewal() = %v, want %v", got, tt.want)
			}
		})
	}
}
