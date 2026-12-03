package api

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"xray-panel-server/internal/dto"
	"xray-panel-server/internal/service"
)

// SlidingWindowLimiter tracks timestamped events per IP over a sliding time window.
type SlidingWindowLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
	limit    int
	window   time.Duration
}

// NewSlidingWindowLimiter creates a sliding-window per-IP rate limiter.
func NewSlidingWindowLimiter(limit int, window time.Duration) *SlidingWindowLimiter {
	if limit <= 0 {
		limit = 15
	}
	if window <= 0 {
		window = 5 * time.Minute
	}
	return &SlidingWindowLimiter{
		attempts: make(map[string][]time.Time),
		limit:    limit,
		window:   window,
	}
}

// Allow checks whether the IP is currently below the limit without recording an event.
func (l *SlidingWindowLimiter) Allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(ip, time.Now())
	return len(l.attempts[ip]) < l.limit
}

// RecordAndAllow records an attempt for the IP and reports whether it was within limit.
func (l *SlidingWindowLimiter) RecordAndAllow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.pruneLocked(ip, now)
	l.sweepIfLargeLocked(now)
	if len(l.attempts[ip]) >= l.limit {
		return false
	}
	l.attempts[ip] = append(l.attempts[ip], now)
	return true
}

// RecordFailure appends a failed authentication attempt timestamp for ip.
func (l *SlidingWindowLimiter) RecordFailure(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.pruneLocked(ip, now)
	l.sweepIfLargeLocked(now)
	l.attempts[ip] = append(l.attempts[ip], now)
}

// maxLimiterKeys bounds the key space before a full sweep runs.
// pruneLocked only touches the accessed key, so idle keys (e.g. one per
// (IP, sub-path) pair on the subscription limiter) would otherwise
// accumulate unboundedly.
const maxLimiterKeys = 4096

// sweepIfLargeLocked drops expired timestamps for every key once the key
// space grows large. Rare and amortized: it only runs past the threshold.
func (l *SlidingWindowLimiter) sweepIfLargeLocked(now time.Time) {
	if len(l.attempts) <= maxLimiterKeys {
		return
	}
	for key := range l.attempts {
		l.pruneLocked(key, now)
	}
}

func (l *SlidingWindowLimiter) pruneLocked(ip string, now time.Time) {
	list := l.attempts[ip]
	if len(list) == 0 {
		return
	}
	valid := list[:0]
	for _, t := range list {
		if now.Sub(t) < l.window {
			valid = append(valid, t)
		}
	}
	if len(valid) == 0 {
		delete(l.attempts, ip)
	} else {
		l.attempts[ip] = valid
	}
}

// BearerAuthMiddleware enforces static Bearer token authentication with failure rate-limiting.
// Tokens are extracted strictly from `Authorization: Bearer <token>` and rejected if passed via URL query.
func BearerAuthMiddleware(tokenSvc *service.TokenService, failLimiter *SlidingWindowLimiter) gin.HandlerFunc {
	return func(c *gin.Context) {
		ip := c.ClientIP()

		if failLimiter != nil && !failLimiter.Allow(ip) {
			c.AbortWithStatusJSON(http.StatusTooManyRequests, dto.ErrorResponse{
				Success: false,
				Error: dto.ErrorDetail{
					Code:    dto.ErrRateLimited,
					Message: "Too many failed authentication attempts, please retry later",
				},
			})
			return
		}

		// Explicitly forbid passing tokens in URL query parameters to avoid server/proxy access log leaks.
		if c.Query("token") != "" || c.Query("api_key") != "" || c.Query("access_token") != "" {
			if failLimiter != nil {
				failLimiter.RecordFailure(ip)
			}
			c.AbortWithStatusJSON(http.StatusUnauthorized, dto.ErrorResponse{
				Success: false,
				Error: dto.ErrorDetail{
					Code:    dto.ErrUnauthorized,
					Message: "API tokens must be passed via Authorization header, not URL query parameters",
				},
			})
			return
		}

		authHeader := strings.TrimSpace(c.GetHeader("Authorization"))
		if authHeader == "" {
			if failLimiter != nil {
				failLimiter.RecordFailure(ip)
			}
			c.AbortWithStatusJSON(http.StatusUnauthorized, dto.ErrorResponse{
				Success: false,
				Error: dto.ErrorDetail{
					Code:    dto.ErrUnauthorized,
					Message: "Missing Authorization Bearer token",
				},
			})
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
			if failLimiter != nil {
				failLimiter.RecordFailure(ip)
			}
			c.AbortWithStatusJSON(http.StatusUnauthorized, dto.ErrorResponse{
				Success: false,
				Error: dto.ErrorDetail{
					Code:    dto.ErrUnauthorized,
					Message: "Invalid Authorization header format",
				},
			})
			return
		}

		authCtx, err := tokenSvc.Authenticate(parts[1], ip)
		if err != nil {
			if failLimiter != nil {
				failLimiter.RecordFailure(ip)
			}
			c.AbortWithStatusJSON(http.StatusUnauthorized, dto.ErrorResponse{
				Success: false,
				Error: dto.ErrorDetail{
					Code:    dto.ErrUnauthorized,
					Message: "Invalid or revoked API token",
				},
			})
			return
		}

		c.Set(dto.AuthContextKey, authCtx)
		c.Next()
	}
}

// AuthContextFrom returns the authenticated token identity stored by
// BearerAuthMiddleware, or nil when the request is unauthenticated.
func AuthContextFrom(c *gin.Context) *service.AuthContext {
	val, exists := c.Get(dto.AuthContextKey)
	if !exists {
		return nil
	}
	authCtx, _ := val.(*service.AuthContext)
	return authCtx
}

// adminOnlyReadPaths are GET endpoints that expose secrets or key material
// and are therefore admin-only even for reads.
var adminOnlyReadPaths = map[string]bool{
	"/api/v1/tokens":                     true,
	"/api/v1/tokens/:id":                 true,
	"/api/v1/audit-logs":                 true,
	"/api/v1/xray/config":                true,
	"/api/v1/inbounds/:id/wg-client":     true,
	"/api/v1/wireguard/peers/:id/config": true,
}

// RoleGuardMiddleware enforces token roles after BearerAuthMiddleware has
// authenticated the request. Admin (and bootstrap) tokens pass through.
// Read-only tokens may only perform safe reads: every write method is
// rejected, as are the token management endpoints and the reads listed in
// adminOnlyReadPaths. Rejections use 403 FORBIDDEN (not 401): the token is
// valid, it just lacks the role for this operation.
func RoleGuardMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		authCtx := AuthContextFrom(c)
		if authCtx == nil || authCtx.IsAdmin() {
			c.Next()
			return
		}

		denied := false
		if c.Request.Method != http.MethodGet {
			denied = true
		} else if adminOnlyReadPaths[c.FullPath()] {
			denied = true
		}
		if denied {
			c.AbortWithStatusJSON(http.StatusForbidden, dto.ErrorResponse{
				Success: false,
				Error: dto.ErrorDetail{
					Code:    dto.ErrForbidden,
					Message: "Read-only token: this operation requires an admin token",
				},
			})
			return
		}
		c.Next()
	}
}

// AuditMiddleware records authenticated write operations to the audit log.
// It must run after BearerAuthMiddleware (it needs the auth context) but
// before RoleGuardMiddleware: a guard rejection aborts the chain, so a
// later-registered audit middleware would never run and denied attempts
// would go unrecorded. Reads are not recorded. The insert is best-effort
// and never fails the request it describes.
func AuditMiddleware(db *gorm.DB) gin.HandlerFunc {
	auditSvc := service.NewAuditService(db)
	return func(c *gin.Context) {
		if c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead {
			c.Next()
			return
		}
		c.Next()

		authCtx := AuthContextFrom(c)
		if authCtx == nil {
			return
		}
		// Path/query parameters only; request bodies are never stored
		// (they may contain secrets). Sensitive parameter values are
		// redacted inside AuditService.Record.
		params := make(map[string]string)
		for _, p := range c.Params {
			params["path:"+p.Key] = p.Value
		}
		for key, values := range c.Request.URL.Query() {
			if len(values) > 0 {
				params["query:"+key] = values[0]
			}
		}
		auditSvc.Record(service.AuditEntry{
			TokenID:     authCtx.TokenID,
			TokenName:   authCtx.TokenName,
			TokenPrefix: authCtx.TokenPrefix,
			Method:      c.Request.Method,
			Path:        c.Request.URL.Path,
			Params:      params,
			StatusCode:  c.Writer.Status(),
			ClientIP:    c.ClientIP(),
		})
	}
}
