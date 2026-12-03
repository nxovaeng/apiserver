package service

import (
	"testing"

	"xray-panel-server/internal/dto"
	"xray-panel-server/internal/models"
)

func TestCreateTokenRole(t *testing.T) {
	db, cfg, _ := setupTokenTestEnv(t)
	svc := NewTokenService(db, cfg, "test")

	// Explicit read-only role is stored and echoed back.
	ro, err := svc.Create(dto.CreateTokenRequest{Name: "readonly", Role: "read-only"})
	if err != nil {
		t.Fatalf("Create read-only token: %v", err)
	}
	if ro.Token.Role != models.TokenRoleReadOnly {
		t.Fatalf("created token role = %q, want %q", ro.Token.Role, models.TokenRoleReadOnly)
	}
	var row models.APIToken
	if err := db.First(&row, "id = ?", ro.Token.ID).Error; err != nil {
		t.Fatalf("fetch token row: %v", err)
	}
	if row.Role != models.TokenRoleReadOnly {
		t.Fatalf("stored role = %q, want %q", row.Role, models.TokenRoleReadOnly)
	}

	// Empty role defaults to admin.
	admin, err := svc.Create(dto.CreateTokenRequest{Name: "admin-default"})
	if err != nil {
		t.Fatalf("Create default token: %v", err)
	}
	if admin.Token.Role != models.TokenRoleAdmin {
		t.Fatalf("default token role = %q, want %q", admin.Token.Role, models.TokenRoleAdmin)
	}

	// Unknown role is rejected, not silently normalized.
	if _, err := svc.Create(dto.CreateTokenRequest{Name: "bad", Role: "superuser"}); err == nil {
		t.Fatal("unknown role must be rejected")
	}
}

func TestAuthenticateRolePropagation(t *testing.T) {
	db, cfg, _ := setupTokenTestEnv(t)
	svc := NewTokenService(db, cfg, "test")

	ro, err := svc.Create(dto.CreateTokenRequest{Name: "ro", Role: "read-only"})
	if err != nil {
		t.Fatalf("Create read-only token: %v", err)
	}
	ctx, err := svc.Authenticate(ro.PlaintextToken, "127.0.0.1")
	if err != nil {
		t.Fatalf("Authenticate read-only token: %v", err)
	}
	if ctx.Role != models.TokenRoleReadOnly || ctx.IsAdmin() {
		t.Fatalf("read-only auth context = %+v, want role read-only / IsAdmin false", ctx)
	}
	if got := svc.Verify(ctx).TokenRole; got != models.TokenRoleReadOnly {
		t.Fatalf("Verify token_role = %q, want %q", got, models.TokenRoleReadOnly)
	}

	admin, err := svc.Create(dto.CreateTokenRequest{Name: "admin", Role: "admin"})
	if err != nil {
		t.Fatalf("Create admin token: %v", err)
	}
	ctx, err = svc.Authenticate(admin.PlaintextToken, "127.0.0.1")
	if err != nil {
		t.Fatalf("Authenticate admin token: %v", err)
	}
	if ctx.Role != models.TokenRoleAdmin || !ctx.IsAdmin() {
		t.Fatalf("admin auth context = %+v, want role admin / IsAdmin true", ctx)
	}
}

func TestAuthenticateLegacyEmptyRoleIsAdmin(t *testing.T) {
	db, cfg, _ := setupTokenTestEnv(t)
	raw, _, _, _, err := models.GenerateAPIToken()
	if err != nil {
		t.Fatalf("GenerateAPIToken: %v", err)
	}
	// A row written before roles existed has an empty Role.
	legacy := models.APIToken{
		Name:        "legacy",
		TokenPrefix: models.TokenDisplayPrefix(raw),
		TokenHash:   models.HashAPIToken(raw),
		Salt:        "",
		Role:        "",
	}
	if err := db.Create(&legacy).Error; err != nil {
		t.Fatalf("create legacy token row: %v", err)
	}

	svc := NewTokenService(db, cfg, "test")
	ctx, err := svc.Authenticate(raw, "127.0.0.1")
	if err != nil {
		t.Fatalf("Authenticate legacy token: %v", err)
	}
	if !ctx.IsAdmin() || ctx.Role != models.TokenRoleAdmin {
		t.Fatalf("legacy auth context = %+v, want admin", ctx)
	}
	if got := svc.Verify(ctx).TokenRole; got != models.TokenRoleAdmin {
		t.Fatalf("Verify token_role = %q, want %q", got, models.TokenRoleAdmin)
	}

	// Bootstrap tokens are admin too.
	cfg.Auth.BootstrapTokens = []string{"xrp_bootstrap-role-test"}
	ctx, err = svc.Authenticate("xrp_bootstrap-role-test", "127.0.0.1")
	if err != nil {
		t.Fatalf("Authenticate bootstrap token: %v", err)
	}
	if !ctx.IsAdmin() {
		t.Fatalf("bootstrap auth context = %+v, want admin", ctx)
	}
}
