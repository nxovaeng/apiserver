package models

import (
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// AuditLog records one authenticated write operation against the API: who
// (token identity), what (method + route path + redacted key parameters),
// and the outcome (HTTP status). Reads are not recorded, except that
// denied writes (e.g. a read-only token attempting a write) are recorded
// with their 403 status.
//
// Params holds a small JSON object of path/query parameters only. Request
// bodies are deliberately never stored: they may contain secrets (token
// plaintext, outbound passwords, WireGuard private keys, DNS API
// credentials). Values that look sensitive are replaced with "[REDACTED]".
type AuditLog struct {
	ID          string    `json:"id" gorm:"primaryKey"`
	CreatedAt   time.Time `json:"created_at" gorm:"index"`
	TokenID     string    `json:"token_id" gorm:"index"`
	TokenName   string    `json:"token_name" gorm:"index"`
	TokenPrefix string    `json:"token_prefix"`
	Method      string    `json:"method" gorm:"index"`
	Path        string    `json:"path" gorm:"index"`
	Params      string    `json:"params"`
	StatusCode  int       `json:"status_code" gorm:"index"`
	Success     bool      `json:"success" gorm:"index"`
	ClientIP    string    `json:"client_ip"`
}

// BeforeCreate ensures a UUID primary key is set.
func (a *AuditLog) BeforeCreate(tx *gorm.DB) error {
	if a.ID == "" {
		a.ID = uuid.New().String()
	}
	return nil
}
