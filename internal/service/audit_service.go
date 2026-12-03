package service

import (
	"encoding/json"
	"strings"

	"gorm.io/gorm"

	"xray-panel-server/internal/dto"
	"xray-panel-server/internal/models"
)

// AuditService records and lists API audit log entries.
type AuditService struct {
	db *gorm.DB
}

// NewAuditService constructs an AuditService.
func NewAuditService(db *gorm.DB) *AuditService {
	return &AuditService{db: db}
}

// AuditEntry is one write operation to record.
type AuditEntry struct {
	TokenID     string
	TokenName   string
	TokenPrefix string
	Method      string
	Path        string
	Params      map[string]string
	StatusCode  int
	ClientIP    string
}

// sensitiveParamKeys matches parameter names whose values must never be
// stored in the audit log.
var sensitiveParamKeys = []string{
	"token", "password", "passwd", "secret", "private", "cert", "key", "auth",
}

func isSensitiveParamKey(key string) bool {
	lower := strings.ToLower(key)
	for _, sub := range sensitiveParamKeys {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

const (
	// maxAuditParamValueLen caps a single stored parameter value.
	maxAuditParamValueLen = 128
	// maxAuditParamsLen caps the whole serialized params JSON.
	maxAuditParamsLen = 4096
)

// RedactParams returns a copy of params with sensitive values replaced and
// long values truncated. It never mutates its input.
func RedactParams(params map[string]string) map[string]string {
	out := make(map[string]string, len(params))
	for k, v := range params {
		if isSensitiveParamKey(k) {
			out[k] = "[REDACTED]"
			continue
		}
		if len(v) > maxAuditParamValueLen {
			v = v[:maxAuditParamValueLen] + "…"
		}
		out[k] = v
	}
	return out
}

// Record persists one audit entry. It is best-effort by design: a logging
// failure must never break the API call it describes, so errors are
// swallowed here (and only here).
func (s *AuditService) Record(e AuditEntry) {
	if s.db == nil {
		return
	}
	paramsJSON := "{}"
	if len(e.Params) > 0 {
		raw, err := json.Marshal(RedactParams(e.Params))
		if err == nil {
			paramsJSON = string(raw)
			if len(paramsJSON) > maxAuditParamsLen {
				paramsJSON = paramsJSON[:maxAuditParamsLen]
			}
		}
	}
	_ = s.db.Create(&models.AuditLog{
		TokenID:     e.TokenID,
		TokenName:   e.TokenName,
		TokenPrefix: e.TokenPrefix,
		Method:      e.Method,
		Path:        e.Path,
		Params:      paramsJSON,
		StatusCode:  e.StatusCode,
		Success:     e.StatusCode >= 200 && e.StatusCode < 300,
		ClientIP:    e.ClientIP,
	}).Error
}

// AuditListFilter narrows List results.
type AuditListFilter struct {
	Limit  int
	Offset int
	Method string
	// Q matches token name or token prefix (substring).
	Q string
}

// List returns audit entries newest first.
func (s *AuditService) List(f AuditListFilter) (*dto.AuditLogListResponse, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	q := s.db.Model(&models.AuditLog{})
	if f.Method != "" {
		q = q.Where("method = ?", strings.ToUpper(f.Method))
	}
	if f.Q != "" {
		like := "%" + f.Q + "%"
		q = q.Where("token_name LIKE ? OR token_prefix LIKE ?", like, like)
	}

	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, NewInternalError("Failed to count audit logs", err)
	}
	var rows []models.AuditLog
	if err := q.Order("created_at DESC").Limit(limit).Offset(offset).Find(&rows).Error; err != nil {
		return nil, NewInternalError("Failed to list audit logs", err)
	}

	dtos := make([]dto.AuditLogDTO, len(rows))
	for i, r := range rows {
		dtos[i] = dto.AuditLogDTO{
			ID:          r.ID,
			CreatedAt:   r.CreatedAt,
			TokenID:     r.TokenID,
			TokenName:   r.TokenName,
			TokenPrefix: r.TokenPrefix,
			Method:      r.Method,
			Path:        r.Path,
			Params:      r.Params,
			StatusCode:  r.StatusCode,
			Success:     r.Success,
			ClientIP:    r.ClientIP,
		}
	}
	return &dto.AuditLogListResponse{Logs: dtos, Total: total}, nil
}
