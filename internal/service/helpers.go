package service

import (
	cryptorand "crypto/rand"
	"encoding/hex"
	"math/big"
	"net"
	"strings"

	"gorm.io/gorm"

	"xray-panel-server/internal/dto"
	"xray-panel-server/internal/models"
)

// applyPagination applies Limit/Offset for the normalized page to tx.
// PaginationAll passes the query through unchanged (no limit).
func applyPagination(tx *gorm.DB, p dto.Pagination) *gorm.DB {
	p = p.Normalized()
	if p.All {
		return tx
	}
	return tx.Limit(p.PageSize).Offset(p.Offset())
}

// pagedResponse resolves the page/page_size echoed back in a list
// response. For PaginationAll the page size is the full row count.
func pagedResponse(p dto.Pagination, total int64) (page, pageSize int) {
	p = p.Normalized()
	if p.All {
		return 1, int(total)
	}
	return p.Page, p.PageSize
}

// countTotal returns the number of rows matched by tx (ignoring any
// Limit/Offset the caller may apply afterwards).
func countTotal(tx *gorm.DB) (int64, error) {
	var total int64
	if err := tx.Count(&total).Error; err != nil {
		return 0, err
	}
	return total, nil
}

func resolvePublicHost(db *gorm.DB) string {
	if host := models.GetServerPublicHost(db); host != "" {
		return cleanHost(host)
	}
	if sub := models.GetSubDomain(db); sub != "" {
		return cleanHost(sub)
	}
	return ""
}

func cleanHost(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "https://")
	raw = strings.TrimPrefix(raw, "http://")
	if idx := strings.Index(raw, "/"); idx != -1 {
		raw = raw[:idx]
	}
	if strings.Contains(raw, ":") {
		if h, _, err := net.SplitHostPort(raw); err == nil {
			return h
		}
	}
	return raw
}

func randomHex(numBytes int) string {
	buf := make([]byte, numBytes)
	_, _ = cryptorand.Read(buf)
	return hex.EncodeToString(buf)
}

func randomPort(min, max int) int {
	if max <= min {
		return min
	}
	n, err := cryptorand.Int(cryptorand.Reader, big.NewInt(int64(max-min+1)))
	if err != nil {
		return min
	}
	return int(n.Int64()) + min
}

func generateRandomSubdomain() string {
	const charset = "abcdefghijklmnopqrstuvwxyz0123456789"
	lengthBig, _ := cryptorand.Int(cryptorand.Reader, big.NewInt(3))
	length := int(lengthBig.Int64()) + 6

	b := make([]byte, length)
	maxIdx := big.NewInt(int64(len(charset)))
	for i := range b {
		n, _ := cryptorand.Int(cryptorand.Reader, maxIdx)
		b[i] = charset[n.Int64()]
	}
	return string(b)
}

// randomPortExcluding is randomPort that never returns exclude
// (the xray api_port). Falls back to a deterministic scan if the
// range is tiny.
func randomPortExcluding(min, max, exclude int) int {
	if max <= min {
		if min == exclude {
			return min + 1
		}
		return min
	}
	for i := 0; i < 64; i++ {
		if p := randomPort(min, max); p != exclude {
			return p
		}
	}
	for p := min; p <= max; p++ {
		if p != exclude {
			return p
		}
	}
	return min
}
