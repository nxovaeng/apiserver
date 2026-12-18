package models

import (
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// AcmeAccount is panel-side metadata for one acme.sh account profile.
// DNS credentials are never stored here: they live only in the account's
// own acme.sh account.conf (one config-home per account, because a second
// Cloudflare account would overwrite SAVED_CF_Token in a shared home).
// The default account keeps the historical layout (config-home = acme
// home, cert-home = nginx.cert_dir); extra accounts live under
// cert_dir/accounts/<slug> as both config-home and cert-home.
type AcmeAccount struct {
	ID        string `json:"id" gorm:"primaryKey"`
	Name      string `json:"name" gorm:"not null"`
	Slug      string `json:"slug" gorm:"uniqueIndex;not null"`
	CAServer  string `json:"ca_server" gorm:"default:letsencrypt"`
	Email     string `json:"email"`
	IsDefault bool   `json:"is_default" gorm:"default:false"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

// BeforeCreate generates UUID for new account.
func (a *AcmeAccount) BeforeCreate(tx *gorm.DB) error {
	if a.ID == "" {
		a.ID = uuid.New().String()
	}
	return nil
}
