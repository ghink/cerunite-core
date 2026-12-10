package repository

import (
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
)

// NewVerifiedContactUser 从调用者已证明的联系人那里准备一个专用账号
func NewVerifiedContactUser(contact, displayName, passwordHash, applicationID string) *model.User {
	now := time.Now().UTC()
	user := &model.User{
		ID: security.UUID(), UID: security.UID(), PasswordHash: passwordHash,
		DisplayName: strings.TrimSpace(displayName), RegistrationClientID: applicationID,
		CreatedAt: now, UpdatedAt: now,
	}
	if user.DisplayName == "" {
		user.DisplayName = user.UID
	}
	if strings.Contains(contact, "@") {
		user.Email = &contact
	} else {
		user.Phone = &contact
	}
	return user
}
