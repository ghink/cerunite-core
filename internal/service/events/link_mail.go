package events

import (
	"context"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
)

// linkDigest 读取存储的链接引用，或者从之前排队的信息中恢复它
func (m Mail) linkDigest() string {
	if m.LinkHash != "" || (m.Purpose != "login" && m.Purpose != "reset" && m.Purpose != "invite") {
		return m.LinkHash
	}
	for line := range strings.SplitSeq(m.Body, "\n") {
		_, token, found := strings.Cut(strings.TrimSpace(line), "/link#token=")

		// 先核验此用途对应的令牌前缀、编码和长度
		if found && security.ValidPurposeToken(token, "") {
			return security.Digest(token)
		}
	}
	return ""
}

// deliverable 验证消息的单次使用链接是否仍对接收方可用
func (m Mail) deliverable(ctx context.Context) (bool, error) {
	digest := m.linkDigest()
	if digest == "" {
		return true, nil
	}
	live, err := database.ForContext(ctx).Context(ctx).Table("one_time_links").
		Where("hash=? AND purpose=? AND email=?", digest, m.Purpose, m.To).
		Where("used_at IS NULL AND expires_at>clock_timestamp()").Exist()
	return live, apperrors.WithContext(apperrors.WithCause(apperrors.ErrDeliveryQueue, err), "delivery.link.check")
}
