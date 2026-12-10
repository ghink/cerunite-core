package handler

import (
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/media"
	"github.com/gofiber/fiber/v3"
)

// publicAvatar 返回由存储系统选定的投递方式所支持的公开活跃头像
func publicAvatar(c fiber.Ctx) error {
	allowed, err := cache.Allow(c.Context(), "media-ip", c.IP(), 240, time.Minute)
	if err != nil {
		return err
	}
	if !allowed {
		return apperrors.WithRetryAfter(apperrors.ErrRequestRateLimited, time.Minute)
	}

	// 通过来源限流后再打开头像，下载方式由该资源使用的存储后端决定
	avatar, err := media.OpenAvatar(c.Context(), database.ForContext(c.Context()), c.Params("id"))
	if err != nil {
		return err
	}
	defer avatar.Close()
	c.Set("Cross-Origin-Resource-Policy", "cross-origin")
	c.Set("Referrer-Policy", "no-referrer")

	download, err := avatar.Fetch(c.Context())
	if err != nil {
		return err
	}
	return deliverAvatar(c, download)
}

// deliverAvatar 发送缓存的 PNG 文件或未缓存的重定向链接进行直接下载
func deliverAvatar(c fiber.Ctx, download media.Download) error {
	if download.Redirect != "" {
		c.Set("Cache-Control", "no-store")
		return c.Redirect().Status(fiber.StatusFound).To(download.Redirect)
	}
	if download.Body == nil {
		return apperrors.WithContext(apperrors.ErrAvatarStorageUnavailable, "media.serve")
	}
	c.Set("Content-Type", "image/png")
	c.Set("Cache-Control", "public, max-age=300")
	return c.Send(download.Body)
}
