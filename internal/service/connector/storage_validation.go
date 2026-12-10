package connector

import (
	"net"
	"net/url"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/regexp"
)

// validateStorage 验证对象存储标识符、来源和访问模式
func validateStorage(kind string, values map[string]any) error {
	name := String(values, "bucket")
	if !region.MatchString(String(values, "region")) || !bucket.MatchString(name) ||
		strings.Contains(name, "..") || net.ParseIP(name) != nil {
		return apperrors.ErrConnectorInvalid
	}
	if kind == "cos" && !regexp.MustCompile(`^[a-z0-9-]+-[0-9]+$`).MatchString(name) {
		return apperrors.ErrConnectorInvalid
	}
	if err := validateStorageURLs(values); err != nil {
		return err
	}

	access := String(values, "access")
	if kind == "cos" && access == "private" && String(values, "download_domain") == "" {
		return apperrors.ErrConnectorInvalid
	}
	if access == "public" && String(values, "public_base_url") == "" || access == "private" && String(values, "public_base_url") != "" {
		return apperrors.ErrConnectorInvalid
	}
	return nil
}

// validateStorageURLs 检查自定义存储来源和公共下载地址
func validateStorageURLs(values map[string]any) error {
	for _, key := range []string{"endpoint", "public_base_url", "download_domain"} {
		if value := String(values, key); value != "" {
			u, err := url.Parse(value)
			if err != nil || !ValidURL(value) || u.RawQuery != "" || u.Scheme != "https" ||
				(key == "endpoint" || key == "download_domain") && u.Path != "" && u.Path != "/" {
				return apperrors.ErrConnectorInvalid
			}
		}
	}
	return nil
}
