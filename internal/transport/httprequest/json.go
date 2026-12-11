// Package httprequest 读取 HTTP 请求正文、凭据和查询参数
package httprequest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"github.com/gofiber/fiber/v3"
)

// JSONBodyLimit 限制普通 JSON 请求的大小，头像上传另行处理
const JSONBodyLimit = 64 * 1024

// TemplateSettingsLimit 限制同时包含多种语言 HTML 邮件模板的管理配置请求
const TemplateSettingsLimit = 512 * 1024

// BindJSON 使用应用绑定器解码 JSON，并保留解析错误
func BindJSON(c fiber.Ctx, value any) error {
	return apperrors.WithCause(apperrors.ErrRequestInvalid, c.Bind().JSON(value))
}

// JSONBody 按普通请求的大小上限解码一个 JSON 对象
func JSONBody(c fiber.Ctx, value any) error {
	return LimitedJSON(c, value, JSONBodyLimit)
}

// StrictJSON 解码小型 JSON 请求，并拒绝未知字段和尾随数据
func StrictJSON(c fiber.Ctx, value any) error {
	return LimitedJSON(c, value, 4096)
}

// JSONContentType 判断请求是否声明了 JSON 媒体类型
func JSONContentType(c fiber.Ctx) bool {
	return MatchesMediaType(c.Get("Content-Type"), "application/json")
}

// MatchesMediaType 比较解析后的媒体类型，忽略类型参数
func MatchesMediaType(value, expected string) bool {
	media, _, err := mime.ParseMediaType(value)
	return err == nil && media == expected
}

// LimitedJSON 在调用方指定的大小上限内解码一个 JSON 对象
func LimitedJSON(c fiber.Ctx, value any, limit int) error {
	// 先核对媒体类型、请求大小和顶层对象，再交给字段解码器
	if !JSONContentType(c) {
		return apperrors.ErrRequestInvalid
	}
	body := c.Body()
	if len(body) > limit || !bytes.HasPrefix(bytes.TrimSpace(body), []byte{'{'}) {
		return apperrors.ErrRequestInvalid
	}

	// 将请求对象解码到目标类型，并报告未声明的字段
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return apperrors.WithCause(apperrors.ErrRequestInvalid, err)
	}

	// 第二次读取应到达文件末尾，以免把多个连续的 JSON 值当成一个请求
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		if err == nil {
			return apperrors.ErrRequestInvalid
		}
		return apperrors.WithCause(apperrors.ErrRequestInvalid, err)
	}
	return nil
}
