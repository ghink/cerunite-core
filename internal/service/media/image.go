package media

import (
	"bytes"
	"image"
	_ "image/jpeg"
	"image/png"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	_ "golang.org/x/image/webp"
)

// MaxUpload 限制可接受的头像上传大小，单位为字节
const MaxUpload = 5 << 20

// maxImageSide 限制上传图片的接受宽度和高度（单位：像素）
const maxImageSide = 8192

// maxImagePixels 限制上传图片的像素数限制
const maxImagePixels = 16_000_000

// Normalise 解码一个受限制的支撑头像图片，然后将其重新编码为直立的 PNG 格式
func Normalise(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > MaxUpload {
		return nil, apperrors.ErrImageInvalid
	}
	c, format, e := image.DecodeConfig(bytes.NewReader(raw))
	if e != nil || !acceptedImage(c, format) {
		return nil, apperrors.ErrImageInvalid
	}
	img, _, e := image.Decode(bytes.NewReader(raw))
	if e != nil {
		return nil, apperrors.ErrImageInvalid
	}

	// 在元数据被丢弃之前应用存储的朝向信息
	out := squareAvatar(img, storedOrientation(raw, format))
	var buf bytes.Buffer
	if e = png.Encode(&buf, out); e != nil {
		return nil, apperrors.ErrImageInvalid
	}
	return buf.Bytes(), nil
}

// acceptedImage 在像素解码之前，检查声明的格式和尺寸
func acceptedImage(c image.Config, format string) bool {
	if format != "jpeg" && format != "png" && format != "webp" {
		return false
	}
	if c.Width < 1 || c.Height < 1 || c.Width > maxImageSide || c.Height > maxImageSide {
		return false
	}
	return int64(c.Width)*int64(c.Height) <= maxImagePixels
}
