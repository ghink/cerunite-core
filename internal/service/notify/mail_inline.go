package notify

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
	"golang.org/x/net/html"
)

// inlineImage 保存随正文投递的图片、媒体类型和内容标识
type inlineImage struct {
	id, kind string
	body     []byte
}

// inlineMailImages 把图片元素的 Base64 来源替换为邮件内引用，保留其余 HTML 原文
func inlineMailImages(markup string) (string, []inlineImage, error) {
	scanner := html.NewTokenizer(strings.NewReader(markup))
	var out strings.Builder
	var files []inlineImage
	seen := map[string]bool{}
	for {
		kind := scanner.Next()
		if kind == html.ErrorToken {
			if !errors.Is(scanner.Err(), io.EOF) {
				return "", nil, apperrors.ErrMailTemplateInvalid
			}
			out.Write(scanner.Raw())
			return out.String(), files, nil
		}

		raw := scanner.Raw()
		if (kind != html.StartTagToken && kind != html.SelfClosingTagToken) || len(raw) < 5 || !bytes.EqualFold(raw[:4], []byte("<img")) {
			out.Write(raw)
			continue
		}

		// 分词器可能原地解码属性，先保留未改写标签的原文
		original := string(raw)
		token := scanner.Token()
		file, err := inlineImageSource(&token)
		if err != nil {
			return "", nil, err
		}
		if file == nil {
			out.WriteString(original)
			continue
		}
		out.WriteString(token.String())
		if !seen[file.id] {
			seen[file.id] = true
			files = append(files, *file)
		}
	}
}

// inlineImageSource 只解码内嵌的位图，并核对声明类型与图片签名
func inlineImageSource(token *html.Token) (*inlineImage, error) {
	if token.Data != "img" {
		return nil, nil
	}
	for i, attr := range token.Attr {
		src := strings.TrimSpace(attr.Val)
		if attr.Key != "src" || len(src) < 5 || !strings.EqualFold(src[:5], "data:") {
			continue
		}

		header, encoded, found := strings.Cut(src[5:], ",")
		kind, ok := strings.CutSuffix(strings.ToLower(header), ";base64")
		if !ok || (kind != "image/png" && kind != "image/jpeg" && kind != "image/gif" && kind != "image/webp") {
			// 保留不转换为内嵌附件的其他来源，由邮件客户端决定是否显示
			return nil, nil
		}
		if !found {
			return nil, apperrors.ErrMailTemplateInvalid
		}
		body, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || http.DetectContentType(body) != kind {
			return nil, apperrors.ErrMailTemplateInvalid
		}

		sum := sha256.Sum256(body)
		id := data.StrConcat(hex.EncodeToString(sum[:]), "@cerunite.invalid")
		token.Attr[i].Val = data.StrConcat("cid:", id)
		return &inlineImage{id: id, kind: kind, body: body}, nil
	}
	return nil, nil
}
