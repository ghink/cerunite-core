package notify

import (
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"
	"strings"

	"go.gh.ink/toolbox/data"
)

// writeMailAlternatives 先写入纯文本，再提供 HTML 以及它引用的内嵌图片
func writeMailAlternatives(dst *strings.Builder, mail Email) error {
	rich, files, err := inlineMailImages(mail.HTML)
	if err != nil {
		return err
	}
	parts := multipart.NewWriter(dst)
	kind := mime.FormatMediaType("multipart/alternative", map[string]string{"boundary": parts.Boundary()})
	dst.WriteString(data.StrConcat("Content-Type: ", kind, "\r\n\r\n"))
	writeTextPart(parts, "text/plain", mail.Text)
	if len(files) == 0 {
		writeTextPart(parts, "text/html", rich)
	} else {
		writeRelatedMail(parts, rich, files)
	}
	return parts.Close()
}

// writeTextPart 为一种正文设置字符集和传输编码
func writeTextPart(parts *multipart.Writer, kind, body string) {
	header := textproto.MIMEHeader{}
	header.Set("Content-Type", data.StrConcat(kind, "; charset=UTF-8"))
	header.Set("Content-Transfer-Encoding", "quoted-printable")
	part, _ := parts.CreatePart(header)
	writeQuotedMail(part, body)
}

// writeRelatedMail 把 HTML 和它依赖的图片写入同一个 MIME 分组
func writeRelatedMail(parts *multipart.Writer, rich string, files []inlineImage) {
	boundary := multipart.NewWriter(io.Discard).Boundary()
	header := textproto.MIMEHeader{}
	header.Set("Content-Type", mime.FormatMediaType("multipart/related", map[string]string{"boundary": boundary, "type": "text/html"}))
	part, _ := parts.CreatePart(header)
	group := multipart.NewWriter(part)
	_ = group.SetBoundary(boundary)
	writeTextPart(group, "text/html", rich)
	for _, file := range files {
		header := textproto.MIMEHeader{}
		header.Set("Content-Type", file.kind)
		header.Set("Content-ID", data.StrConcat("<", file.id, ">"))
		header.Set("Content-Disposition", "inline")
		header.Set("Content-Transfer-Encoding", "base64")
		part, _ := group.CreatePart(header)
		writeBase64Lines(part, file.body)
	}
	_ = group.Close()
}

// writeBase64Lines 每 57 字节生成不超过 76 个字符的 MIME 行
func writeBase64Lines(dst io.Writer, body []byte) {
	var line [76]byte
	for len(body) > 0 {
		n := min(len(body), 57)
		base64.StdEncoding.Encode(line[:], body[:n])
		_, _ = dst.Write(line[:base64.StdEncoding.EncodedLen(n)])
		_, _ = io.WriteString(dst, "\r\n")
		body = body[n:]
	}
}
