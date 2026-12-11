package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/deliveryhttp"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/validate"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"go.gh.ink/toolbox/data"
)

// smtpCeiling 无论调用者的截止时间如何，都能限制一个 SMTP 交换
const smtpCeiling = 15 * time.Second

// smtpFarewell 限制服务器确认会话结束的等待时间
const smtpFarewell = 2 * time.Second

// deliverSMTP 在调用者和传输的截止时间内执行 SMTP 交换
func deliverSMTP(ctx context.Context, cfg connector.SMTPConfig, to string, message Email) error {
	sender, err := smtpSender(cfg, to)
	if err != nil {
		return err
	}

	// 打开连接并将其生命周期绑定到调用者
	tlsConfig := &tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12}
	conn, release, err := dialSMTP(ctx, cfg, tlsConfig)
	if err != nil {
		return err
	}
	defer release()

	// 在发送消息之前，先引入实例并进行认证
	client, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		return err
	}
	defer client.Close()
	if err = client.Hello(smtpClientName(cfg)); err != nil {
		return err
	}
	if err = authenticateSMTP(client, cfg, tlsConfig); err != nil {
		return err
	}
	if err = writeSMTP(client, sender, to, smtpMessage(sender, to, message, time.Now())); err != nil {
		return err
	}

	// 在已接受的消息情况下，结束会话而不报告失败
	_ = conn.SetDeadline(time.Now().Add(smtpFarewell))
	_ = client.Quit()
	return nil
}

// smtpSender 验证信封地址并解析配置的发送方信息
func smtpSender(cfg connector.SMTPConfig, to string) (*mail.Address, error) {
	if cfg.Host == "" || cfg.From == "" {
		return nil, apperrors.ErrMailNotConfigured
	}
	if strings.ContainsAny(to, "\r\n") || strings.ContainsAny(cfg.From, "\r\n") {
		return nil, apperrors.ErrMailAddressInvalid
	}
	sender, err := mail.ParseAddress(cfg.From)
	if err != nil {
		return nil, apperrors.ErrMailSenderInvalid
	}
	return sender, nil
}

// dialSMTP 连接到服务器并通过其释放函数返回连接状态
func dialSMTP(ctx context.Context, cfg connector.SMTPConfig, tlsConfig *tls.Config) (net.Conn, func(), error) {
	raw, err := deliveryhttp.DialContext(ctx, "tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return nil, nil, err
	}

	// 限制套接字的生命周期，并在调用者取消时关闭它
	deadline := time.Now().Add(smtpCeiling)
	if callerDeadline, ok := ctx.Deadline(); ok && callerDeadline.Before(deadline) {
		deadline = callerDeadline
	}
	if err = raw.SetDeadline(deadline); err != nil {
		raw.Close()
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })

	// 释放操作会关闭 SMTP 连接并清除其取消钩子
	release := func() {
		stop()
		raw.Close()
	}

	if cfg.TLS {
		return tls.Client(raw, tlsConfig), release, nil
	}
	return raw, release, nil
}

// smtpClientName 选择通过 EHLO 命令向服务器宣告的主机名
func smtpClientName(cfg connector.SMTPConfig) string {
	if cfg.ClientName != "" {
		return cfg.ClientName
	}
	origin, err := url.Parse(config.Get().URLs.API)
	if err != nil || origin.Hostname() == "" {
		return "localhost"
	}

	// 公告一个由 SMTP 要求的括号形式 literal 地址
	host := origin.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() != nil {
			return data.StrConcat("[", ip.String(), "]")
		}
		return data.StrConcat("[IPv6:", ip.String(), "]")
	}
	return host
}

// authenticateSMTP 协商传输层加密并验证连接器身份
func authenticateSMTP(client *smtp.Client, cfg connector.SMTPConfig, tlsConfig *tls.Config) error {
	if !cfg.TLS {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(tlsConfig); err != nil {
				return err
			}
		} else if !config.Get().Development {
			return apperrors.ErrMailTLSRequired
		}
	}
	if cfg.Username == "" {
		return nil
	}

	auth, err := smtpAuth(client, cfg)
	if err != nil {
		return err
	}
	return client.Auth(auth)
}

// smtpAuth 从服务器公布的机制中选择一个身份验证交换方式
func smtpAuth(client *smtp.Client, cfg connector.SMTPConfig) (smtp.Auth, error) {
	_, advertised := client.Extension("AUTH")
	mechanisms := strings.Fields(strings.ToUpper(advertised))

	switch {
	case slices.Contains(mechanisms, "PLAIN"):
		return smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host), nil
	case slices.Contains(mechanisms, "LOGIN"):
		return &loginAuth{username: cfg.Username, password: cfg.Password}, nil
	}
	return nil, apperrors.ErrMailAuthenticationUnsupported
}

// loginAuth 实现 AUTH LOGIN 交换
type loginAuth struct {
	username string
	password string
	answered int
}

// Start 在加密或回环连接上开启交换
func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS && !validate.LoopbackHost(server.Name) {
		return "", nil, apperrors.ErrMailTLSRequired
	}
	return "LOGIN", nil, nil
}

// Next 回答用户名质询，然后回答密码质询
func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.answered++

	switch a.answered {
	case 1:
		return []byte(a.username), nil
	case 2:
		return []byte(a.password), nil
	}
	return nil, apperrors.ErrMailAuthenticationUnsupported
}

// smtpMessage 生成邮件头，在有 HTML 正文时附上两种 MIME 表示
func smtpMessage(sender *mail.Address, to string, mail Email, sent time.Time) string {
	var message strings.Builder
	headers := []string{
		data.StrConcat("From: ", sender.String()), data.StrConcat("To: ", to),
		data.StrConcat("Subject: ", mime.QEncoding.Encode("utf-8", mail.Subject)),
		data.StrConcat("Date: ", sent.Format(time.RFC1123Z)), data.StrConcat("Message-ID: ", smtpMessageID(sender)),
		"MIME-Version: 1.0",
	}
	message.WriteString(strings.Join(headers, "\r\n"))
	message.WriteString("\r\n")

	if mail.HTML == "" {
		message.WriteString("Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
		writeQuotedMail(&message, mail.Text)
	} else {
		// 纯文本在前，邮件客户端可选择自己支持的最后一种格式
		parts := multipart.NewWriter(&message)
		contentType := mime.FormatMediaType("multipart/alternative", map[string]string{"boundary": parts.Boundary()})
		message.WriteString(data.StrConcat("Content-Type: ", contentType, "\r\n\r\n"))
		for _, section := range []struct{ kind, body string }{{"text/plain", mail.Text}, {"text/html", mail.HTML}} {
			header := textproto.MIMEHeader{}
			header.Set("Content-Type", data.StrConcat(section.kind, "; charset=UTF-8"))
			header.Set("Content-Transfer-Encoding", "quoted-printable")
			part, _ := parts.CreatePart(header)
			writeQuotedMail(part, section.body)
		}
		_ = parts.Close()
	}
	return message.String()
}

// writeQuotedMail 把 UTF-8 正文写入内存中的 MIME 消息
func writeQuotedMail(dst io.Writer, body string) {
	encoded := quotedprintable.NewWriter(dst)
	_, _ = io.WriteString(encoded, body)
	_ = encoded.Close()
	_, _ = io.WriteString(dst, "\r\n")
}

// smtpMessageID 在发送方域内生成一个唯一的消息标识符
func smtpMessageID(sender *mail.Address) string {
	domain := sender.Address[strings.LastIndexByte(sender.Address, '@')+1:]
	for _, r := range domain {
		if r > 0x7e || r <= ' ' {
			domain = "localhost"
			break
		}
	}
	return data.StrConcat("<", security.MailMessageNonce(), "@", domain, ">")
}

// writeSMTP 发送信封，并在服务器接受消息后返回
func writeSMTP(client *smtp.Client, sender *mail.Address, to, message string) error {
	if err := client.Mail(sender.Address); err != nil {
		return refusal(err)
	}
	if err := client.Rcpt(to); err != nil {
		return refusal(err)
	}
	out, err := client.Data()
	if err != nil {
		return refusal(err)
	}
	if _, err = io.WriteString(out, message); err != nil {
		return err
	}
	return refusal(out.Close())
}

// refusal 将永久性的负面回复标记为不值得重复
func refusal(err error) error {
	var reply *textproto.Error
	if errors.As(err, &reply) && reply.Code >= 500 && reply.Code <= 599 {
		return apperrors.WithCause(apperrors.ErrMailRejected, err)
	}
	return err
}
