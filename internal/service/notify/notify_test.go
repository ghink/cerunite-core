package notify

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"go.gh.ink/toolbox/data"
)

// fakeSMTP 描述一个本地 SMTP 会话的行为，并记录它接收到的内容
type fakeSMTP struct {
	extensions  []string
	quit        string
	rejectLogin bool
	recipient   string
	commands    []string
	credentials []string
	message     string
	finished    chan struct{}
}

// loadMailConfig 安装一个最小配置，允许回环投递
func loadMailConfig(t *testing.T, development bool) {
	t.Helper()
	data := fmt.Sprintf(`development: %t
urls:
  api: https://localhost:8080
  account: https://localhost:3000
security:
  encryption_key: MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=
  signing_key_file: unused.pem
  rp_id: localhost
delivery:
  allowed_cidrs: [127.0.0.0/8]
`, development)
	path := filepath.Join(t.TempDir(), "config.yaml")

	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.Load(path, nil); err != nil {
		t.Fatal(err)
	}
}

// startFakeSMTP 在回环监听器中为会话提供服务，并返回其连接器设置
func startFakeSMTP(t *testing.T, server *fakeSMTP) connector.SMTPConfig {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("local networking unavailable: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	server.finished = make(chan struct{})

	go func() {
		defer close(server.finished)
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
		server.serve(textproto.NewConn(raw))
	}()

	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	return connector.SMTPConfig{Host: "127.0.0.1", Port: port, From: "Cerunite <accounts@example.com>"}
}

// serve 在客户端离开或脚本会话结束之前，持续响应 SMTP 命令
func (s *fakeSMTP) serve(conn *textproto.Conn) {
	_ = conn.PrintfLine("220 localhost ESMTP")
	for {
		line, err := conn.ReadLine()
		if err != nil {
			return
		}
		s.commands = append(s.commands, line)
		if !s.answer(conn, line) {
			return
		}
	}
}

// answer 响应一个命令，并报告会话是否继续
func (s *fakeSMTP) answer(conn *textproto.Conn, line string) bool {
	switch {
	case strings.HasPrefix(line, "EHLO "):
		s.greet(conn)
	case strings.HasPrefix(line, "AUTH "):
		return s.authenticate(conn, line)
	case strings.HasPrefix(line, "RCPT TO:") && s.recipient != "":
		_ = conn.PrintfLine("%s", s.recipient)
	case strings.HasPrefix(line, "MAIL FROM:"), strings.HasPrefix(line, "RCPT TO:"):
		_ = conn.PrintfLine("250 OK")
	case line == "DATA":
		return s.accept(conn)
	case line == "QUIT":
		s.leave(conn)
		return false
	default:
		_ = conn.PrintfLine("502 Unexpected command")
		return false
	}
	return true
}

// greet 使用预定义的扩展行与 EHLO 进行响应
func (s *fakeSMTP) greet(conn *textproto.Conn) {
	_ = conn.PrintfLine("250-localhost greets the client")
	for _, extension := range s.extensions {
		_ = conn.PrintfLine("250-%s", extension)
	}
	_ = conn.PrintfLine("250 HELP")
}

// authenticate 记录通过 AUTH PLAIN 或 AUTH LOGIN 方式提交的凭据
func (s *fakeSMTP) authenticate(conn *textproto.Conn, line string) bool {
	fields := strings.Fields(line)
	switch {
	case len(fields) == 3 && fields[1] == "PLAIN":
		raw, _ := base64.StdEncoding.DecodeString(fields[2])
		s.credentials = strings.Split(string(raw), "\x00")

	case len(fields) == 2 && fields[1] == "LOGIN":
		for _, challenge := range []string{"Username:", "Password:"} {
			_ = conn.PrintfLine("334 %s", base64.StdEncoding.EncodeToString([]byte(challenge)))
			answer, err := conn.ReadLine()
			if err != nil {
				return false
			}
			raw, _ := base64.StdEncoding.DecodeString(answer)
			s.credentials = append(s.credentials, string(raw))
		}

	default:
		_ = conn.PrintfLine("504 Unrecognised authentication type")
		return true
	}

	if s.rejectLogin {
		_ = conn.PrintfLine("535 Authentication credentials invalid")
		return true
	}
	_ = conn.PrintfLine("235 Authenticated")
	return true
}

// accept 存储消息并确认它，除非会话在没有回复的情况下结束
func (s *fakeSMTP) accept(conn *textproto.Conn) bool {
	_ = conn.PrintfLine("354 Send data")
	data, err := conn.ReadDotBytes()
	if err != nil {
		return false
	}
	s.message = string(data)
	_ = conn.PrintfLine("250 Accepted")
	return s.quit != "disconnect"
}

// leave 按测试脚本应答 QUIT，或保持静默直至客户端放弃
func (s *fakeSMTP) leave(conn *textproto.Conn) {
	switch s.quit {
	case "":
		_ = conn.PrintfLine("221 Bye")
	case "silent":
		_, _ = conn.ReadLine()
	default:
		_ = conn.PrintfLine("%s", s.quit)
	}
}

// sent 报告会话是否记录了带有给定前缀的命令
func (s *fakeSMTP) sent(prefix string) bool {
	for _, command := range s.commands {
		if strings.HasPrefix(command, prefix) {
			return true
		}
	}
	return false
}

// TestSMTPEnvelopeAndProductionTLS 验证 SMTP 信封和生产 TLS
func TestSMTPEnvelopeAndProductionTLS(t *testing.T) {
	for _, development := range []bool{true, false} {
		t.Run(fmt.Sprint(development), func(t *testing.T) {
			loadMailConfig(t, development)
			server := &fakeSMTP{}
			cfg := startFakeSMTP(t, server)

			err := sendSMTP(context.Background(), cfg, "person@example.com", Email{Subject: "Verification", Text: "123456"})
			<-server.finished

			if !development {
				if !errors.Is(err, apperrors.ErrMailTLSRequired) || server.sent("MAIL FROM:") {
					t.Fatalf("production must require TLS: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !server.sent("MAIL FROM:<accounts@example.com>") || !server.sent("RCPT TO:<person@example.com>") {
				t.Fatalf("unexpected SMTP envelope %q", server.commands)
			}
			if !strings.Contains(server.message, "123456") || !strings.Contains(server.message, "accounts@example.com") {
				t.Fatal("missing message fields")
			}
		})
	}
}

// TestSMTPAcceptedMessageSurvivesSessionEndFailure 验证 QUIT 失败不会使已被接收的邮件变为投递失败
func TestSMTPAcceptedMessageSurvivesSessionEndFailure(t *testing.T) {
	loadMailConfig(t, true)
	for _, quit := range []string{"disconnect", "500 Command unrecognised", "421 Closing transmission channel", "silent"} {
		t.Run(quit, func(t *testing.T) {
			server := &fakeSMTP{quit: quit}
			cfg := startFakeSMTP(t, server)
			ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
			defer cancel()

			if err := sendSMTP(ctx, cfg, "person@example.com", Email{Subject: "Verification", Text: "123456"}); err != nil {
				t.Fatalf("accepted message reported as failed: %v", err)
			}
			cancel()
			<-server.finished

			if !strings.Contains(server.message, "123456") {
				t.Fatal("message was not accepted before the session ended")
			}
		})
	}
}

// TestSMTPRejectedMessageRemainsAFailure 在确认接受之前先检查拒绝情况
func TestSMTPRejectedMessageRemainsAFailure(t *testing.T) {
	loadMailConfig(t, true)
	server := &fakeSMTP{extensions: []string{"AUTH PLAIN LOGIN"}, rejectLogin: true}
	cfg := startFakeSMTP(t, server)
	cfg.Username, cfg.Password = "mailer", "wrong-password"

	err := sendSMTP(context.Background(), cfg, "person@example.com", Email{Subject: "Verification", Text: "123456"})
	<-server.finished

	var reply *textproto.Error
	if !errors.Is(err, apperrors.ErrMailDelivery) || !errors.As(err, &reply) || reply.Code != 535 {
		t.Fatalf("authentication refusal lost its cause: %v", err)
	}
	if server.sent("MAIL FROM:") || strings.Contains(err.Error(), "wrong-password") {
		t.Fatal("message was sent or credentials were disclosed after a refusal")
	}
}

// TestSMTPDistinguishesPermanentRefusalOfTheMessage 仅检查对信封的永久回复是否被标记
func TestSMTPDistinguishesPermanentRefusalOfTheMessage(t *testing.T) {
	loadMailConfig(t, true)
	for reply, permanent := range map[string]bool{"550 No such user here": true, "451 Try again later": false} {
		server := &fakeSMTP{recipient: reply}
		cfg := startFakeSMTP(t, server)

		err := sendSMTP(context.Background(), cfg, "person@example.com", Email{Subject: "Verification", Text: "123456"})
		<-server.finished
		var cause *textproto.Error
		if !errors.Is(err, apperrors.ErrMailDelivery) || !errors.As(err, &cause) || server.sent("DATA") {
			t.Fatalf("refused recipient was not reported with its reply: %v", err)
		}
		if errors.Is(err, apperrors.ErrMailRejected) != permanent {
			t.Fatalf("reply %q classified as permanent=%t", reply, !permanent)
		}
	}

	// 验证 SMTP 登录被拒时将失败归到连接器，邮件本身尚未提交
	server := &fakeSMTP{extensions: []string{"AUTH PLAIN"}, rejectLogin: true}
	cfg := startFakeSMTP(t, server)
	cfg.Username, cfg.Password = "mailer", "wrong-password"
	err := sendSMTP(context.Background(), cfg, "person@example.com", Email{Subject: "Verification", Text: "123456"})
	<-server.finished
	if errors.Is(err, apperrors.ErrMailRejected) || !errors.Is(err, apperrors.ErrMailDelivery) {
		t.Fatalf("authentication refusal was classified as a refused message: %v", err)
	}
}

// TestSMTPMessageCarriesDateAndMessageID 检查常见邮件服务器所需的标头
func TestSMTPMessageCarriesDateAndMessageID(t *testing.T) {
	loadMailConfig(t, true)
	identifiers := map[string]bool{}

	plain := data.StrConcat(strings.Repeat("验证码", 180), "\n123456")
	for _, extensions := range [][]string{nil, {"8BITMIME"}} {
		server := &fakeSMTP{extensions: extensions}
		cfg := startFakeSMTP(t, server)
		if err := sendSMTP(context.Background(), cfg, "person@example.com", Email{Subject: "验证码", Text: plain}); err != nil {
			t.Fatal(err)
		}
		<-server.finished
		message, err := mail.ReadMessage(strings.NewReader(server.message))
		if err != nil {
			t.Fatal(err)
		}

		// 检查源日期和唯一标识符
		sent, err := message.Header.Date()
		if err != nil || time.Since(sent).Abs() > time.Minute {
			t.Fatalf("missing or implausible Date header: %v %v", sent, err)
		}
		id := message.Header.Get("Message-ID")
		if len(id) < 30 || !strings.HasPrefix(id, "<") || !strings.HasSuffix(id, "@example.com>") || strings.ContainsAny(id, " \t") {
			t.Fatalf("unexpected Message-ID %q", id)
		}
		identifiers[id] = true

		// 检查声明的编码和解码内容
		subject, err := new(mime.WordDecoder).DecodeHeader(message.Header.Get("Subject"))
		body, readErr := io.ReadAll(quotedprintable.NewReader(message.Body))
		if err != nil || readErr != nil || subject != "验证码" || string(body) != data.StrConcat(plain, "\n") {
			t.Fatalf("unexpected subject %q or body %q", subject, body)
		}
		if message.Header.Get("Content-Transfer-Encoding") != "quoted-printable" {
			t.Fatal("unexpected transfer encoding")
		}
		for line := range strings.SplitSeq(server.message, "\n") {
			if len(line) > 998 || len(line) != len([]rune(line)) {
				t.Fatal("message exceeded the SMTP line or octet range")
			}
		}
	}

	if len(identifiers) != 2 {
		t.Fatal("Message-ID was reused")
	}
}

// TestSMTPAnnouncesConfiguredOrDerivedHostName 验证 EHLO 使用配置的主机名或实例主机名
func TestSMTPAnnouncesConfiguredOrDerivedHostName(t *testing.T) {
	loadMailConfig(t, true)
	for configured, expected := range map[string]string{"": "EHLO localhost", "mail.example.net": "EHLO mail.example.net"} {
		server := &fakeSMTP{}
		cfg := startFakeSMTP(t, server)
		cfg.ClientName = configured

		if err := sendSMTP(context.Background(), cfg, "person@example.com", Email{Subject: "Verification", Text: "123456"}); err != nil {
			t.Fatal(err)
		}
		<-server.finished
		if len(server.commands) == 0 || server.commands[0] != expected {
			t.Fatalf("expected %q, received %q", expected, server.commands)
		}
	}

	// 检查带括号的 SMTP 形式的字面实例地址
	for origin, expected := range map[string]string{
		"https://api.example.test": "api.example.test", "https://192.0.2.7:8443": "[192.0.2.7]", "https://[2001:db8::7]": "[IPv6:2001:db8::7]",
	} {
		config.Get().URLs.API = origin
		if name := smtpClientName(connector.SMTPConfig{}); name != expected {
			t.Fatalf("expected %q for %q, received %q", expected, origin, name)
		}
	}
}

// TestSMTPAuthenticatesWithAdvertisedMechanism 验证机制遵循服务器的提议
func TestSMTPAuthenticatesWithAdvertisedMechanism(t *testing.T) {
	loadMailConfig(t, true)
	cases := []struct{ offer, command string }{
		{"AUTH LOGIN XOAUTH2", "AUTH LOGIN"},
		{"AUTH LOGIN PLAIN", "AUTH PLAIN "},
		{"AUTH login", "AUTH LOGIN"},
	}

	for _, item := range cases {
		t.Run(item.offer, func(t *testing.T) {
			server := &fakeSMTP{extensions: []string{item.offer}}
			cfg := startFakeSMTP(t, server)
			cfg.Username, cfg.Password = "mailer@example.com", "correct horse"

			if err := sendSMTP(context.Background(), cfg, "person@example.com", Email{Subject: "Verification", Text: "123456"}); err != nil {
				t.Fatal(err)
			}
			<-server.finished
			if !server.sent(item.command) || !server.sent("MAIL FROM:") {
				t.Fatalf("unexpected exchange %q", server.commands[:2])
			}
			if got := strings.Join(server.credentials, "|"); strings.TrimPrefix(got, "|") != "mailer@example.com|correct horse" {
				t.Fatal("credentials were not presented in the expected form")
			}
		})
	}
}

// TestSMTPRefusesUnsupportedAuthentication 在发送凭据之前，会先验证那些未知或缺失的机制是否失败
func TestSMTPRefusesUnsupportedAuthentication(t *testing.T) {
	loadMailConfig(t, true)
	for _, extensions := range [][]string{{"AUTH XOAUTH2 GSSAPI"}, {"SIZE 1000000"}} {
		server := &fakeSMTP{extensions: extensions}
		cfg := startFakeSMTP(t, server)
		cfg.Username, cfg.Password = "mailer@example.com", "correct horse"

		err := sendSMTP(context.Background(), cfg, "person@example.com", Email{Subject: "Verification", Text: "123456"})
		<-server.finished
		if !errors.Is(err, apperrors.ErrMailAuthenticationUnsupported) || !errors.Is(err, apperrors.ErrMailDelivery) {
			t.Fatalf("unsupported authentication was not identified: %v", err)
		}
		if server.sent("AUTH ") || server.sent("MAIL FROM:") {
			t.Fatalf("credentials or mail were sent after %d commands", len(server.commands))
		}
	}

	// 检查 LOGIN 交换是否拒绝未加密的远程服务器以及多余的质询
	login := &loginAuth{username: "mailer", password: "secret"}
	if _, _, err := login.Start(&smtp.ServerInfo{Name: "smtp.example.com"}); !errors.Is(err, apperrors.ErrMailTLSRequired) {
		t.Fatalf("credentials offered without encryption: %v", err)
	}
	for range 2 {
		if _, err := login.Next(nil, true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := login.Next(nil, true); !errors.Is(err, apperrors.ErrMailAuthenticationUnsupported) {
		t.Fatalf("surplus challenge was answered: %v", err)
	}
}

// TestSMTPHonoursCancellationAndDeadline 验证问候语在投递过程中不会超过其有效期
func TestSMTPHonoursCancellationAndDeadline(t *testing.T) {
	loadMailConfig(t, true)
	for _, cancellation := range []bool{true, false} {
		t.Run(strconv.FormatBool(cancellation), func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			_, portString, _ := net.SplitHostPort(listener.Addr().String())
			port, _ := strconv.Atoi(portString)
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			defer cancel()
			finished := make(chan struct{})

			// 接受连接，且绝不发送问候语
			go func() {
				defer close(finished)
				raw, err := listener.Accept()
				if err != nil {
					return
				}
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(time.Second))
				if cancellation {
					cancel()
				}
				_, _ = io.Copy(io.Discard, raw)
			}()

			started := time.Now()
			cfg := connector.SMTPConfig{Host: "127.0.0.1", Port: port, From: "accounts@example.test"}
			err = sendSMTP(ctx, cfg, "person@example.test", Email{Subject: "Verification", Text: "123456"})
			if !errors.Is(err, apperrors.ErrMailDelivery) || time.Since(started) >= time.Second {
				t.Fatal("SMTP exchange ignored the job lifetime", err)
			}
			if cancellation && !errors.Is(err, context.Canceled) {
				t.Fatal("SMTP cancellation cause lost", err)
			}
			<-finished
		})
	}
}
