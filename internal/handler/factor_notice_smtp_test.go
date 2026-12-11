package handler

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
)

// factorNoticeSMTP 通过真实的 SMTP 连接器捕获本地邮件投递
func factorNoticeSMTP(t *testing.T) (connector.Record, <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")

	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { listener.Close() })
	messages := make(chan string, 4)
	go func() {
		for {
			connection, err := listener.Accept()

			if err != nil {
				return
			}

			go captureFactorNoticeMail(t, connection, messages)
		}
	}()
	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	sender := testutil.Connector(t, "smtp", map[string]any{"host": "127.0.0.1", "port": port,
		"from": "security@example.test", "tls": "starttls"}, map[string]string{})
	return sender, messages
}

// captureFactorNoticeMail 接受一份投递，并记录其接收方和解码后的内容
func captureFactorNoticeMail(t *testing.T, raw net.Conn, messages chan<- string) {
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	connection := textproto.NewConn(raw)
	connection.PrintfLine("220 localhost ESMTP")

	for {
		line, err := connection.ReadLine()

		if err != nil {
			return
		}

		switch {
		case strings.HasPrefix(line, "EHLO "), strings.HasPrefix(line, "HELO "):
			connection.PrintfLine("250 localhost")
		case strings.HasPrefix(line, "MAIL FROM:"), strings.HasPrefix(line, "RCPT TO:"):
			connection.PrintfLine("250 OK")

		case line == "DATA":
			// 在确认投递之前，读取并解码接收到的消息
			connection.PrintfLine("354 Send data")
			body, err := connection.ReadDotBytes()
			if err != nil {
				t.Error("cannot read local notice delivery")
				return
			}
			message, err := decodedNoticeMail(body)
			if err != nil {
				t.Error("cannot decode local notice", err)
				return
			}
			messages <- message
			connection.PrintfLine("250 Accepted")

		case line == "QUIT":
			connection.PrintfLine("221 Bye")
			return
		default:
			t.Error("unexpected local SMTP command")
			return
		}
	}
}

// decodedNoticeMail 读取接收方的信息，并解码邮件客户端显示的文本
func decodedNoticeMail(raw []byte) (string, error) {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	content := message.Body
	mediaType, params, _ := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if mediaType == "multipart/alternative" {
		plain, err := multipart.NewReader(content, params["boundary"]).NextPart()
		if err != nil {
			return "", err
		}
		content = plain
	} else if strings.EqualFold(message.Header.Get("Content-Transfer-Encoding"), "quoted-printable") {
		content = quotedprintable.NewReader(content)
	}
	body, err := io.ReadAll(content)
	return data.StrConcat("To: ", message.Header.Get("To"), "\n\n", string(body)), err
}
