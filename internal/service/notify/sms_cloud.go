package notify

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	_ "go.gh.ink/smsutils/aliyun/v3"
	_ "go.gh.ink/smsutils/bce/v3"
	_ "go.gh.ink/smsutils/qcloud/v3"
	_ "go.gh.ink/smsutils/ucloud/v3"
	"go.gh.ink/smsutils/v3/client"
	"go.gh.ink/smsutils/v3/model"
	_ "go.gh.ink/smsutils/volc/v3"
	"go.gh.ink/toolbox/data"
)

// smsHosts 列出每个短信提供商的允许投递主机
var smsHosts = map[string][]string{
	"aliyun": {"dysmsapi.aliyuncs.com", "dysmsapi.ap-southeast-1.aliyuncs.com"},
	"qcloud": {"sms.tencentcloudapi.com"},
	"bce":    {"sms.bj.baidubce.com"},
	"ucloud": {"api.ucloud.cn"},
	"volc":   {"sms.volcengineapi.com"},
}

type smsTransport struct {
	provider string
	next     http.RoundTripper
}

// RoundTrip 在允许的目标策略内发送一个短信提供方请求
func (t smsTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	allowed := false
	for _, host := range smsHosts[t.provider] {
		if req.URL.Hostname() == host {
			allowed = true
		}
	}
	if !allowed || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Port() != "" && req.URL.Port() != "443" {
		return nil, apperrors.ErrSMSNotRetryable
	}

	// 执行有界提供方请求
	res, err := t.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	// 在传输层拒绝重定向，防止 SDK 内部的 http.Client 继续转发请求
	// 已签名的请求和凭据均不得被发送至其他地址
	if res == nil || res.Body == nil {
		return nil, apperrors.ErrSMSNotRetryable
	}
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		res.Body.Close()
		return nil, apperrors.ErrSMSNotRetryable
	}
	res.Body = &smsResponseBody{ReadCloser: res.Body, remaining: 1 << 20}
	return res, nil
}

type smsResponseBody struct {
	io.ReadCloser
	remaining int
}

// Read 读取有界提供方响应体
func (b *smsResponseBody) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		return 0, apperrors.ErrSMSNotRetryable
	}
	if len(p) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.ReadCloser.Read(p)
	b.remaining -= n
	return n, err
}

// cloudVars 从短信中提取提供方模板参数
func cloudVars(message SMS, positional bool) (model.Vars, error) {
	order := message.ParameterOrder
	if len(order) == 0 {
		if positional && len(message.TemplateParameters) != 0 {
			return nil, apperrors.ErrSMSNotRetryable
		}
		order = data.MapKeys(message.TemplateParameters)
		sort.Strings(order)
	}
	if len(order) != len(message.TemplateParameters) {
		return nil, apperrors.ErrSMSNotRetryable
	}

	// 将每个声明的键与其配置的提供方值进行映射
	vars, seen := model.Vars{}, map[string]bool{}
	for _, key := range order {
		value, ok := message.TemplateParameters[key]
		if !ok || seen[key] {
			return nil, apperrors.ErrSMSNotRetryable
		}
		seen[key] = true
		vars = append(vars, &model.Var{Key: key, Value: value})
	}
	return vars, nil
}

// sendCloudSMS 使用配置的云短信驱动发送消息
func sendCloudSMS(ctx context.Context, cfg connector.SMSConfig, message SMS, transport http.RoundTripper) (int, error) {
	provider := strings.TrimPrefix(cfg.Kind, "sms_")
	if _, ok := smsHosts[provider]; !ok || !smsPhone.MatchString(message.To) || message.ID == "" ||
		len(message.ID) > 128 || message.TemplateID == "" || message.SignName == "" {
		return 0, apperrors.ErrSMSNotRetryable
	}
	// 恢复租约时，如果无法确定云服务是否已经发送消息，就不能自动重发
	// 管理员核对服务提供方的记录后可以手动重试
	if message.Attempt > 1 {
		return 0, apperrors.ErrSMSNotRetryable
	}

	// 构造提供方参数并发起投递
	vars, err := cloudVars(message, provider == "qcloud" || provider == "ucloud")
	if err != nil {
		return 0, err
	}

	// 将提供的超时时间应用于已签名的请求
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	clients, err := client.NewClientCtx(model.Config{Credentials: model.C{provider: cfg.Credentials}}, model.ClientOptions{
		Timeout: 8 * time.Second, Transport: smsTransport{provider: provider, next: transport},
	})
	if err == nil {
		err = clients[provider].SendMessageCtx(ctx, message.To, message.SignName, message.TemplateID, vars)
	}
	if err != nil {
		if ctx.Err() != nil {
			return 0, apperrors.WithContext(apperrors.WithCause(apperrors.ErrSMSNotRetryable, errors.Join(err, ctx.Err())), "sms.provider.send")
		}
		return 0, apperrors.WithContext(apperrors.WithCause(apperrors.ErrSMSNotRetryable, err), "sms.provider.send")
	}
	// 无需合成 HTTP 状态：SDK 已确认提供方的有效性
	return 0, nil
}
