package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"go.gh.ink/toolbox/data"
)

type smsRoundTrip func(*http.Request) (*http.Response, error)

// RoundTrip 提供配置的隔离 HTTP 传输响应
func (f smsRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// cloudFixtures 构建配置好的云短信提供方测试数据
func cloudFixtures() map[string]struct {
	credentials map[string]string
	response    string
} {
	return map[string]struct {
		credentials map[string]string
		response    string
	}{
		"aliyun": {map[string]string{"accessKeyID": "test-id", "accessKeySecret": "test-secret"}, `{"Code":"OK"}`},
		"qcloud": {map[string]string{"secretID": "test-id", "secretKey": "test-secret", "smsSdkAppID": "12345"},
			`{"Response":{"SendStatusSet":[{"Code":"Ok","PhoneNumber":"+8613800138000"}]}}`},
		"bce": {map[string]string{"accessKeyID": "test-id", "secretAccessKey": "test-secret", "endpoint": "https://sms.bj.baidubce.com"}, `{"code":"1000"}`},
		"ucloud": {map[string]string{"publicKey": "test-id", "privateKey": "test-secret", "projectId": "project"},
			`{"RetCode":0,"Action":"SendUSMSMessageResponse","SessionNo":"session"}`},
		"volc": {map[string]string{"accessKey": "test-id", "secretKey": "test-secret", "smsAccount": "account"},
			`{"ResponseMetadata":{},"Result":{"MessageID":["message"]}}`},
	}
}

// cloudMessage 为提供方测试构建有限制的短信消息
func cloudMessage() SMS {
	return SMS{ID: "message", To: "+8613800138000", Purpose: "login", TemplateID: "template", SignName: "sign",
		TemplateParameters: map[string]string{"z_code": "123456", "a_ttl": "10"}, ParameterOrder: []string{"z_code", "a_ttl"}}
}

// cloudResponse 返回一个受控的云短信提供方响应
func cloudResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}

// TestReleasedSMSDriversAndOrderedParameters 验证已释放的短信驱动程序和指定参数
func TestReleasedSMSDriversAndOrderedParameters(t *testing.T) {
	for provider, fixture := range cloudFixtures() {
		t.Run(provider, func(t *testing.T) {
			calls := 0
			transport := smsRoundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				if provider == "qcloud" {
					var body struct{ TemplateParamSet []string }
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !reflect.DeepEqual(body.TemplateParamSet, []string{"123456", "10"}) {
						t.Fatal("Tencent Cloud parameter order", body, err)
					}
				}

				if provider == "ucloud" {
					if err := r.ParseForm(); err != nil || r.Form.Get("TemplateParams.0") != "123456" || r.Form.Get("TemplateParams.1") != "10" {
						t.Fatal("UCloud parameter order", r.Form, err)
					}
				}
				return cloudResponse(200, fixture.response), nil
			})
			cfg := connector.SMSConfig{Kind: data.StrConcat("sms_", provider), Credentials: fixture.credentials}
			if status, err := sendCloudSMS(context.Background(), cfg, cloudMessage(), transport); err != nil || status != 0 || calls != 1 {
				t.Fatal(status, err, calls)
			}
		})
	}
}

// TestCloudFailuresAreSanitisedAndNeverRetried 验证云故障已处理干净且不再重试
func TestCloudFailuresAreSanitisedAndNeverRetried(t *testing.T) {
	for provider, fixture := range cloudFixtures() {
		t.Run(provider, func(t *testing.T) {
			cfg := connector.SMSConfig{Kind: data.StrConcat("sms_", provider), Credentials: fixture.credentials}
			calls := 0

			// 返回私有传输层详细信息，并检查其经过消毒的失败类别
			transport := smsRoundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				return nil, errors.New("test-secret +8613800138000 https://provider.test/?signed=private 123456")
			})
			_, err := sendCloudSMS(context.Background(), cfg, cloudMessage(), transport)
			if !errors.Is(err, apperrors.ErrSMSNotRetryable) || calls != 1 {
				t.Fatal(err, calls)
			}

			for _, sensitive := range []string{"test-secret", "13800138000", "https:", "123456"} {
				if strings.Contains(err.Error(), sensitive) {
					t.Fatal("provider detail leaked")
				}
			}
			for _, status := range []int{302, 503} {
				calls = 0
				_, err = sendCloudSMS(context.Background(), cfg, cloudMessage(), smsRoundTrip(func(*http.Request) (*http.Response, error) {
					calls++
					return cloudResponse(status, "{}"), nil
				}))

				if !errors.Is(err, apperrors.ErrSMSNotRetryable) || calls != 1 {
					t.Fatal("retry or success after failure", status, calls, err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			_, err = sendCloudSMS(ctx, cfg, cloudMessage(), smsRoundTrip(func(r *http.Request) (*http.Response, error) {
				<-r.Context().Done()
				return nil, r.Context().Err()
			}))

			if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, apperrors.ErrSMSNotRetryable) {
				t.Fatal("context lost", err)
			}
			message := cloudMessage()
			message.Attempt = 2
			_, err = sendCloudSMS(context.Background(), cfg, message, smsRoundTrip(func(*http.Request) (*http.Response, error) {
				t.Fatal("recovered cloud lease sent again")
				return nil, nil
			}))
			if !errors.Is(err, apperrors.ErrSMSNotRetryable) {
				t.Fatal(err)
			}
		})
	}
}

// TestCloudParameterAndNetworkBoundaries 验证云参数和网络边界
func TestCloudParameterAndNetworkBoundaries(t *testing.T) {
	message := cloudMessage()
	for _, order := range [][]string{nil, {"z_code"}, {"z_code", "z_code"}, {"z_code", "missing"}} {
		message.ParameterOrder = order
		if _, err := cloudVars(message, true); err == nil {
			t.Fatal("ambiguous positional parameters accepted", order)
		}
	}
	message.ParameterOrder = nil
	vars, err := cloudVars(message, false)
	if err != nil || vars[0].Key != "a_ttl" || vars[1].Key != "z_code" {
		t.Fatal(vars, err)
	}
	transport := smsTransport{provider: "qcloud", next: smsRoundTrip(func(*http.Request) (*http.Response, error) {
		t.Fatal("unapproved destination reached transport")
		return nil, nil
	})}

	for _, address := range []string{"http://sms.tencentcloudapi.com", "https://evil.test", "https://sms.tencentcloudapi.com:444",
		"https://user:pass@sms.tencentcloudapi.com"} {
		req, _ := http.NewRequest("POST", address, nil)
		if _, err := transport.RoundTrip(req); !errors.Is(err, apperrors.ErrSMSNotRetryable) {
			t.Fatal(address, err)
		}
	}
}
