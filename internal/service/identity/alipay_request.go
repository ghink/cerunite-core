package identity

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
)

// call 发送并验证一个签名的支付宝 API 请求
func (p *AlipayPlatform) call(ctx context.Context, method, grant string, business any, fields map[string]string, dst any) error {
	form, err := p.signedForm(method, grant, business, fields)
	if err != nil {
		return err
	}
	raw, err := platformRequest(ctx, p.http, http.MethodPost, "https://openapi.alipay.com/gateway.do",
		"application/x-www-form-urlencoded;charset=utf-8", []byte(form.Encode()))
	if err != nil {
		return err
	}
	return p.decodeResponse(method, raw, dst)
}

// signedForm 验证并签署支付宝请求参数
func (p *AlipayPlatform) signedForm(method, grant string, business any, fields map[string]string) (url.Values, error) {
	values := map[string]string{
		"app_id": p.appID, "method": method, "format": "JSON", "charset": "utf-8",
		"sign_type": "RSA2", "timestamp": time.Now().In(time.FixedZone("CST", 8*60*60)).Format("2006-01-02 15:04:05"), "version": "1.0",
	}
	if grant != "" {
		if !platformValue(grant) {
			return nil, apperrors.ErrPlatformInput
		}
		values["app_auth_token"] = grant
	}
	if business != nil {
		raw, err := json.Marshal(business)
		if err != nil {
			return nil, apperrors.ErrPlatformInput
		}
		values["biz_content"] = string(raw)
	}

	for key, value := range fields {
		if _, reserved := values[key]; reserved || !platformValue(value) {
			return nil, apperrors.ErrPlatformInput
		}
		values[key] = value
	}

	// 在编码请求表单之前，请先签署规范参数
	digest := sha256.Sum256([]byte(alipayCanonical(values, false)))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.privateKey, crypto.SHA256, digest[:])
	if err != nil {
		return nil, apperrors.ErrPlatformInput
	}
	values["sign"] = base64.StdEncoding.EncodeToString(sig)
	form := url.Values{}
	for key, value := range values {
		form.Set(key, value)
	}
	return form, nil
}

// decodeResponse 在解码结果之前，先验证签名的支付宝响应
func (p *AlipayPlatform) decodeResponse(method string, raw []byte, dst any) error {
	envelope, err := platformObject(raw)
	if err != nil {
		return err
	}

	// 在该方法的响应和错误响应中选取唯一的待验签对象
	key := data.StrConcat(strings.ReplaceAll(method, ".", "_"), "_response")
	result := envelope[key]
	_, isError := envelope["error_response"]
	if isError {
		if result != nil {
			return apperrors.ErrPlatformSignature
		}
		result = envelope["error_response"]
	}

	// 对响应字段的原始字节验签，成功后才解析业务状态和结果
	var signature string
	if json.Unmarshal(envelope["sign"], &signature) != nil || result == nil || !p.verify(result, signature) {
		return apperrors.ErrPlatformSignature
	}
	if _, err := platformObject(result); err != nil {
		return err
	}
	var status struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(result, &status) != nil || isError || status.Code != "" && status.Code != "10000" || json.Unmarshal(result, dst) != nil {
		return apperrors.ErrPlatformRejected
	}
	return nil
}
