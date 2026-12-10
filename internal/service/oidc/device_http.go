package oidc

import (
	stdjson "encoding/json"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/transport/oauthfault"
	"xorm.io/xorm"
)

// deviceForm 验证有界设备协议格式和客户端认证载荷的有效性
func deviceForm(w http.ResponseWriter, r *http.Request, allowed []string) (string, error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || e != nil || media != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" ||
		r.Header.Get("Origin") != "" || r.Header.Get("Cookie") != "" {
		return "", apperrors.ErrOAuthInvalidRequest
	}
	if r.Header.Get("Authorization") != "" {
		return "", apperrors.ErrOAuthInvalidClient
	}

	// 限制表单体积并检查每个字段的取值个数，再读取客户端身份
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if e = r.ParseForm(); e != nil {
		return "", apperrors.ErrOAuthInvalidRequest
	}

	for key, values := range r.PostForm {
		if !slices.Contains(allowed, key) || len(values) != 1 {
			return "", apperrors.ErrOAuthInvalidRequest
		}
	}
	id := r.PostForm.Get("client_id")
	if id == "" || len(id) > 128 {
		return "", apperrors.ErrOAuthInvalidClient
	}
	return id, nil
}

// deviceProtocolError 导致设备授权协议失败
func deviceProtocolError(w http.ResponseWriter, err error) {
	failure := protocolFault(err)
	response := oauthfault.Describe(failure)

	if p, ok := w.(*protocolResponse); ok {
		p.protocolError = response.Code
		p.suppressAudit = response.Code == "authorization_pending" || response.Code == "slow_down"
	}

	if response.Status >= 500 {
		retainProtocolFailure(w, err, "oidc.device")
	}

	oauthfault.Write(w, failure)
}

// deviceAccountFailure 区分被拒绝的授权与无法使用的设备存储
func deviceAccountFailure(err error, operation string) error {
	if !apperrors.Known(err) {
		err = apperrors.WithCause(apperrors.ErrServiceUnavailable, err)
	}

	return apperrors.WithContext(err, operation)
}

// authoriseDevice 验证并启动设备授权请求
func authoriseDevice(w http.ResponseWriter, r *http.Request) {
	id, e := deviceForm(w, r, []string{"client_id", "scope"})
	if e != nil {
		deviceProtocolError(w, e)
		return
	}
	if allowed, err := cache.Allow(r.Context(), "device-create", clientAddress(r), 15, time.Minute); err != nil {
		deviceProtocolError(w, err)
		return
	} else if !allowed {
		deviceProtocolError(w, apperrors.ErrOAuthTemporarilyUnavailable)
		return
	}
	response, e := beginDevice(r.Context(), id, clientAddress(r), strings.Fields(r.PostForm.Get("scope")))
	if e != nil {
		deviceProtocolError(w, e)
		return
	}
	_ = stdjson.NewEncoder(w).Encode(response)
}

// deviceExchange 处理设备授权令牌请求
func deviceExchange(w http.ResponseWriter, r *http.Request) {
	id, e := deviceForm(w, r, []string{"grant_type", "client_id", "device_code"})
	if e != nil {
		deviceProtocolError(w, e)
		return
	}
	if r.PostForm.Get("grant_type") != deviceGrant || !validEncodedProof(r.PostForm.Get("device_code")) {
		deviceProtocolError(w, apperrors.ErrOAuthInvalidRequest)
		return
	}
	if allowed, err := cache.Allow(r.Context(), "device-poll", clientAddress(r), 120, time.Minute); err != nil {
		deviceProtocolError(w, err)
		return
	} else if !allowed {
		deviceProtocolError(w, apperrors.ErrOAuthTemporarilyUnavailable)
		return
	}

	// 在开启投票事务之前，先读取应用策略的锁
	ctx := r.Context()
	var client *model.Client
	var policy *devicePolicy
	e = database.Inspect(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		var err error
		client, policy, err = lockDeviceClient(tx, id)
		return err
	})
	if e != nil {
		deviceProtocolError(w, e)
		return
	}

	d, e := pollDevice(r.Context(), id, r.PostForm.Get("device_code"), client, policy)
	if e != nil {
		deviceProtocolError(w, e)
		return
	}
	result, e := redeemDevice(r.Context(), d, clientAddress(r), r.UserAgent())
	if e != nil {
		deviceProtocolError(w, e)
		return
	}
	_ = stdjson.NewEncoder(w).Encode(result)
}
