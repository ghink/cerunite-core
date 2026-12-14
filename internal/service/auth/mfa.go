package auth

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// MFAChallenge 存储与浏览器相关的第二因素质询状态
type MFAChallenge struct {
	// UserID 标识需要第二因素验证的账号
	UserID string `json:"user_id"`
	// Browser 将质询绑定到其摘要
	Browser string `json:"browser"`
	// Audience 选择账号或管理员受众
	Audience string `json:"audience"`
	// Proof 记录已验证的主要认证因素
	Proof model.AuthenticationProof `json:"proof"`
	// Stamp 在核验身份验证因素之前记录账号权限版本
	Stamp string `json:"stamp"`
	// ClientID 记录发起审计归属的应用
	ClientID string `json:"client_id"`
	// Epoch 在验证锁定或验证因素变更之前创建的质询被拒绝
	Epoch int64 `json:"epoch"`
}

// VerifyMFA 验证一个 TOTP 值或输入恢复代码
func VerifyMFA(ctx context.Context, u *model.User, code string) (bool, error) {
	factor, err := VerifyFactor(ctx, u, code)
	return factor != "", err
}

// VerifyFactor 仅在事务提交后返回已消耗的第二因素类型
func VerifyFactor(ctx context.Context, u *model.User, code string) (model.AuthenticationFactor, error) {
	return verifySecondFactor(ctx, u, code, nil)
}

// TOTPStep 返回与验证代码匹配的 TOTP 时间间隔
func TOTPStep(secret, code string, now time.Time) (int64, bool) {
	// 按当前、前一和后一时间步验证，返回命中的时间步以便识别重复使用
	step := now.Unix() / 30

	for _, offset := range []int64{0, -1, 1} {
		candidate := step + offset
		valid, err := totp.ValidateCustom(
			code,
			secret,
			time.Unix(candidate*30, 0),
			totp.ValidateOpts{Period: 30, Skew: 0, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1},
		)

		if err == nil && valid {
			return candidate, true
		}
	}

	return 0, false
}
