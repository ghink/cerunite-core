package admin

import (
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"go.gh.ink/toolbox/data"
)

// TestApplicationProfiles 验证支持的类别及其身份验证个人资料
func TestApplicationProfiles(t *testing.T) {
	for _, category := range []string{"traditional_web", "spa", "native", "wechat_mini", "alipay_mini", "web", "unknown"} {
		for _, kind := range []string{"public", "confidential"} {
			t.Run(data.StrConcat(category, " ", kind), func(t *testing.T) {
				client := model.Client{Kind: kind}
				want := category == "traditional_web" && kind == "confidential" ||
					kind == "public" && (category == "spa" || category == "native" || category == "wechat_mini" || category == "alipay_mini")
				if (clientProfile(&ApplicationInput{ApplicationType: &category}, &client) == nil) != want {
					t.Fatal("application category accepted with an incompatible authentication profile")
				}
			})
		}
	}
}
