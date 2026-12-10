package oidc

import (
	"context"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
)

// TestAccessSelectorsRejectDecodedRubbishBeforeDatabase 验证访问选择器，在访问数据库前排除解码后的无效数据
func TestAccessSelectorsRejectDecodedRubbishBeforeDatabase(t *testing.T) {
	s := &Storage{}
	for _, input := range [][2]string{
		{"\x98:garbage", security.UID()},
		{security.Token(), "\x00\xff"},
		{data.StrConcat(strings.Repeat("A", 42), "B"), security.UID()},
		{"", ""},
	} {
		if _, _, err := s.loadAccess(context.Background(), input[0], input[1]); err == nil {
			t.Fatal("invalid decoded credential accepted")
		}
	}
}
