package content

import (
	"context"
	"encoding/json"
	"testing"
)

// TestTaggedContentKeepsMapAndFallsBackDeliberately 验证带有标签的内容，保持映射关系，并故意进行回退操作
func TestTaggedContentKeepsMapAndFallsBackDeliberately(t *testing.T) {
	value := Text{"fr": "Bonjour {{code}}", "ja": "こんにちは"}
	if value.Pick("fr-CA", "Base") != "Bonjour {{code}}" || value.Pick("de", "Base") != "Base" {
		t.Fatal("wrong language match")
	}
	raw, err := json.Marshal(Text{"ja": "アプリ"})
	if err != nil || string(raw) != `{"ja":"アプリ"}` {
		t.Fatal("single language lost its tag", string(raw), err)
	}
	if Text(map[string]string{"invalid_tag": "bad"}).Pick("en", "Base") != "Base" {
		t.Fatal("invalid tag selected")
	}
	if got := (Text{"fr": "French", "fr-ca": "wrong"}).Pick("fr-CA", "Base"); got != "French" {
		t.Fatal("non-canonical translation displaced its valid fallback", got)
	}

	for _, tag := range []string{"", "und", "fr_CA", " fr", "en\r\n"} {
		if Tag(tag) != "" {
			t.Fatal("accepted invalid tag", tag)
		}
	}
	if Tag("pt-br") != "pt-BR" || !Valid(Text{"pt-BR": "Nome"}, 80) || Valid(Text{"pt-br": "Nome"}, 80) {
		t.Fatal("canonical validation failed")
	}
	if Valid(Text{"": "title"}, 80) {
		t.Fatal("accepted an empty translation key")
	}

	// 检查模板回退并请求优先级
	templates := map[string]int{"zh-CN": 1, "en": 2, "fr": 3}
	if got := Select(templates, "fr-CA", "zh-CN"); got != "fr" {
		t.Fatal(got)
	}
	if got := Select(templates, "de", "zh-CN"); got != "zh-CN" {
		t.Fatal(got)
	}
	ctx := WithHeader(context.Background(), "en;q=0.5, fr-CA;q=0.9")

	if Preferred(ctx, "zh-CN") != "fr-CA" {
		t.Fatal("ignored weighted preference")
	}
	if Hints("ja fr-CA invalid_tag") != "ja fr-CA" {
		t.Fatal("lost custom language hint")
	}
}
