package model

import (
	"encoding/json"
	"testing"

	"go.gh.ink/toolbox/data"
)

// TestMessageRoutesEncodeAbsentChannelsAsObjects 验证没有分配通道的通道永远不会被编码为空值
func TestMessageRoutesEncodeAbsentChannelsAsObjects(t *testing.T) {
	encoded, err := json.Marshal(ApplicationMessaging{})

	if err != nil {
		t.Fatal(err)
	}

	if string(encoded) != `{"routes":{"email":{},"sms":{}},"code_mail_templates":null,"sms_templates":null}` {
		t.Fatal(data.StrConcat("unexpected encoding of empty application messaging: ", string(encoded)))
	}

	assigned, err := json.Marshal(MessageRoutes{Email: map[string]string{"login": "mail"}})

	if err != nil || string(assigned) != `{"email":{"login":"mail"},"sms":{}}` {
		t.Fatal(data.StrConcat("unexpected encoding of assigned routes: ", string(assigned)))
	}

	var decoded MessageRoutes

	if err := json.Unmarshal([]byte(`{"email":null}`), &decoded); err != nil || decoded.Email != nil || decoded.SMS != nil {
		t.Fatal("stored routes without assignments no longer decode")
	}
}
