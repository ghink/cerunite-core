package model

import (
	stdjson "encoding/json/v2"

	"go.gh.ink/json/v2"
)

// DecodeStoredJSON 读取数据库和缓存中的记录，按旧版 Go 字段名匹配时忽略大小写和下划线
func DecodeStoredJSON(raw []byte, dst any) error {
	return json.Unmarshal(raw, dst, stdjson.MatchCaseInsensitiveNames(true))
}
