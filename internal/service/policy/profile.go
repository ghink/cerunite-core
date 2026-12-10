package policy

import (
	stdjson "encoding/json"
	"slices"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/validate"
	"go.gh.ink/json"

	"golang.org/x/text/language"
)

var profileFields = []string{
	"given_name",
	"family_name",
	"middle_name",
	"nickname",
	"profile",
	"website",
	"gender",
	"birthdate",
	"zoneinfo",
	"locale",
	"address",
}

// Profile 验证标准账号资料字段
func Profile(raw stdjson.RawMessage) (map[string]any, error) {
	var data map[string]any

	if len(raw) > 8192 || json.Unmarshal(raw, &data) != nil || data == nil {
		return nil, apperrors.ErrProfileObject
	}

	for key, value := range data {
		if !slices.Contains(profileFields, key) {
			return nil, apperrors.WithContext(apperrors.ErrProfileField, "profile.field")
		}

		if key == "address" {
			if err := checkProfileAddress(value); err != nil {
				return nil, err
			}

			continue
		}

		if err := checkProfileText(key, value); err != nil {
			return nil, err
		}
	}

	return data, nil
}

// checkProfileAddress 验证允许的结构化地址字段和文本长度
func checkProfileAddress(value any) error {
	address, ok := value.(map[string]any)

	if !ok {
		return apperrors.ErrProfileAddress
	}

	for k, v := range address {
		str, ok := v.(string)

		if !ok || len(str) > 1024 || !slices.Contains([]string{"formatted", "street_address", "locality", "region", "postal_code", "country"}, k) {
			return apperrors.WithContext(apperrors.ErrProfileAddressField, "profile.address")
		}
	}

	return nil
}

// checkProfileText 验证文本长度以及标准字段特定格式
func checkProfileText(key string, value any) error {
	str, ok := value.(string)

	if !ok || len(str) > 1024 {
		return apperrors.ErrProfileText
	}

	// 地址、生日、时区和语言分别使用各自的格式约束
	if (key == "profile" || key == "website") && str != "" {
		if !validate.PublicHTTPSURL(str, 1024) {
			return apperrors.ErrProfileURL
		}
	}

	if key == "birthdate" && str != "" {
		if _, err := time.Parse("2006-01-02", str); err != nil {
			return apperrors.ErrProfileBirthdate
		}
	}

	if key == "zoneinfo" && str != "" {
		if _, err := time.LoadLocation(str); err != nil {
			return apperrors.ErrProfileTimezone
		}
	}

	if key == "locale" && str != "" {
		if _, err := language.Parse(str); err != nil {
			return apperrors.ErrProfileLocale
		}
	}

	return nil
}
