package httprequest

import "strings"

// AuthorisationValue 读取指定不区分大小写的 HTTP 方案的凭据
func AuthorisationValue(header, expected string) (string, bool) {
	scheme, credential, found := strings.Cut(header, " ")
	if !found || len(scheme) != len(expected) || !strings.EqualFold(scheme, expected) {
		return "", false
	}
	credential = strings.TrimLeft(credential, " ")
	return credential, credential != ""
}
