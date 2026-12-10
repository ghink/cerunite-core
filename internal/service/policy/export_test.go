package policy

import "time"

// DefaultLocaleTimeout 将 refresh 与外部测试关联起来
const DefaultLocaleTimeout = defaultLocaleTimeout

// ExpireDefaultLocale 用已过期的默认值替换记忆中的默认语言
func ExpireDefaultLocale(locale string) {
	defaultLocaleCache.Store(&defaultLocaleEntry{locale, time.Now().Add(-time.Second)})
}
