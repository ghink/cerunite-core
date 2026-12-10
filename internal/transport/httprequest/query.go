package httprequest

import (
	"slices"

	"github.com/gofiber/fiber/v3"
)

// QueryKeys 仅接受已声明的查询键，并拒绝重复的键
func QueryKeys(c fiber.Ctx, allowed ...string) bool {
	seen := make(map[string]bool, len(allowed))
	for name := range c.Request().URI().QueryArgs().All() {
		key := string(name)
		if !slices.Contains(allowed, key) || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}
