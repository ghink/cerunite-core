package handler

import (
	"net/http"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/adaptor"
)

// bridgeIssuer 将 GoFiber 请求上下文转换为标准 HTTP 协议适配器
func bridgeIssuer(issuer http.Handler) fiber.Handler {
	return adaptor.HTTPHandlerWithContext(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if local, ok := adaptor.LocalContextFromHTTPRequest(r); ok {
			r = r.WithContext(local)
		}
		issuer.ServeHTTP(w, r)
	}))
}
