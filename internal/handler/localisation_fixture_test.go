package handler

import (
	"encoding/json"
	"io"
	"net/http/httptest"

	"github.com/gofiber/fiber/v3"
)

// localisationFixture 在跨语言验证时共享签发方和运营商品牌
type localisationFixture struct {
	app       *fiber.App
	brandName string
}

// localisationResult 记录来自并发请求的协商错误文本
type localisationResult struct {
	language, message string
	code              int
	err               error
}

// request 返回所需语言的中心错误处理器响应
func (fixture *localisationFixture) request(language string) localisationResult {
	req := httptest.NewRequest("GET", "http://localhost:8080/api/v1/public/config", nil)
	req.Header.Set("Origin", "http://localhost:3000")

	if language != "" {
		req.Header.Set("Accept-Language", language)
	}
	// 故意缺失的网页头会触发真正的核心错误处理程序
	response, err := fixture.app.Test(req)

	if err != nil {
		return localisationResult{err: err}
	}

	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	var envelope struct{ Msg string }
	err = json.Unmarshal(body, &envelope)
	return localisationResult{response.Header.Get("Content-Language"), envelope.Msg, response.StatusCode, err}
}
