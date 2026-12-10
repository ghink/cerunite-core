package browserpage

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
	"golang.org/x/net/html"
)

// TestDocumentNoncesAndEscaping 验证响应策略只允许页面生成的样式和脚本，用户输入的标记会转义
func TestDocumentNoncesAndEscaping(t *testing.T) {
	for _, automatic := range []bool{false, true} {
		app := testutil.App()
		app.Get("/", func(c fiber.Ctx) error {
			return Render(c, 200, Page{
				Locale: "en", Brand: `<script>private()</script>`, Title: `"<img src=x>`, Description: `<iframe src=x>`,
				Next: `https://account.example/login?state=</script><script>private()</script>`, Action: "Continue",
				ContinueAutomatically: automatic,
			})
		})
		response, err := app.Test(httptest.NewRequest("GET", "/", nil))

		if err != nil {
			t.Fatal(err)
		}

		body, err := io.ReadAll(response.Body)
		response.Body.Close()

		if err != nil {
			t.Fatal(err)
		}

		counts := documentElements(t, string(body), response.Header.Get("Content-Security-Policy"))
		wantedScripts := 0

		if automatic {
			wantedScripts = 1
		}

		if counts["style"] != 1 || counts["script"] != wantedScripts || counts["iframe"] != 0 || counts["img"] != 0 {
			t.Fatal("document admitted injected elements or lost its protected content", counts)
		}
	}
}

// documentElements 在统计实际解析的文档元素时，验证每一个内联的非正式令牌
func documentElements(t *testing.T, body, policy string) map[string]int {
	t.Helper()
	document, err := html.Parse(strings.NewReader(body))

	if err != nil {
		t.Fatal(err)
	}

	counts := make(map[string]int)
	pending := []*html.Node{document}

	for len(pending) > 0 {
		node := pending[len(pending)-1]
		pending = pending[:len(pending)-1]

		if node.Type == html.ElementNode {
			counts[node.Data]++

			if node.Data == "style" || node.Data == "script" {
				nonce := ""

				for _, attribute := range node.Attr {
					if attribute.Key == "nonce" {
						nonce = attribute.Val
					}
				}

				if len(nonce) != 43 || !strings.Contains(policy, data.StrConcat(node.Data, "-src 'nonce-", nonce, "'")) {
					t.Fatal("inline document content did not match its response nonce", node.Data)
				}
			}
		}

		for child := node.FirstChild; child != nil; child = child.NextSibling {
			pending = append(pending, child)
		}
	}

	return counts
}
