package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// A client must not be able to name its own forwarded host.
//
// Downstream this one decides which institution a hostname resolves to, which
// is not a decision a caller may make for itself.
func TestStripSpoofedHeaders_ForwardedHost(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var seen string
	r := gin.New()
	r.Use(StripSpoofedHeaders())
	r.GET("/x", func(c *gin.Context) {
		seen = c.GetHeader(HeaderForwardedHost)
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set(HeaderForwardedHost, "victim.example.com")
	r.ServeHTTP(httptest.NewRecorder(), req)

	if seen != "" {
		t.Errorf("%s = %q, want it stripped — a caller naming its own host picks its own tenant",
			HeaderForwardedHost, seen)
	}
}

// Any X-ApiCoreX-* header a client sends goes, including ones Core has no
// name for: Core signs every such header on the way to the plugin.
func TestStripSpoofedHeaders_AnyWithThePrefix(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var left []string
	r := gin.New()
	r.Use(StripSpoofedHeaders())
	r.GET("/x", func(c *gin.Context) {
		for name := range c.Request.Header {
			left = append(left, name)
		}
		c.Status(http.StatusOK)
	})
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set("X-ApiCoreX-Content-SHA256", "made-up")
	req.Header.Set("x-apicorex-csp-nonce", "chosen-by-the-caller")
	req.Header.Set("X-APICOREX-Something-New", "1")
	req.Header.Set(HeaderUserID, "admin")
	req.Header.Set("X-Acting-User", "u_1")
	req.Header.Set("Accept", "text/html")
	r.ServeHTTP(httptest.NewRecorder(), req)
	if len(left) != 2 {
		t.Fatalf("left = %v, want only X-Acting-User and Accept", left)
	}
}
