package dispatcher

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/secheaders"
)

// busyRetryAfter is how many seconds a caller refused for want of room is
// asked to wait. Room comes back as soon as a request ends.
const busyRetryAfter = 5

// refuseBusy answers a request there is no room for: JSON for a client, and
// a page for a person in a browser, who would otherwise be shown the JSON.
// The request never reached the plugin.
func refuseBusy(c *gin.Context) {
	c.Header("Retry-After", strconv.Itoa(busyRetryAfter))
	c.Header("Cache-Control", "no-store")
	c.Writer.Header().Add("Vary", "Accept") // beside what CORS has put there
	if !wantsPage(c) {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "plugin busy"})
		return
	}
	c.Data(http.StatusServiceUnavailable, "text/html; charset=utf-8", busyPage(c.Request.Method, secheaders.Nonce(c)))
}

// wantsPage reports whether a person's browser is waiting for a page. A
// form's post is one too, unlike in wantsNav; a script's request that would
// put the answer inside a page is not.
func wantsPage(c *gin.Context) bool {
	h := c.Request.Header
	return strings.Contains(h.Get("Accept"), "text/html") && h.Get("HX-Request") == ""
}

// busyPage says there is a crowd, with a button to try again. For a page
// that is a link to the same address. A form cannot be sent again by a link:
// there the button goes back to it, still filled in, and the page says
// nothing was sent. In Bangla only, since who is asking is not known here.
func busyPage(method, nonce string) []byte {
	note, button := "", `<a class="b" href="">আবার চেষ্টা করুন</a>`
	if method != http.MethodGet && method != http.MethodHead {
		note = `<p>কিছু জমা হয়নি। আগের পাতায় ফিরে আবার পাঠান।</p>`
		button = `<button class="b" type="button" id="back">আগের পাতায় ফিরুন</button>` +
			`<script nonce="` + nonce + `">document.getElementById("back").onclick=function(){history.back()}</script>`
	}
	return fmt.Appendf(nil, `<!doctype html>
<html lang="bn">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>এখন অনেক ভিড়</title>
<style>
:root{color-scheme:light dark}
body{margin:0;min-height:100vh;display:grid;place-items:center;font:17px/1.6 system-ui,sans-serif;background:Canvas;color:CanvasText}
main{max-width:26rem;padding:1.5rem;text-align:center}
h1{font-size:1.4rem;margin:0 0 .5rem}
p{margin:.5rem 0}
.b{display:inline-block;margin-top:1rem;padding:.75rem 1.5rem;border:0;border-radius:.5rem;background:#1d4ed8;color:#fff;font:inherit;text-decoration:none;cursor:pointer}
.b:focus-visible{outline:3px solid;outline-offset:3px}
</style>
</head>
<body>
<main>
<h1>এখন অনেক ভিড়</h1>
<p>কয়েক সেকেন্ড পরে আবার চেষ্টা করুন।</p>
%s
%s
</main>
</body>
</html>
`, note, button)
}
