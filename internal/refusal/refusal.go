// Package refusal answers a request Core turns away itself: JSON for a
// client, and a small page for a person in a browser, who would otherwise be
// shown the JSON.
package refusal

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Reason is what a person is told. In Bangla only, since who is asking is
// not known where these are written.
type Reason struct {
	title, text string
	// unsure is set when the request may have reached the plugin: whether a
	// form was saved is then not known, and the page must not say it was not.
	unsure bool
}

var (
	// Crowded: no room at the plugin, or in what everybody shares.
	Crowded = Reason{title: "এখন অনেক ভিড়", text: "কয়েক সেকেন্ড পরে আবার চেষ্টা করুন।"}
	// TooMany: this caller's own address asked too often.
	TooMany = Reason{title: "অনেকবার চেষ্টা হয়েছে", text: "একটু পরে আবার করুন।"}
	// Down: the plugin, or what it needs, cannot be reached.
	Down = Reason{title: "সার্ভার সাময়িকভাবে বন্ধ", text: "একটু পরে আবার চেষ্টা করুন।"}
	// Updating: a new version is being put in place.
	Updating = Reason{title: "সার্ভার আপডেট হচ্ছে", text: "এক মিনিট পরে আবার চেষ্টা করুন।"}
	// Broken is Down after the request may have gone through.
	Broken = Reason{title: Down.title, text: Down.text, unsure: true}
	// TooLarge: what was sent is more than is taken.
	TooLarge = Reason{title: "ফাইল বা লেখা অনেক বড়", text: "ছোট করে আবার পাঠান।"}
	// TooSlow: what was sent did not all arrive in time.
	TooSlow = Reason{title: "পুরোটা এসে পৌঁছায়নি", text: "ইন্টারনেট সংযোগ দেখে আবার পাঠান।"}
	// Slow: the plugin took the request and did not answer in time.
	Slow = Reason{title: "সার্ভার সময়মতো উত্তর দেয়নি", text: "একটু পরে আবার চেষ্টা করুন।", unsure: true}
)

// Write answers r with status: body as JSON, or why as a page. wait is how
// long to wait before trying again, sent as Retry-After; 0 is not known.
// nonce is the response's CSP nonce.
func Write(w http.ResponseWriter, r *http.Request, nonce string, status int, wait time.Duration, body map[string]any, why Reason) {
	h := w.Header()
	if wait > 0 {
		h.Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
	}
	h.Set("Cache-Control", "no-store")
	h.Add("Vary", "Accept") // beside what CORS has put there
	if wantsPage(r) {
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write(why.page(r.Method, nonce))
		return
	}
	b, _ := json.Marshal(body)
	h.Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// wantsPage reports whether a person's browser is waiting for a page. A
// form's post is one too; a script's request that would put the answer inside
// a page is not.
func wantsPage(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html") && r.Header.Get("HX-Request") == ""
}

// page has a button to try again. For a page that is a link to the same
// address. A form cannot be sent again by a link: there the button goes back
// to it, still filled in, and the page says what became of it.
func (why Reason) page(method, nonce string) []byte {
	note, button := "", `<a class="b" href="">আবার চেষ্টা করুন</a>`
	if method != http.MethodGet && method != http.MethodHead {
		note = `<p>কিছু জমা হয়নি। আগের পাতায় ফিরে আবার পাঠান।</p>`
		if why.unsure {
			note = `<p>জমা হয়েছে কি না নিশ্চিত নয়। আবার পাঠানোর আগে দেখে নিন।</p>`
		}
		button = `<button class="b" type="button" id="back">আগের পাতায় ফিরুন</button>` +
			`<script nonce="` + nonce + `">document.getElementById("back").onclick=function(){history.back()}</script>`
	}
	return fmt.Appendf(nil, `<!doctype html>
<html lang="bn">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>%[1]s</title>
<style>
:root{color-scheme:light dark;scrollbar-width:thin;scrollbar-color:#8888 transparent}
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
<h1>%[1]s</h1>
<p>%[2]s</p>
%[3]s
%[4]s
</main>
</body>
</html>
`, why.title, why.text, note, button)
}
