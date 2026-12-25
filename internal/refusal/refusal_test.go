package refusal

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const browser = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"

func write(method, accept, htmx string, wait time.Duration, why Reason) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, `/x?next="><script>`, nil)
	r.Header.Set("Accept", accept)
	if htmx != "" {
		r.Header.Set("HX-Request", htmx)
	}
	w := httptest.NewRecorder()
	w.Header().Set("Vary", "Origin")
	Write(w, r, "n0nce", http.StatusServiceUnavailable, wait, map[string]any{"error": "e", "code": "c"}, why)
	return w
}

func TestWrite_ClientsGetTheJSON(t *testing.T) {
	for _, c := range []struct{ method, accept, htmx string }{
		{"GET", "application/json", ""}, {"GET", "*/*", ""}, {"GET", "", ""}, {"POST", "application/json", ""}, {"GET", browser, "true"},
	} {
		w := write(c.method, c.accept, c.htmx, 0, Down)
		var body map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body) != 2 || body["error"] != "e" || body["code"] != "c" ||
			w.Header().Get("Content-Type") != "application/json; charset=utf-8" {
			t.Errorf("%+v: %v %s", c, w.Header(), w.Body)
		}
	}
}

func TestWrite_Headers(t *testing.T) {
	for wait, want := range map[time.Duration]string{0: "", -time.Second: "", time.Second: "1", 1200 * time.Millisecond: "2", time.Minute: "60"} {
		for _, accept := range []string{browser, "*/*"} {
			w := write("GET", accept, "", wait, Down)
			if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != want || w.Header().Get("Cache-Control") != "no-store" ||
				strings.Join(w.Header().Values("Vary"), ",") != "Origin,Accept" {
				t.Errorf("%v %q: %d %v", wait, accept, w.Code, w.Header())
			}
		}
	}
}

// Each reason says its own thing. A sent form is told it was not saved only
// where that is certain.
func TestWrite_Pages(t *testing.T) {
	const notSaved, notKnown = "কিছু জমা হয়নি", "জমা হয়েছে কি না নিশ্চিত নয়"
	for _, c := range []struct {
		why   Reason
		title string
		form  string
	}{
		{Crowded, "এখন অনেক ভিড়", notSaved},
		{TooMany, "অনেকবার চেষ্টা হয়েছে", notSaved},
		{Down, "সার্ভার সাময়িকভাবে বন্ধ", notSaved},
		{Updating, "সার্ভার আপডেট হচ্ছে", notSaved},
		{Broken, "সার্ভার সাময়িকভাবে বন্ধ", notKnown},
		{Slow, "সার্ভার সময়মতো উত্তর দেয়নি", notKnown},
	} {
		w := write("GET", browser, "", 0, c.why)
		b := w.Body.String()
		if w.Header().Get("Content-Type") != "text/html; charset=utf-8" || strings.Count(b, c.title) != 2 || !strings.Contains(b, c.why.text) ||
			!strings.Contains(b, `href="">আবার চেষ্টা করুন</a>`) || strings.Contains(b, "জমা") {
			t.Errorf("GET %s: %s", c.title, b)
		}
		// Nothing of the address is put on the page, and it needs no script.
		if strings.Contains(b, "<script") || strings.Contains(b, "next") || strings.Contains(b, "%!") {
			t.Errorf("GET %s: %s", c.title, b)
		}
		// A form is not sent again by a link.
		b = write("POST", browser, "", 0, c.why).Body.String()
		if strings.Contains(b, "href=") || !strings.Contains(b, `<script nonce="n0nce">`) || !strings.Contains(b, c.form) ||
			strings.Contains(b, notSaved) == strings.Contains(b, notKnown) {
			t.Errorf("POST %s: %s", c.title, b)
		}
	}
}
