package server

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// /docs runs in a signed-in admin's session: every script on it is Core's own
// file, the one whose hash is written in the page, and nothing on the page
// comes from another site.
func TestDocs_ScalarIsOurOwnPinnedCopy(t *testing.T) {
	r := newDeployRig(t)
	w := r.do(http.MethodGet, "/docs", nil, nil)
	page := w.Body.String()
	if w.Code != http.StatusOK {
		t.Fatalf("/docs answers %d", w.Code)
	}
	if strings.Contains(page, "//") && regexp.MustCompile(`(?:https?:)?//[a-z]`).MatchString(page) {
		t.Errorf("the page names another site:\n%s", page)
	}
	m := regexp.MustCompile(`<script[^>]* src="([^"]+)" integrity="([^"]+)"`).FindStringSubmatch(page)
	if m == nil || strings.Count(page, "src=") != 1 {
		t.Fatalf("want one script with a hash:\n%s", page)
	}

	// Neither a gzip-speaking browser nor a plain client gets other bytes.
	plain := r.do(http.MethodGet, m[1], nil, nil)
	sum := sha512.Sum384(plain.Body.Bytes())
	// html/template writes + as &#43; in an attribute.
	if want := strings.ReplaceAll(m[2], "&#43;", "+"); "sha384-"+base64.StdEncoding.EncodeToString(sum[:]) != want {
		t.Errorf("the hash in the page is not the file's: %s", want)
	}
	zipped := r.do(http.MethodGet, m[1], nil, map[string]string{"Accept-Encoding": "gzip, br"})
	if zipped.Header().Get("Content-Encoding") != "gzip" || !bytes.Equal(zipped.Body.Bytes(), scalarGz) {
		t.Errorf("gzip asked for: Content-Encoding %q", zipped.Header().Get("Content-Encoding"))
	}
	for _, w := range []http.Header{plain.Header(), zipped.Header()} {
		if !strings.HasPrefix(w.Get("Content-Type"), "text/javascript") || !strings.Contains(w.Get("Cache-Control"), "immutable") || w.Get("Vary") != "Accept-Encoding" {
			t.Errorf("headers: %v", w)
		}
	}
}
