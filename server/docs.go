package server

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"html/template"
	"io"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// The API reference page (/docs) runs Scalar in a signed-in admin's session,
// so the script is Core's own copy and never whatever a CDN has at @latest:
// one release, kept here gzipped, with its hash in the page.
//
// To move to another release: take dist/browser/standalone.js from the npm
// package @scalar/api-reference (check the tarball against the registry's
// integrity value), gzip it as scalar/scalar-<version>.js.gz, change the two
// constants, and run the tests; then open /docs with the CSP enforced.
const (
	scalarVersion = "1.87.1"
	// scalarIntegrity is the sha384 of the unpacked file.
	scalarIntegrity = "sha384-YfnkC9iq1snsT68j3AW/rvMG5aX/CARjtg3Tou/l5rhf1PlV3S0vObPxeocU4ksK"
	scalarPath      = "/docs/scalar-" + scalarVersion + ".js"
)

//go:embed scalar/scalar-1.87.1.js.gz
var scalarGz []byte

// serveScalar answers scalarPath. Public like the dashboard's own files: it is
// a published library. The address carries the version, so it is kept for good.
func serveScalar(c *gin.Context) {
	h := c.Writer.Header()
	h.Set("Cache-Control", "public, max-age=31536000, immutable")
	h.Set("Vary", "Accept-Encoding")
	h.Set("X-Content-Type-Options", "nosniff")
	if strings.Contains(c.GetHeader("Accept-Encoding"), "gzip") {
		h.Set("Content-Encoding", "gzip")
		c.Data(http.StatusOK, "text/javascript; charset=utf-8", scalarGz)
		return
	}
	js, err := unpackScalar()
	if err != nil {
		c.Status(http.StatusInternalServerError)
		return
	}
	c.Data(http.StatusOK, "text/javascript; charset=utf-8", js)
}

func unpackScalar() ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(scalarGz))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// scalarSettings keep the page to itself: no fonts, request proxy, telemetry
// or assistant from Scalar's servers, which the page's policy refuses anyway.
const scalarSettings = `{"withDefaultFonts":false,"proxyUrl":"","telemetry":false,"agent":{"disabled":true},"mcp":{"disabled":true},"hideClientButton":true,"showDeveloperTools":"never"}`

var scalarPage = template.Must(template.New("scalar").Parse(`<!doctype html>
<html lang="en">
<head>
	<title>{{.Title}} - API reference</title>
	<meta charset="utf-8"/>
	<meta name="viewport" content="width=device-width, initial-scale=1"/>
</head>
<body>
<script id="api-reference" data-url="{{.SpecURL}}" data-configuration="{{.Settings}}"></script>
<script src="{{.Src}}" integrity="{{.Integrity}}"></script>
</body>
</html>`))

// scalarHTML is the page that shows the spec at specURL.
func scalarHTML(title, specURL string) []byte {
	var buf bytes.Buffer
	if err := scalarPage.Execute(&buf, struct{ Title, SpecURL, Settings, Src, Integrity string }{
		title, specURL, scalarSettings, scalarPath, scalarIntegrity}); err != nil {
		return []byte("template error: " + err.Error())
	}
	return buf.Bytes()
}
