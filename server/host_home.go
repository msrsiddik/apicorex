package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
)

// parseHostHomes reads the HOST_HOME setting, where a bare hostname opens:
//
//	web.example.com=/school/,intranet.example.com=/accounting/
//
// Only "/" is meant. PRODUCT_HOSTS puts a whole plugin at a host's root and
// takes its prefix out of every link; this leaves the host as it is, and saves
// a person who typed only its name from an error. A malformed entry stops the
// start, for the reason given at parseProductHosts.
func parseHostHomes(raw string) (map[string]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, entry := range strings.Split(raw, ",") {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		host, path, _ := strings.Cut(entry, "=")
		host, path = strings.ToLower(strings.TrimSpace(host)), strings.TrimSpace(path)
		if host == "" || strings.ContainsAny(host, "/:") {
			return nil, fmt.Errorf("entry %q: want a bare hostname, then =/path/", entry)
		}
		// A path on the same host and nothing else: "//other.example" and
		// "/\\other.example" are other hosts to a browser.
		u, err := url.Parse(path)
		if err != nil || u.Scheme != "" || u.Host != "" || u.RawQuery != "" || u.Fragment != "" ||
			!strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.Contains(path, "\\") || path == "/" {
			return nil, fmt.Errorf("entry %q: want a path on the same host, e.g. /school/", entry)
		}
		if _, dup := out[host]; dup {
			return nil, fmt.Errorf("host %q is named twice", host)
		}
		out[host] = path
	}
	return out, nil
}

// hostHome sends "/" of a host in homes to its page. Never for good: a browser
// keeps a permanent redirect after the setting has changed.
func hostHome(homes map[string]string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.URL.Path == "/" && (c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead) {
			if to, ok := homes[strings.ToLower(stripHostPort(c.Request.Host))]; ok {
				c.Header("Cache-Control", "no-store")
				c.Redirect(http.StatusFound, to)
				c.Abort()
				return
			}
		}
		c.Next()
	}
}
