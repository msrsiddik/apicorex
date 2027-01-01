package dispatcher

import (
	"strings"

	"github.com/gin-gonic/gin"
)

// What Core's log calls a request: its route, never its address. A path can
// carry an address, a code or a token, and a query anything somebody typed.

const routeKey = "apicorex.route"

// wordMax is the longest segment under a wildcard that is taken for a word.
const wordMax = 24

// loggedPath is path as the log may have it: the route's pattern, which has
// ":id" where the path has the ID. Under a wildcard ("/school/*") the pattern
// says too little, so what follows keeps its plain words, and every other
// segment is ":x".
func loggedPath(pattern, path string) string {
	prefix, wild := strings.CutSuffix(pattern, "/*")
	if !wild {
		return pattern
	}
	segs := strings.Split(strings.TrimPrefix(path, prefix), "/")
	for i, s := range segs {
		if !plainWord(s) {
			segs[i] = ":x"
		}
	}
	return prefix + strings.Join(segs, "/")
}

func plainWord(s string) bool {
	return len(s) <= wordMax && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz-_.") == ""
}

// Route is what the log may call the request: a plugin's route as loggedPath
// has it, or Core's own.
func Route(c *gin.Context) string {
	if r := c.GetString(routeKey); r != "" {
		return r
	}
	if r := c.FullPath(); r != "" {
		return r
	}
	return "(no route)"
}
