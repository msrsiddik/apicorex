package server

import (
	"errors"
	"log"
	"net/http"
	"runtime/debug"
	"syscall"

	"github.com/gin-gonic/gin"

	"github.com/msrsiddik/apicorex/internal/dispatcher"
)

// recovered is gin.Recovery with a log line of Core's own: the method and the
// route. Gin writes the whole head of the request, and what a person sent in
// it is not the log's business.
func recovered(c *gin.Context) {
	defer func() {
		rec := recover()
		if rec == nil {
			return
		}
		route := dispatcher.Route(c)
		// The answer stopped half way, so no status can be written any more.
		if err, ok := rec.(error); ok && (errors.Is(err, http.ErrAbortHandler) ||
			errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)) {
			log.Printf("[http] %s %s: the answer was broken off", c.Request.Method, route)
			c.Abort()
			return
		}
		log.Printf("[http] %s %s: panic recovered: %v\n%s", c.Request.Method, route, rec, debug.Stack())
		c.AbortWithStatus(http.StatusInternalServerError)
	}()
	c.Next()
}
