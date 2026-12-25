package dispatcher

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/refusal"
	"github.com/msrsiddik/apicorex/internal/secheaders"
)

// bulkheadWait is how long a request waits in line for room at a plugin.
const bulkheadWait = 2 * time.Second

// busyRetryAfter is how long a caller refused for want of room is asked to
// wait. Room comes back as soon as a request ends.
const busyRetryAfter = 5 * time.Second

// refuse turns away a request that has not reached the plugin.
func refuse(c *gin.Context, status int, wait time.Duration, body gin.H, why refusal.Reason) {
	refusal.Write(c.Writer, c.Request, secheaders.Nonce(c), status, wait, body, why)
}

func atLeastOne(d time.Duration) time.Duration { return max(d, time.Second) }

func nonceOf(w http.ResponseWriter) string {
	if rec, ok := w.(*statusRecorder); ok {
		return rec.nonce
	}
	return ""
}
