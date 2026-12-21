package adminapi

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/middleware"
	"github.com/msrsiddik/apicorex/internal/store"
)

// keyUser stands for the shared dashboard key where a person's id is needed:
// a change asked for with it waits like any other, and any personal admin
// may approve it; the key itself can never approve.
const keyUser = "dashboard-key"

// sessionUser is the signed-in console admin's id, "" for a key session.
func sessionUser(c *gin.Context) string {
	if id := middleware.IdentityFrom(c); id != nil {
		return id.UserID
	}
	return ""
}

// requestApproval turns a change that weakens security into a request for a
// second admin. add records it for the asking user.
func (h *Handlers) requestApproval(c *gin.Context, plugin string, lowers []string, add func(user string) (int64, error)) {
	user := sessionUser(c)
	if user == "" {
		user = keyUser
	}
	id, err := add(user)
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"pending": id,
		"lowers":  lowers,
		"message": "This change can weaken security, so it waits for a second admin to approve it (within 24 hours).",
	})
}

// restoreLowers names the key restoring version would weaken, if it would.
func (h *Handlers) restoreLowers(c *gin.Context, plugin string, version int64) ([]string, error) {
	key, value, _, err := h.store.SettingVersion(c.Request.Context(), plugin, version)
	if err != nil {
		return nil, err
	}
	decl, _, known, err := h.declarations(c, plugin)
	if err != nil || !known {
		return nil, err
	}
	current, err := h.store.ListSettings(c.Request.Context(), plugin)
	if err != nil {
		return nil, err
	}
	for _, d := range decl {
		if d.Key == key && lowersSecurity(d, current, key, value) {
			return []string{key}, nil
		}
	}
	return nil, nil
}

func (h *Handlers) listSettingsRequests(c *gin.Context) {
	list, err := h.store.SettingsRequests(c.Request.Context(), c.Query("plugin"))
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"requests": list, "you": sessionUser(c)})
}

func (h *Handlers) approveSettingsRequest(c *gin.Context) { h.decideSettingsRequest(c, true) }
func (h *Handlers) rejectSettingsRequest(c *gin.Context)  { h.decideSettingsRequest(c, false) }

// decideSettingsRequest approves or rejects a waiting change. Approving
// takes a personal console sign-in — two people must be told apart — and
// never the one who asked.
func (h *Handlers) decideSettingsRequest(c *gin.Context, approve bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "request id required"})
		return
	}
	user := sessionUser(c)
	if user == "" {
		if approve {
			c.JSON(http.StatusForbidden, gin.H{"error": "approving a change needs your own console sign-in, not the dashboard key"})
			return
		}
		user = keyUser
	}
	r, err := h.store.DecideSettingsRequest(c.Request.Context(), id, approve, actor(c), user)
	switch {
	case errors.Is(err, store.ErrSameApprover):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, store.ErrNotPending), errors.Is(err, store.ErrSuperseded):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error(), "status": r.Status})
	case err != nil:
		fail(c, err)
	default:
		version, _ := h.store.SettingsVersion(c.Request.Context(), r.Plugin)
		c.JSON(http.StatusOK, gin.H{"status": r.Status, "version": version})
	}
}

// RevertActor names Core itself in the audit trail when it ends a temporary
// settings change.
const RevertActor = "core:temporary-change"

// RunSettingReverts ends temporary settings changes as they fall due, every
// interval until ctx is done. A failed round is logged and tried again.
func (h *Handlers) RunSettingReverts(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if n, err := h.store.RunDueReverts(ctx, RevertActor); err != nil && ctx.Err() == nil {
			log.Printf("[settings] ending temporary changes: %v", err)
		} else if n > 0 {
			log.Printf("[settings] ended %d temporary change(s)", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
