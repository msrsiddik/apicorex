package dispatcher

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/manifest"
	"github.com/msrsiddik/apicorex/internal/protection"
	"github.com/msrsiddik/apicorex/internal/refusal"
)

// A plugin that stops, as in every deploy, says goodbye and registers again
// a few seconds later. Its routes must not vanish meanwhile: a path nobody
// owns asks for a sign-in, and an app told 401 believes its session is over.
// So Core keeps the routes of a plugin that left, answering 503 "updating"
// for them, until it is back or awayFor has passed.
const (
	awayFor         = 10 * time.Minute
	awayRetryAfter  = 30 * time.Second
	awayUnknownName = "_starting"
)

// away is a plugin that left and is expected back. Its routes stay in the
// table under its old ID.
type away struct {
	name     string
	until    time.Time
	surfaces []manifest.DomainSurface
}

// Leave marks pluginID as gone for now: its routes stay, and are answered
// for by Core (see Away). Call it before the registry forgets the plugin.
// RemoveRoutes is for one that is not coming back.
func (d *Dispatcher) Leave(pluginID string) {
	entry, _ := d.reg.Get(pluginID)
	d.mu.Lock()
	defer d.mu.Unlock()
	inst, ok := d.instances[pluginID]
	if !ok {
		return
	}
	a := away{name: inst.name, until: d.now().Add(awayFor)}
	if entry != nil {
		a.surfaces = entry.Manifest.DomainSurfaces
	}
	d.dropState(pluginID)
	d.away[pluginID] = a
	for id, old := range d.away { // whoever never came back
		if !d.now().Before(old.until) {
			d.removeRoutes(id)
			delete(d.away, id)
		}
	}
}

// returned forgets that name was away, and gives its routes back to be
// replaced; d.mu held.
func (d *Dispatcher) returned(name string) {
	for id, a := range d.away {
		if a.name == name {
			d.removeRoutes(id)
			delete(d.away, id)
		}
	}
}

// isAway reports whether pluginID left and may still come back, and whether
// it has been gone too long; d.mu held.
func (d *Dispatcher) isAway(pluginID string) (gone, tooLong bool) {
	a, ok := d.away[pluginID]
	return ok, ok && !d.now().Before(a.until)
}

// ExpectPlugins tells a Core that has just started, and knows no plugin yet,
// that they are about to register: until then or for the time given, a path
// nobody owns is taken for one of theirs.
func (d *Dispatcher) ExpectPlugins(within time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.expectUntil = d.now().Add(within)
}

// Away reports whether the request is for a plugin that is gone for a moment.
// Ask before the caller's session is looked at: whether they are signed in
// does not matter yet, and must not be answered.
func (d *Dispatcher) Away(method, path string) bool {
	_, ok := d.awayName(method, path)
	return ok
}

func (d *Dispatcher) awayName(method, path string) (string, bool) {
	entry := d.match(method, path)
	d.mu.RLock()
	defer d.mu.RUnlock()
	if entry == nil {
		// "/" is nobody's in any case: Core sends it on (homeFor).
		return awayUnknownName, path != "/" && d.now().Before(d.expectUntil)
	}
	gone, _ := d.isAway(entry.pluginID)
	return entry.pluginName, gone
}

// RefuseAway answers a request for which Away is true.
func (d *Dispatcher) RefuseAway(c *gin.Context) {
	name, _ := d.awayName(c.Request.Method, c.Request.URL.Path)
	protection.RequestsRejected.WithLabelValues(name, "updating").Inc()
	c.Abort()
	refuse(c, http.StatusServiceUnavailable, awayRetryAfter,
		gin.H{"error": "the server is being updated; try again in a minute", "code": "updating"}, refusal.Updating)
}
