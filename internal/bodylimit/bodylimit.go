// Package bodylimit bounds what a caller may send: how many bytes, and for
// how long.
//
// A plugin that decodes a JSON body holds all of it, several times over, so a
// handful of large bodies is enough to use up a small server's memory, and
// nobody needs to be signed in to send one. So an ordinary body is read here,
// to its end, before the plugin is troubled with it: too large is refused
// having cost its limit and no more, and a slow sender holds no room at the
// plugin (the bulkhead) while it dawdles.
//
// Bytes are counted as they arrive. Content-Length only lets a request that
// admits to being too large be refused at once; a chunked one says nothing.
//
// A file upload is the exception: multipart, from a signed-in caller. It is
// streamed, counted on its way through. The plugin has its own, smaller limit
// for each kind of file.
//
// What is read here is held in memory until the request is over, and a limit
// on each body is none on how many are held at once: a sender who stops one
// byte short holds theirs until its time runs out. The flood guard does not
// see those either, since it counts a request when it ends. So what is held
// has its own limit, for each address and altogether (room).
package bodylimit

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/msrsiddik/apicorex/internal/clientaddr"
	"github.com/msrsiddik/apicorex/internal/refusal"
	"github.com/msrsiddik/apicorex/internal/secheaders"
)

// Limit is one kind of caller's: Bytes and Within, zero meaning none.
type Limit struct {
	Bytes  int64
	Within time.Duration
}

var (
	// Anonymous is for a caller nobody has signed in: a sign-in form, a
	// registration, a payment gateway's notice.
	Anonymous = Limit{256 << 10, 30 * time.Second}
	// SignedIn is for anything a signed-in caller sends that is not a file. A
	// class's marks are a few kilobytes.
	SignedIn = Limit{1 << 20, time.Minute}
	// Upload is for a signed-in caller's files: 10 MB, the most a plugin takes
	// today, and room for the form around it. The time is for a slow phone.
	Upload = Limit{12 << 20, 10 * time.Minute}
	// Operator is for a platform administrator's files: a database to restore
	// is as large as it is.
	Operator = Limit{}
	// Small is for Core's own endpoints that take a body from somebody not yet
	// signed in: a plugin's registration ({base_url, api_key}; Core fetches the
	// manifest itself) and heartbeat, the dashboard's sign-in, a browser's CSP
	// report, which its handler cuts at the same 16 KB.
	Small = Limit{16 << 10, 10 * time.Second}
)

// How much may be held at once of bodies still arriving or being answered.
// Strangers have a room of their own, so that filling it does not stop
// anybody signed in from saving. One address may be a whole school: thousands
// of ordinary requests fit in its share.
//
// brief is a room apart for strangers' bodies that say they are small, a
// sign-in form among them: somebody filling the strangers' room with large
// ones, from the same school's address even, leaves it alone. When it is full
// itself they go to the strangers' room, and are refused when that is full too.
var (
	strangers = &room{each: 4 << 20, all: 64 << 20}
	brief     = &room{each: 2 << 20, all: 16 << 20}
	members   = &room{each: 16 << 20, all: 96 << 20}
)

// briefBytes is the most a body may say it has and still be brief.
const briefBytes = 4 << 10

// room counts bytes held, by address and altogether.
type room struct {
	each, all int64

	mu     sync.Mutex
	total  int64
	byAddr map[string]int64
}

// take makes room for n more bytes from addr, or says with which status they
// are refused. "" is an address that is nobody's in particular (a proxy Core
// does not read): only the total holds it.
func (r *room) take(addr string, n int64) (status int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if addr != "" && r.byAddr[addr]+n > r.each {
		return http.StatusTooManyRequests
	}
	if r.total+n > r.all {
		return http.StatusServiceUnavailable
	}
	if r.byAddr == nil {
		r.byAddr = map[string]int64{}
	}
	r.total += n
	if addr != "" {
		r.byAddr[addr] += n
	}
	return 0
}

func (r *room) give(addr string, n int64) {
	if n == 0 { // refused before any of it was held
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.total -= n
	if addr == "" {
		return
	}
	if r.byAddr[addr] -= n; r.byAddr[addr] <= 0 {
		delete(r.byAddr, addr)
	}
}

// Unread is for pages and lists that are only read: whatever body came with
// the question is left where it is, and the connection ends with the answer.
// Not refused, because a proxy in front may give an ordinary GET an empty one
// of unknown length.
func Unread(c *gin.Context) {
	if hasBody(c.Request) {
		c.Header("Connection", "close")
		c.Request.Body, c.Request.ContentLength = http.NoBody, 0
	}
}

func hasBody(r *http.Request) bool {
	return r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0
}

// leftover is how long the rest of a body nobody read may take to arrive.
const leftover = 2 * time.Second

// Leftover bounds what follows an answer that did not wait for its body: a
// refusal, a missing session. net/http then reads the rest of a small one, to
// use the connection again, and by itself waits for it for ever. First of the
// middleware. The server sets the time anew for the connection's next request.
func Leftover(c *gin.Context) {
	if !hasBody(c.Request) {
		return
	}
	conn := http.NewResponseController(c.Writer)
	defer func() { _ = conn.SetReadDeadline(time.Now().Add(leftover)) }()
	c.Next()
}

// Error is a body that was cut off here: the caller's doing, never the
// plugin's.
type Error struct {
	Status int
	cause  error
}

func (e *Error) Error() string { return "request body: " + e.cause.Error() }
func (e *Error) Unwrap() error { return e.cause }

var (
	errTooLarge = errors.New("too large")
	errNoRoom   = errors.New("no room for it now")
)

// Middleware applies the limit kind picks for a request that has a body.
// Runs after auth, so kind knows the caller.
func Middleware(kind func(*gin.Context) Limit) gin.HandlerFunc {
	return func(c *gin.Context) {
		r := c.Request
		if !hasBody(r) {
			return
		}
		l := kind(c)
		if l.Bytes > 0 && r.ContentLength > l.Bytes {
			Refuse(c.Writer, r, secheaders.Nonce(c), http.StatusRequestEntityTooLarge)
			c.Abort()
			return
		}
		b := &body{ReadCloser: r.Body, left: l.Bytes, counted: l.Bytes > 0, state: &state{}}
		if l.Within > 0 {
			conn := http.NewResponseController(c.Writer)
			until := time.Now().Add(l.Within)
			if conn.SetReadDeadline(until) == nil {
				b.state.until = until
				// Lifted when the body has arrived: past it, the deadline would
				// look like the caller hanging up and cancel a long answer.
				b.done = func() { _ = conn.SetReadDeadline(time.Time{}) }
			}
		}
		r.Body = b
		stranger := l == Anonymous || l == Small
		if IsUpload(r) && !stranger {
			c.Request = r.WithContext(context.WithValue(r.Context(), stateKey{}, b.state))
			return
		}
		rooms := []*room{members}
		switch {
		case stranger && r.ContentLength > 0 && r.ContentLength <= briefBytes:
			rooms = []*room{brief, strangers}
		case stranger:
			rooms = []*room{strangers}
		}
		addr := clientaddr.Of(c).Counted()
		held := make([]int64, len(rooms))
		b.room = func(n int64) (status int) {
			for i, in := range rooms {
				if status = in.take(addr, n); status == 0 {
					held[i] += n
					return 0
				}
			}
			return status
		}
		// Given back when the request is over, not when the body is read: it
		// is kept for the plugin until then.
		defer func() {
			for i, in := range rooms {
				in.give(addr, held[i])
			}
		}()
		raw, err := io.ReadAll(b)
		if err != nil {
			e := (*Error)(nil)
			if !errors.As(err, &e) {
				e = &Error{Status: http.StatusBadRequest}
			}
			Refuse(c.Writer, r, secheaders.Nonce(c), e.Status)
			c.Abort()
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.ContentLength = int64(len(raw))
		r.TransferEncoding = nil
		c.Next()
	}
}

// state is how a streamed body ended, for whoever finds the exchange broken.
type state struct {
	mu    sync.Mutex
	until time.Time
	ended bool
	cut   *Error
}

type stateKey struct{}

func (s *state) end(cut *Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ended, s.cut = true, cut
}

// CutOff is why the body of a streamed request was cut off here, nil when it
// was not. The proxy cannot tell by its own error: a body that runs out of
// time also looks like a caller who hung up, and that may be noticed first.
func CutOff(ctx context.Context) *Error {
	s, _ := ctx.Value(stateKey{}).(*state)
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ended && !s.until.IsZero() && !time.Now().Before(s.until) {
		return &Error{http.StatusRequestTimeout, os.ErrDeadlineExceeded}
	}
	return s.cut
}

// IsUpload reports whether r is a form with files.
func IsUpload(r *http.Request) bool {
	t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && t == "multipart/form-data"
}

// noRoomWait is when to try again after a refusal for want of room.
const noRoomWait = 5 * time.Second

// Refuse answers a request whose body was not taken.
func Refuse(w http.ResponseWriter, r *http.Request, nonce string, status int) {
	// The rest of the body is not wanted, so the connection is of no more use.
	w.Header().Set("Connection", "close")
	switch status {
	case http.StatusRequestEntityTooLarge:
		refusal.Write(w, r, nonce, status, 0, gin.H{"error": "request body too large", "code": "body_too_large"}, refusal.TooLarge)
	case http.StatusTooManyRequests:
		refusal.Write(w, r, nonce, status, noRoomWait, gin.H{"error": "too much is being sent from this address at once: slow down", "code": "rate_limited"}, refusal.TooMany)
	case http.StatusServiceUnavailable:
		refusal.Write(w, r, nonce, status, noRoomWait, gin.H{"error": "the server is busy: try again shortly", "code": "busy"}, refusal.Crowded)
	case http.StatusRequestTimeout:
		refusal.Write(w, r, nonce, status, 0, gin.H{"error": "request body took too long", "code": "body_too_slow"}, refusal.TooSlow)
	default:
		refusal.Write(w, r, nonce, status, 0, gin.H{"error": "request body could not be read", "code": "body_unreadable"}, refusal.TooSlow)
	}
}

// body counts what is read, and says whose fault it was when it stops short.
type body struct {
	io.ReadCloser
	left    int64
	counted bool
	done    func()
	err     error
	state   *state
	// room, when set, is asked for every byte that is to be held.
	room func(n int64) (status int)
}

func (b *body) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	// One byte more than is left, to tell a body that fits from one that does not.
	if b.counted && int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.ReadCloser.Read(p)
	if b.counted {
		if int64(n) > b.left {
			n, err = int(b.left), errTooLarge
		}
		b.left -= int64(n)
	}
	full := 0
	if b.room != nil && n > 0 {
		if full = b.room(int64(n)); full == 0 {
		} else if !errors.Is(err, errTooLarge) {
			n, err = 0, errNoRoom
		}
	}
	if err == nil {
		return n, nil
	}
	var late interface{ Timeout() bool }
	cut := (*Error)(nil)
	switch {
	case errors.Is(err, io.EOF):
		// Only here: after a body that was cut off, the server still looks
		// for the rest of it, and must not wait for that for ever.
		if b.done != nil {
			b.done()
		}
		b.state.end(nil)
		b.err = err
		return n, err
	case errors.Is(err, errNoRoom):
		cut = &Error{full, err}
	case errors.Is(err, errTooLarge):
		cut = &Error{http.StatusRequestEntityTooLarge, err}
	case errors.As(err, &late) && late.Timeout():
		cut = &Error{http.StatusRequestTimeout, err}
	default:
		cut = &Error{http.StatusBadRequest, err}
	}
	b.state.end(cut)
	b.err = cut
	return n, cut
}
