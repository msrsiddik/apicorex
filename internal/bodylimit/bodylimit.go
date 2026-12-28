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
	// Own is for Core's own endpoints. A plugin's registration carries its
	// OpenAPI document.
	Own = Limit{8 << 20, time.Minute}
)

// Error is a body that was cut off here: the caller's doing, never the
// plugin's.
type Error struct {
	Status int
	cause  error
}

func (e *Error) Error() string { return "request body: " + e.cause.Error() }
func (e *Error) Unwrap() error { return e.cause }

var errTooLarge = errors.New("too large")

// Middleware applies the limit kind picks for a request that has a body.
// Runs after auth, so kind knows the caller.
func Middleware(kind func(*gin.Context) Limit) gin.HandlerFunc {
	return func(c *gin.Context) {
		r := c.Request
		if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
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
		if IsUpload(r) && l != Anonymous && l != Own {
			c.Request = r.WithContext(context.WithValue(r.Context(), stateKey{}, b.state))
			return
		}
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

// Refuse answers a request whose body was not taken.
func Refuse(w http.ResponseWriter, r *http.Request, nonce string, status int) {
	// The rest of the body is not wanted, so the connection is of no more use.
	w.Header().Set("Connection", "close")
	switch status {
	case http.StatusRequestEntityTooLarge:
		refusal.Write(w, r, nonce, status, 0, gin.H{"error": "request body too large", "code": "body_too_large"}, refusal.TooLarge)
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
