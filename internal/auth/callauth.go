package auth

import (
	"net/http"

	"github.com/msrsiddik/apicorex/internal/headersig"
)

// CallAuth is how Core proves itself on the internal routes it calls in
// Identity: by its header signature (body included), which a plugin on a
// current apicorex-plugin-go checks — no key to share. The shared
// PLUGIN_API_KEY is sent beside it only while sharedOK says the shared key is
// still in use (the dashboard's "accept shared key" switch), for an Identity
// that cannot check the signature yet.
type CallAuth struct {
	Signer    *headersig.Holder
	SharedKey string
	SharedOK  func() bool
}

// apply authenticates req, whose body is body, to audience. A signing
// failure leaves the request unsigned; Identity then refuses it, which is
// the safe way for that to go wrong.
func (a *CallAuth) apply(req *http.Request, audience string, body []byte) {
	if a == nil {
		return
	}
	if s := a.Signer.Get(); s != nil {
		_ = s.SignCall(req, audience, body)
	}
	if a.SharedKey != "" && (a.SharedOK == nil || a.SharedOK()) {
		req.Header.Set("X-Plugin-Key", a.SharedKey)
	}
}
