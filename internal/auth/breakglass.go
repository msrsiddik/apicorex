package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

// BreakGlassAnswer is Identity's word on the shared secrets: whether they let
// anyone in now (see Identity's PLATFORM_BREAK_GLASS), and why.
type BreakGlassAnswer struct {
	Open        bool   `json:"open"`
	Mode        string `json:"mode"`
	Reason      string `json:"reason"`
	ReadyOwners int    `json:"ready_owners"`
	// SessionsNotBefore is when everyone was last signed out (unix seconds,
	// 0 never): a key session issued before it is over.
	SessionsNotBefore int64 `json:"sessions_not_before,omitempty"`
}

type breakGlassRequest struct {
	Use       bool   `json:"use"`
	Kind      string `json:"kind"`
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
}

// BreakGlass asks Identity whether the dashboard key (APICOREX_SECRET) may let
// someone in. use says the key was just presented, and was right: Identity
// records it and tells the platform's owners, whatever the answer. ip and
// userAgent are the person's.
//
// ErrUnavailable when Identity cannot be asked or does not answer plainly.
// What to do then is the caller's call; the dashboard lets the key in, since
// a broken Identity is exactly what the key is kept for.
func (i *Introspector) BreakGlass(ctx context.Context, use bool, ip, userAgent string) (*BreakGlassAnswer, error) {
	baseURL, ok := i.reg.GetBaseURL("identity")
	if !ok {
		return nil, ErrUnavailable
	}
	if len(userAgent) > 512 {
		userAgent = userAgent[:512]
	}
	body, _ := json.Marshal(breakGlassRequest{Use: use, Kind: "dashboard_key", IP: ip, UserAgent: userAgent})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(baseURL, "/")+"/internal/break-glass", bytes.NewReader(body))
	if err != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	i.authenticate(req, body)
	resp, err := i.client.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, ErrUnavailable
	}
	var out BreakGlassAnswer
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, ErrUnavailable
	}
	return &out, nil
}
