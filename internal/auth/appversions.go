package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/msrsiddik/apicorex/internal/appversion"
)

// AppVersions reads every app's oldest supported version from Identity, for
// the gateway to enforce (see internal/appversion). ErrUnavailable when
// Identity cannot be asked or does not answer plainly.
func (i *Introspector) AppVersions(ctx context.Context) ([]appversion.Policy, error) {
	baseURL, ok := i.reg.GetBaseURL("identity")
	if !ok {
		return nil, ErrUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		strings.TrimRight(baseURL, "/")+"/internal/app-versions", nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	i.authenticate(req, nil)
	resp, err := i.client.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, ErrUnavailable
	}
	var out struct {
		Apps []appversion.Policy `json:"apps"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Apps == nil {
		return nil, ErrUnavailable
	}
	return out.Apps, nil
}
