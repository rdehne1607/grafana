package federation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	uid    = "77887788-1414-4111-a999-123456789010"
	admin  = "11223344-1234-4888-9999-000000000001"
	viewer = "11223344-1234-4888-9999-000000000002"
)

type mockDB struct {
	state      string
	fail       bool
	projection Projection
}

func (d *mockDB) Get(context.Context, int64, string, string) (string, bool, error) {
	return d.state, d.state != "", nil
}
func (d *mockDB) Set(_ context.Context, _ int64, _, _, v string) error { d.state = v; return nil }
func (d *mockDB) InTransaction(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}
func (d *mockDB) apply(_ context.Context, _, next Projection, b *Bindings) error {
	if d.fail {
		return errors.New("write rejected")
	}
	d.projection = next
	for k := range next.Users {
		b.Users[k] = Ref{42, "bound"}
	}
	return nil
}
func TestLifecycle(t *testing.T) {
	db := &mockDB{}
	targets := []Target{
		{GroupID: admin, GroupName: "ops", Role: "Admin", Token: strings.Repeat("a", 48), BaseURL: "http://private/scim/v2"},
		{GroupID: viewer, GroupName: "readers", Role: "Viewer", Token: strings.Repeat("b", 48), BaseURL: "http://private/scim/v2"},
	}
	s := &Store{database: db, kv: db, targets: targets, apply: db.apply}
	h, err := s.scimHandler()
	if err != nil {
		t.Fatal(err)
	}
	req := func(token, method, path, body string, status int) map[string]any {
		t.Helper()
		r := httptest.NewRequest(method, "http://private/scim/v2/"+path, bytes.NewBufferString(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/scim+json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s want %d got %d: %s", method, path, status, w.Code, w.Body.String())
		}
		var out map[string]any
		if w.Body.Len() > 0 && w.Code < 300 {
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	token := targets[0].Token
	req("bad", "GET", "Users", "", 401)
	for _, path := range []string{"Schemas", "ServiceProviderConfig", "ResourceTypes"} {
		req(token, "GET", path, "", 200)
	}
	userBody := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"` + uid + `","userName":"demo","active":true}`
	grant := func(target Target) {
		t.Helper()
		req(target.Token, "POST", "Users", userBody, 201)
		req(target.Token, "POST", "Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"`+target.GroupName+`","externalId":"`+target.GroupID+`","members":[{"value":"`+uid+`"}]}`, 201)
	}
	grant(targets[1])
	if db.projection.Users[uid].Role != "Viewer" {
		t.Fatal("wrong initial role")
	}
	req(token, "GET", "Groups/"+viewer, "", 404)
	if n := req(token, "GET", "Users", "", 200)["totalResults"]; n != float64(0) {
		t.Fatal("cross-target access")
	}
	grant(targets[0])
	if db.projection.Users[uid].Role != "Admin" {
		t.Fatal("missing admin")
	}
	login := func(Ref, Profile) error { return nil }
	if s.authorize(t.Context(), uid, []string{"/readers"}, login) == nil || s.authorize(t.Context(), uid, []string{"/ops"}, login) != nil {
		t.Fatal("missing group check")
	}
	if n := req(token, "GET", "Users?filter=externalId%20eq%20%22"+uid+"%22", "", 200)["totalResults"]; n != float64(1) {
		t.Fatal("filter")
	}
	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`
	db.fail = true
	before := db.state
	req(token, "PATCH", "Users/"+uid, patch, 500)
	if db.state != before {
		t.Fatal("partial update")
	}
	db.fail = false
	req(token, "PATCH", "Users/"+uid, patch, 200)
	p := db.projection.Users[uid]
	if !p.Active || p.Role != "Viewer" {
		t.Fatal("deactivation of one grant")
	}
	req(token, "DELETE", "Users/"+uid, "", 204)
	req(token, "DELETE", "Groups/"+admin, "", 204)
	req(targets[1].Token, "DELETE", "Groups/"+viewer, "", 204)
	if db.projection.Users[uid].Active || s.authorize(t.Context(), uid, []string{"/readers"}, login) == nil {
		t.Fatal("revocation")
	}
	req(targets[1].Token, "DELETE", "Users/"+uid, "", 204)
	if len(db.projection.Users) != 0 {
		t.Fatal("unremoved")
	}
}
func TestLoginCorrelation(t *testing.T) {
	s := Server{pending: map[string]request{"state": {Secret: "cookie", Expires: time.Now().Add(time.Minute)}, "expired": {Secret: "cookie", Expires: time.Now().Add(-time.Minute)}}}
	for _, tc := range []struct {
		state, secret string
		valid         bool
	}{{"expired", "cookie", false}, {"state", "wrong", false}, {"state", "cookie", true}, {"state", "cookie", false}} {
		if _, ok := s.consume(tc.state, tc.secret); ok != tc.valid {
			t.Fatal("request correlation")
		}
	}
	h := s.Browser(http.NotFoundHandler(), nil)
	for _, path := range []string{"/scim/v2/Users", "/login/saml/acs"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", path, nil))
		if w.Code < 400 {
			t.Fatal("unexpected access")
		}
	}
}
