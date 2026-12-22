package federation

import (
	"bytes"
	"encoding/json"
	"github.com/crewjam/saml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestManagement(t *testing.T) {
	ctx := t.Context()
	db := &mockDB{}
	pins := []Target{{GroupID: admin, GroupName: "ops", Role: "Admin", Token: strings.Repeat("a", 48), BaseURL: "http://private/scim/v2"}, {GroupID: viewer, GroupName: "read", Role: "Viewer", Token: strings.Repeat("b", 48), BaseURL: "http://private/scim/v2"}}
	st := &Store{database: db, kv: db, targets: pins, apply: db.apply}
	_, cert := testKey(t)
	server := Server{store: st, sp: &saml.ServiceProvider{IDPMetadata: &saml.EntityDescriptor{EntityID: "issuer"}, Certificate: cert, AcsURL: url.URL{Scheme: "https", Host: "dash.test"}}}
	defaults, err := ParseDefaults(func(k string) string {
		return map[string]string{"display_name": "File name", "request_timeout_seconds": "120", "auto_login": "false"}[k]
	})
	if err != nil || defaults.AutoLogin || defaults.Timeout != 120 || st.initialize(ctx, defaults) != nil {
		t.Fatal("invalid defaults")
	}
	if err = st.transaction(pins[0])(ctx, true, func(s *state) error {
		s.Users[uid] = &entry{Data: attrs{"externalId": uid, "userName": "managed", "active": true}}
		s.Group = &entry{Data: attrs{"displayName": "ops", "members": []any{map[string]any{"value": uid}}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	local := Actor{Local: true}
	manager := Actor{ID: 42, UID: "bound", Subject: uid}
	if !server.Allowed(ctx, manager) || server.Allowed(ctx, Actor{ID: 42, UID: "wrong", Subject: uid}) {
		t.Fatal("binding checks")
	}
	call := func(a Actor, method, path string, body any, etag string, code int) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Grafana-Federation", "1")
		req.Header.Set("If-Match", etag)
		w := httptest.NewRecorder()
		server.Manage(w, req, a)
		if w.Code != code {
			t.Fatalf("%s got %d expected %d", method, w.Code, code)
		}
		return w
	}
	const path = "/api/admin/federation"
	call(Actor{}, "GET", path, nil, "", 403)
	status := call(manager, "GET", path+"/status", nil, "", 200)
	if strings.Contains(status.Body.String(), pins[0].Token) || !strings.Contains(status.Body.String(), "File name") {
		t.Fatal("redaction")
	}
	tag := status.Header().Get("ETag")
	p := Defaults()
	p.Roles["read"] = "Admin"
	call(manager, "PUT", path, p, tag, 400)
	p.Roles = map[string]string{"ops": "Viewer"}
	db.fail = true
	call(manager, "PUT", path, p, tag, 500)
	db.fail = false
	if server.Policy().Name != "File name" || !server.Allowed(ctx, manager) {
		t.Fatal("rollback")
	}
	call(manager, "PUT", path, p, tag, 200)
	if db.projection.Users[uid].Role != "Viewer" || server.Allowed(ctx, manager) {
		t.Fatal("demotion")
	}
	call(manager, "DELETE", path, nil, "", 403)
	call(local, "DELETE", path, nil, tag, 412)
	if st.initialize(ctx, defaults) != nil || server.Policy().Name != "Keycloak" {
		t.Fatal("override lost after restart")
	}
	p.Roles["ops"] = "Disabled"
	call(local, "PUT", path, p, "", 200)
	if db.projection.Users[uid].Active {
		t.Fatal("access still enabled")
	}
	call(local, "DELETE", path, nil, "", 204)
	if !server.Allowed(ctx, manager) || server.Policy().Name != "File name" || db.projection.Users[uid].Role != "Admin" {
		t.Fatal("reset")
	}
	for _, raw := range []string{`{}`, `{"private_key":"bad"}`, `{"scim_bulk_max_operations":100,"saml_enabled":null,"auto_login":true,"display_name":"X","request_timeout_seconds":300,"scim_group_roles":{}}`} {
		if _, err := decodePolicy(strings.NewReader(raw)); err == nil {
			t.Fatal("partial or unsafe input")
		}
	}
	for _, origin := range []string{"", "https://malicious.invalid"} {
		req := httptest.NewRequest("DELETE", path, nil)
		if origin != "" {
			req.Header.Set("X-Grafana-Federation", "1")
			req.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		server.Manage(w, req, local)
		if w.Code != http.StatusForbidden {
			t.Fatal("cross-site request")
		}
	}
}
