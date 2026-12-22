package federation

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBulk(t *testing.T) {
	const base = "http://private/scim/v2"
	const userSchema = "urn:ietf:params:scim:schemas:core:2.0:User"
	const groupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"
	db := &mockDB{}
	st := &Store{database: db, kv: db, apply: db.apply, targets: []Target{
		{GroupID: viewer, GroupName: "readers", Role: "Viewer", Token: strings.Repeat("a", 48), BaseURL: base},
		{GroupID: admin, GroupName: "ops", Role: "Admin", Token: strings.Repeat("b", 48), BaseURL: base},
	}}
	handler, err := st.scimHandler()
	if err != nil {
		t.Fatal(err)
	}
	call := func(token, method, path string, payload any, code int) []byte {
		t.Helper()
		data, _ := json.Marshal(payload)
		req := httptest.NewRequest(method, base+path, bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/scim+json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != code {
			t.Fatalf("wanted %d got %d %s", code, w.Code, w.Body.String())
		}
		if bytes.Contains(w.Body.Bytes(), []byte(st.targets[0].Token)) {
			t.Fatal("token exposed")
		}
		return w.Body.Bytes()
	}
	token := st.targets[0].Token
	post := func(alias, path string, data map[string]any) bulkOperation {
		return bulkOperation{Method: "POST", BulkID: alias, Path: path, Data: data}
	}
	user := post("person", "/Users", map[string]any{"schemas": []string{userSchema}, "userName": "example", "externalId": uid, "active": true})
	group := post("team", "/Groups", map[string]any{"schemas": []string{groupSchema}, "externalId": viewer, "displayName": "readers", "members": []any{map[string]any{"value": "bulkId:person"}}})
	req := func(ops ...bulkOperation) bulkRequest {
		return bulkRequest{Schemas: []string{messagePrefix + "BulkRequest"}, Operations: ops}
	}
	run := func(input bulkRequest, expected ...string) []bulkResult {
		t.Helper()
		raw := call(token, "POST", "/Bulk", input, 200)
		var got struct {
			Schemas    []string
			Operations []bulkResult
		}
		if json.Unmarshal(raw, &got) != nil || len(got.Schemas) != 1 || got.Schemas[0] != messagePrefix+"BulkResponse" || len(got.Operations) != len(expected) {
			t.Fatalf("bad response %s", raw)
		}
		for i, v := range got.Operations {
			if v.Status != expected[i] || (v.Status[0] != '2' && (v.Response == nil || v.Response.Status != v.Status || v.Response.Detail == "")) {
				t.Fatalf("unexpected operation %d in %s", i, raw)
			}
		}
		return got.Operations
	}
	discovery := func(supported bool, limit int) {
		var cap struct {
			Bulk struct {
				Supported                     bool
				MaxOperations, MaxPayloadSize int
			}
		}
		if json.Unmarshal(call(token, "GET", "/ServiceProviderConfig", nil, 200), &cap) != nil || cap.Bulk.Supported != supported || cap.Bulk.MaxOperations != limit || cap.Bulk.MaxPayloadSize != maxSCIMBytes {
			t.Fatal("incorrect bulk discovery")
		}
	}
	discovery(true, 100)
	call("bad", "POST", "/Bulk", req(user), 401)
	call(token, "GET", "/Bulk", nil, 405)
	call(token, "POST", "/Bulk", map[string]any{"Operations": []any{user}}, 400)
	call(token, "POST", "/Bulk", req(user, user), 400)
	call(token, "POST", "/Bulk", req(), 400)
	call(token, "POST", "/Bulk", req(post("", "/Users", user.Data)), 400)
	call(token, "POST", "/Bulk", strings.Repeat("a", maxSCIMBytes), 413)
	p := Defaults()
	p.BulkLimit = 1
	st.policy.Store(&p)
	discovery(true, 1)
	call(token, "POST", "/Bulk", req(user, group), 413)
	disabled := Defaults()
	disabled.BulkLimit = 0
	st.policy.Store(&disabled)
	discovery(false, 0)
	call(token, "POST", "/Bulk", req(user), 501)
	st.policy.Store(nil)
	if db.state != "" {
		t.Fatal("invalid batch made changes")
	}
	res := run(req(group, user), "201", "201")
	if res[0].Location != base+"/Groups/"+viewer || res[1].BulkID != "person" || res[1].Location != base+"/Users/"+uid || !db.projection.Users[uid].Active || db.projection.Users[uid].Role != "Viewer" {
		t.Fatal("forward membership reference failed")
	}
	call(st.targets[1].Token, "GET", "/Users/"+uid, nil, 404)
	wrong := post("foreign", "/Groups", map[string]any{"schemas": []string{groupSchema}, "externalId": admin, "displayName": "ops"})
	run(req(wrong), "400")
	update := bulkOperation{Method: "PUT", Path: "/Users/" + uid, Data: map[string]any{"schemas": []string{userSchema}, "userName": "renamed", "externalId": uid, "active": true}}
	remove := bulkOperation{Method: "DELETE", Path: "/Users/" + uid}
	patch := bulkOperation{Method: "PATCH", Path: update.Path, Data: map[string]any{"schemas": []string{messagePrefix + "PatchOp"}, "Operations": []any{map[string]any{"op": "replace", "path": "active", "value": false}}}}
	bad := bulkOperation{Method: "DELETE", Path: "/Bulk"}
	partial := req(user, bad, remove)
	partial.FailOnErrors = 1
	run(partial, "409")
	if !db.projection.Users[uid].Active {
		t.Fatal("failed to stop")
	}
	run(req(bad, update, patch), "400", "200", "200")
	if db.projection.Users[uid].Active || db.projection.Users[uid].Login != "renamed" {
		t.Fatal("PUT/PATCH failed")
	}
	run(req(remove, remove), "204", "404")
	add := bulkOperation{Method: "PATCH", Path: "/Groups/" + viewer, Data: map[string]any{"schemas": []string{messagePrefix + "PatchOp"}, "Operations": []any{map[string]any{"op": "add", "path": "members", "value": []any{map[string]any{"value": "bulkId:person"}}}}}}
	run(req(add), "400")
	run(req(user, add), "201", "200")
	if !db.projection.Users[uid].Active {
		t.Fatal("PATCH membership reference failed")
	}
	run(req(user, add), "409", "400")
	before := db.state
	db.fail = true
	run(req(remove), "500")
	if before != db.state {
		t.Fatal("failed operation changed state")
	}
	db.fail = false
	run(req(remove, bulkOperation{Method: "DELETE", Path: "/Groups/" + viewer}), "204", "204")
	run(req(user, bulkOperation{Method: "DELETE", Path: "/Users/bulkId:person"}), "201", "204")
	if len(db.projection.Users) != 0 || len(db.projection.Teams) != 0 {
		t.Fatal("cleanup failed")
	}
}
