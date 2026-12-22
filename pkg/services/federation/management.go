package federation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type Policy struct {
	BulkLimit int               `json:"scim_bulk_max_operations"`
	Enabled   bool              `json:"saml_enabled"`
	AutoLogin bool              `json:"auto_login"`
	Name      string            `json:"display_name"`
	Timeout   int               `json:"request_timeout_seconds"`
	Roles     map[string]string `json:"scim_group_roles"`
}

func Defaults() Policy {
	return Policy{maxBulkOperations, true, true, "Keycloak", 300, map[string]string{}}
}

func ParseDefaults(get func(string) string) (Policy, error) {
	p := Defaults()
	for key, field := range map[string]*bool{"saml_enabled": &p.Enabled, "auto_login": &p.AutoLogin} {
		if v := get(key); v != "" {
			value, err := strconv.ParseBool(v)
			if err != nil {
				return Policy{}, fmt.Errorf("invalid federation %s", key)
			}
			*field = value
		}
	}
	if v := get("scim_bulk_max_operations"); v != "" {
		n, e := strconv.Atoi(v)
		if e != nil {
			return Policy{}, errors.New("invalid SCIM bulk maximum")
		}
		p.BulkLimit = n
	}
	if v := get("display_name"); v != "" {
		p.Name = v
	}
	if v := get("request_timeout_seconds"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return Policy{}, errors.New("invalid federation request timeout")
		}
		p.Timeout = n
	}
	if v := get("scim_group_roles"); v != "" && json.Unmarshal([]byte(v), &p.Roles) != nil {
		return Policy{}, errors.New("invalid federation SCIM role map")
	}
	return p, nil
}

func rank(role string) int {
	switch role {
	case "Disabled":
		return 0
	case "Viewer":
		return 1
	case "Editor":
		return 2
	case "Admin":
		return 3
	}
	return -1
}
func (p Policy) targets(pins []Target) ([]Target, error) {
	if p.BulkLimit < 0 || p.BulkLimit > maxBulkOperations || !validName(p.Name) || len(p.Name) > 64 || p.Timeout < 60 || p.Timeout > 600 || p.Roles == nil {
		return nil, errors.New("invalid federation settings")
	}
	seen := map[string]bool{}
	mapped := append([]Target(nil), pins...)
	count := 0
	for i, t := range pins {
		if seen[t.GroupName] {
			return nil, errors.New("duplicate pinned group")
		}
		seen[t.GroupName] = true
		if role, ok := p.Roles[t.GroupName]; ok {
			if rank(role) < 0 || rank(role) > rank(t.Role) {
				return nil, errors.New("invalid group role or exceeds pinned maximum")
			}
			mapped[i].Role = role
			count++
		}
	}
	if count != len(p.Roles) {
		return nil, errors.New("unknown SCIM group")
	}
	return mapped, nil
}

func (s *Store) current() Policy {
	if p := s.policy.Load(); p != nil {
		return *p
	}
	return Defaults()
}
func (s *Server) Policy() Policy { return s.store.current() }

func (s *Store) initialize(ctx context.Context, defaults Policy) error {
	if _, err := defaults.targets(s.targets); err != nil {
		return err
	}
	s.defaults = defaults
	return s.update(ctx, nil, "", nil, true)
}

var errConflict = errors.New("settings have changed")
var errDenied = errors.New("administrator access required")

type Actor struct {
	Local        bool
	ID           int64
	UID, Subject string
}

func (a Actor) allowed(doc *snapshot, targets []Target) bool {
	if a.Local {
		return true
	}
	ref, ok := doc.Native.Users[a.Subject]
	if !ok || ref.ID != a.ID || ref.UID == "" || ref.UID != a.UID {
		return false
	}
	p := doc.project(targets)
	return p.Users[a.Subject].Active && p.Users[a.Subject].Role == "Admin"
}

func revision(p Policy, override bool) string {
	b, _ := json.Marshal([]any{p, override})
	return fmt.Sprintf(`"%x"`, sha256.Sum256(b))
}

// Share the SCIM transaction with native role updates and session revocation.
// A failed projection must leave the previous policy and bindings in effect.
func (s *Store) update(ctx context.Context, actor *Actor, etag string, override *Policy, boot bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var next Policy
	err := s.database.InTransaction(ctx, func(ctx context.Context) error {
		doc, err := s.load(ctx)
		if err != nil {
			return err
		}
		prior := Defaults()
		if doc.Applied != nil {
			prior = *doc.Applied
		}
		oldTargets, err := prior.targets(s.targets)
		if err != nil {
			return err
		}
		if !boot {
			if actor == nil || !actor.allowed(doc, oldTargets) {
				return errDenied
			}
			if etag != "" && etag != revision(prior, doc.Override != nil) {
				return errConflict
			}
			doc.Override = override
		}
		next = s.defaults
		if doc.Override != nil {
			next = *doc.Override
		}
		newTargets, err := next.targets(s.targets)
		if err != nil {
			return err
		}
		if boot && revision(prior, false) == revision(next, false) {
			return nil
		}
		if err = s.apply(ctx, doc.project(oldTargets), doc.project(newTargets), &doc.Native); err != nil {
			return err
		}
		doc.Applied = &next
		return s.save(ctx, doc)
	})
	if err == nil {
		s.policy.Store(&next)
	}
	return err
}

type groupInfo struct {
	Name      string `json:"name"`
	Maximum   string `json:"maximum"`
	Effective string `json:"effective"`
	Members   int    `json:"members"`
	Active    int    `json:"active"`
}

func (s *Server) inspect(ctx context.Context, actor Actor) (map[string]any, error) {
	st := s.store
	st.mu.Lock()
	defer st.mu.Unlock()
	doc, err := st.load(ctx)
	if err != nil {
		return nil, err
	}
	p := st.current()
	targets, err := p.targets(st.targets)
	if err != nil {
		return nil, err
	}
	if !actor.allowed(doc, targets) {
		return nil, errDenied
	}
	groups := []groupInfo{}
	projection := doc.project(targets)
	for i, t := range targets {
		d := doc.Directories[t.GroupID]
		g := groupInfo{Name: t.GroupName, Maximum: st.targets[i].Role, Effective: t.Role, Active: len(projection.Teams[t.GroupID].Members)}
		for id, u := range d.Users {
			if u.Data["active"] == true && d.Group != nil && contains(d.Group.Data["members"], id) {
				g.Members++
			}
		}
		groups = append(groups, g)
	}
	return map[string]any{
		"settings": p, "defaults": st.defaults, "overridden": doc.Override != nil, "revision": revision(p, doc.Override != nil),
		"issuer": s.sp.IDPMetadata.EntityID, "metadata": s.sp.EntityID, "acs": s.sp.AcsURL.String(), "logout": s.sp.SloURL.String(),
		"certificate_expires": s.sp.Certificate.NotAfter.UTC().Format(time.RFC3339), "groups": groups,
		"scim": st.targets[0].BaseURL, "soap": strings.TrimSuffix(st.targets[0].BaseURL, "/scim/v2") + "/login/saml/soap",
	}, nil
}

func decodePolicy(r io.Reader) (Policy, error) {
	var p Policy
	var raw map[string]json.RawMessage
	b, err := io.ReadAll(r)
	if err != nil || json.Unmarshal(b, &raw) != nil || len(raw) != 6 {
		return p, errors.New("expected a complete policy")
	}
	for _, key := range []string{"scim_bulk_max_operations", "saml_enabled", "auto_login", "display_name", "request_timeout_seconds", "scim_group_roles"} {
		if v := raw[key]; len(v) == 0 || string(v) == "null" {
			return p, errors.New("missing or null field")
		}
	}
	err = json.Unmarshal(b, &p)
	return p, err
}

func (s *Server) Manage(w http.ResponseWriter, r *http.Request, actor Actor) {
	w.Header().Set("Cache-Control", "no-store")
	result, err := s.inspect(r.Context(), actor)
	if err != nil {
		http.Error(w, "Federation settings unavailable", 403)
		return
	}
	if r.Method == http.MethodGet {
		w.Header().Set("ETag", result["revision"].(string))
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/status") {
			_ = json.NewEncoder(w).Encode(result)
		} else {
			_ = json.NewEncoder(w).Encode(result["settings"])
		}
		return
	}
	if r.Method != http.MethodPut && r.Method != http.MethodDelete {
		w.WriteHeader(405)
		return
	}
	if r.Header.Get("X-Grafana-Federation") != "1" || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "https://"+s.sp.AcsURL.Host) {
		http.Error(w, "Invalid origin or missing management header", 403)
		return
	}
	var change *Policy
	if r.Method == http.MethodPut {
		if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
			w.WriteHeader(415)
			return
		}
		p, e := decodePolicy(http.MaxBytesReader(w, r.Body, 16384))
		if e != nil {
			http.Error(w, "Expected a complete JSON settings object", 400)
			return
		}
		if _, e = p.targets(s.store.targets); e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		change = &p
	}
	if err = s.store.update(r.Context(), &actor, r.Header.Get("If-Match"), change, false); err != nil {
		switch err {
		case errConflict:
			http.Error(w, "Reload before editing", 412)
		case errDenied:
			w.WriteHeader(403)
		default:
			http.Error(w, "Could not apply federation settings", 500)
		}
		return
	}
	if change == nil {
		w.WriteHeader(204)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(change)
}
func (s *Server) Allowed(ctx context.Context, a Actor) bool {
	_, err := s.inspect(ctx, a)
	return err == nil
}
