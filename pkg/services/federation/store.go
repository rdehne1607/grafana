// Package federation supplies an optional SCIM directory and SAML service provider
// for a single Grafana organization. Group grants are pinned to IdP UUIDs.
package federation

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

type Target struct {
	GroupID, GroupName, Role, Token, BaseURL string
	Path                                     string `json:"-"`
}
type Config struct {
	Origin, Issuer, Metadata, Certificate, PrivateKey string
	Targets                                           []Target
}
type Profile struct {
	Login, Name, Email, Role string
	Active                   bool
}
type Team struct {
	Name    string
	Members map[string]bool
}
type Projection struct {
	Users map[string]Profile
	Teams map[string]Team
}
type Ref struct {
	ID  int64
	UID string
}
type Bindings struct {
	Users, Teams map[string]Ref
}
type snapshot struct {
	Applied, Override *Policy
	Directories       map[string]*state
	Native            Bindings
}
type Apply func(context.Context, Projection, Projection, *Bindings) error
type Database interface {
	InTransaction(context.Context, func(context.Context) error) error
}
type KV interface {
	Get(context.Context, int64, string, string) (string, bool, error)
	Set(context.Context, int64, string, string, string) error
}
type Store struct {
	defaults Policy
	policy   atomic.Pointer[Policy]
	database Database
	kv       KV
	targets  []Target
	apply    Apply
	mu       sync.Mutex
}

func validName(v any) bool {
	s, _ := v.(string)
	return s != "" && strings.TrimSpace(s) == s && len(s) <= 190 && strings.IndexFunc(s, unicode.IsControl) < 0
}
func str(a any) string { v, _ := a.(string); return strings.TrimSpace(v) }
func profile(e *entry) Profile {
	p := Profile{Login: str(e.Data["userName"]), Name: str(e.Data["displayName"]), Role: "Viewer"}
	if p.Name == "" {
		n, _ := e.Data["name"].(map[string]any)
		p.Name = strings.TrimSpace(str(n["givenName"]) + " " + str(n["familyName"]))
	}
	if p.Name == "" {
		p.Name = p.Login
	}
	list, _ := e.Data["emails"].([]any)
	for _, item := range list {
		m, _ := item.(map[string]any)
		if x := str(m["value"]); x != "" && (p.Email == "" || m["primary"] == true) {
			p.Email = x
		}
	}
	if p.Email == "" {
		p.Email = p.Login
	}
	return p
}
func (s *snapshot) project(targets []Target) Projection {
	p := Projection{map[string]Profile{}, map[string]Team{}}
	for _, t := range targets {
		d := s.Directories[t.GroupID]
		if d == nil {
			continue
		}
		g := d.Group
		team := Team{Members: map[string]bool{}}
		if g != nil {
			team.Name = str(g.Data["displayName"])
			p.Teams[t.GroupID] = team
		}
		for id, u := range d.Users {
			active := t.Role != "Disabled" && u.Data["active"] == true && g != nil && contains(g.Data["members"], id)
			if active {
				team.Members[id] = true
			}
			old, exists := p.Users[id]
			if exists && (!active || old.Active && rank(old.Role) >= rank(t.Role)) {
				continue
			}
			user := profile(u)
			user.Active = active
			if active {
				user.Role = t.Role
			}
			p.Users[id] = user
		}
	}
	return p
}
func (s *Store) load(ctx context.Context) (*snapshot, error) {
	data, found, err := s.kv.Get(ctx, 1, "oss-federation", "directory")
	if err != nil {
		return nil, err
	}
	doc := snapshot{Directories: map[string]*state{}, Native: Bindings{map[string]Ref{}, map[string]Ref{}}}
	if found {
		if err = json.Unmarshal([]byte(data), &doc); err != nil {
			return nil, err
		}
		if doc.Directories == nil || doc.Native.Users == nil || doc.Native.Teams == nil {
			return nil, errors.New("invalid federation state")
		}
	}
	allowed := map[string]bool{}
	for _, t := range s.targets {
		allowed[t.GroupID] = true
		if doc.Directories[t.GroupID] == nil {
			doc.Directories[t.GroupID] = &state{Users: map[string]*entry{}}
		}
	}
	for id := range doc.Directories {
		if !allowed[id] {
			return nil, errors.New("deprovision old federation target before removing it")
		}
	}
	return &doc, nil
}
func (s *Store) transaction(t Target) func(context.Context, bool, func(*state) error) error {
	return func(ctx context.Context, write bool, fn func(*state) error) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		return s.database.InTransaction(ctx, func(ctx context.Context) error {
			doc, err := s.load(ctx)
			if err != nil {
				return err
			}
			targets, err := s.current().targets(s.targets)
			if err != nil {
				return err
			}
			before := doc.project(targets)
			if err = fn(doc.Directories[t.GroupID]); err != nil || !write {
				return err
			}
			if err = s.apply(ctx, before, doc.project(targets), &doc.Native); err != nil {
				return err
			}
			return s.save(ctx, doc)
		})
	}
}

func (s *Store) save(ctx context.Context, doc *snapshot) error {
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if len(data) > 4<<20 {
		return errors.New("directory size limit")
	}
	return s.kv.Set(ctx, 1, "oss-federation", "directory", string(data))
}

// Serialize session creation with offboarding. The SAML assertion must independently
// confirm the exact role-bearing group. A partial sync must never elevate a viewer.
func (s *Store) authorize(ctx context.Context, id string, groups []string, login func(Ref, Profile) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, err := s.load(ctx)
	if err != nil {
		return err
	}
	policy := s.current()
	if !policy.Enabled {
		return errors.New("SAML sign-in is disabled")
	}
	targets, err := policy.targets(s.targets)
	if err != nil {
		return err
	}
	p := doc.project(targets)
	u := p.Users[id]
	ref := doc.Native.Users[id]
	for _, t := range targets {
		if u.Active && ref.ID > 0 && t.Role == u.Role && p.Teams[t.GroupID].Members[id] && slices.Contains(groups, "/"+t.GroupName) {
			return login(ref, u)
		}
	}
	return errors.New("no active directory grant")
}
func (s *Store) scimHandler() (http.Handler, error) {
	routes := map[string]http.Handler{}
	ids := map[string]bool{}
	for _, t := range s.targets {
		if !validID(t.GroupID) || ids[t.GroupID] || !validName(t.GroupName) || !slices.Contains([]string{"Admin", "Viewer", "Editor"}, t.Role) || len(t.Token) < 40 || routes[t.Token] != nil || !strings.HasSuffix(t.BaseURL, "/scim/v2") {
			return nil, errors.New("invalid SCIM target")
		}
		ids[t.GroupID] = true
		t.Path = "/scim/v2"
		d := directory{groupID: t.GroupID, groupName: t.GroupName, transaction: s.transaction(t)}
		h, err := d.handler(t, s.current)
		if err != nil {
			return nil, err
		}
		routes[t.Token] = h
	}
	if len(routes) == 0 {
		return nil, errors.New("no SCIM targets")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for token, h := range routes {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) == 1 {
				h.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
	}), nil
}
