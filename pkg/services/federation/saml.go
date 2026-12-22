package federation

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
)

const cookie = "__Host-grafana-saml"

type request struct {
	ID, Secret, ReturnTo string
	Expires              time.Time
}
type Server struct {
	store   *Store
	sp      *saml.ServiceProvider
	pending map[string]request
	lock    sync.Mutex
	http    *http.Server
}

func newSP(c Config) (*saml.ServiceProvider, error) {
	origin, e := url.Parse(c.Origin)
	if e != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return nil, errors.New("invalid SAML origin")
	}
	var metadata saml.EntityDescriptor
	if xml.Unmarshal([]byte(c.Metadata), &metadata) != nil || metadata.EntityID != c.Issuer || len(metadata.IDPSSODescriptors) == 0 {
		return nil, errors.New("unexpected SAML issuer")
	}
	cert, _ := pem.Decode([]byte(c.Certificate))
	key, _ := pem.Decode([]byte(c.PrivateKey))
	if cert == nil || key == nil {
		return nil, errors.New("missing SP certificate")
	}
	crt, e := x509.ParseCertificate(cert.Bytes)
	if e != nil {
		return nil, e
	}
	priv, e := x509.ParsePKCS1PrivateKey(key.Bytes)
	if e != nil {
		return nil, e
	}
	if !priv.PublicKey.Equal(crt.PublicKey) || priv.N.BitLen() < 2048 || time.Now().After(crt.NotAfter) {
		return nil, errors.New("invalid SP key pair")
	}
	md := origin.JoinPath("login/saml/metadata")
	sp := &saml.ServiceProvider{Key: priv, Certificate: crt, EntityID: md.String(), MetadataURL: *md, AcsURL: *origin.JoinPath("login/saml/acs"), IDPMetadata: &metadata, SignatureMethod: dsig.RSASHA256SignatureMethod, AuthnNameIDFormat: saml.UnspecifiedNameIDFormat}
	sp.SloURL = *origin.JoinPath("login/saml/slo")
	sp.LogoutBindings = []string{saml.HTTPPostBinding, saml.HTTPRedirectBinding}
	sp.ReplayCache = &replayCache{}
	dest := sp.GetSSOBindingLocation(saml.HTTPRedirectBinding)
	u, e := url.Parse(dest)
	if e != nil || u.Scheme != "https" || sp.GetSLOBindingLocation(saml.HTTPRedirectBinding) != dest || dest != c.Issuer+"/protocol/saml" {
		return nil, errors.New("unexpected Keycloak binding")
	}
	return sp, nil
}
func Start(ctx context.Context, file, root string, db Database, kv KV, apply Apply, revoke Revoke, defaults Policy) (*Server, error) {
	var cfg Config
	raw, e := os.ReadFile(file)
	if e != nil || json.Unmarshal(raw, &cfg) != nil || cfg.Origin+"/" != root {
		return nil, errors.New("invalid federation configuration")
	}
	sp, e := newSP(cfg)
	if e != nil {
		return nil, e
	}
	store := &Store{database: db, kv: kv, targets: cfg.Targets, apply: apply}
	h, e := store.scimHandler()
	if e != nil {
		return nil, e
	}
	if e = store.initialize(ctx, defaults); e != nil {
		return nil, e
	}
	h, e = internal(sp, cfg.Targets[0].BaseURL, h, revoke)
	if e != nil {
		return nil, e
	}
	listener, e := net.Listen("tcp", ":8789")
	if e != nil {
		return nil, e
	}
	svc := &http.Server{Handler: h, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	go func() { _ = svc.Serve(listener) }()
	return &Server{store: store, sp: sp, http: svc, pending: make(map[string]request)}, nil
}
func (s *Server) Close() { _ = s.http.Close() }
func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
func (s *Server) Begin(w http.ResponseWriter, r *http.Request, dest string) {
	policy := s.Policy()
	if !policy.Enabled {
		http.Error(w, "SAML sign-in is disabled", 403)
		return
	}
	req, e := s.sp.MakeAuthenticationRequest(s.sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if e != nil {
		http.Error(w, "SAML unavailable", 503)
		return
	}
	state, secret := random(), random()
	u, e := req.Redirect(state, s.sp)
	if e != nil {
		http.Error(w, "SAML redirect unavailable", 503)
		return
	}
	if !s.remember(state, request{req.ID, secret, dest, time.Now().Add(time.Duration(policy.Timeout) * time.Second)}) {
		http.Error(w, "Try again later", 429)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: secret, Path: "/", MaxAge: policy.Timeout, Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), 302)
}
func (s *Server) remember(state string, req request) bool {
	s.lock.Lock()
	defer s.lock.Unlock()
	now := time.Now()
	for k, x := range s.pending {
		if !now.Before(x.Expires) {
			delete(s.pending, k)
		}
	}
	if len(s.pending) >= 1024 {
		return false
	}
	s.pending[state] = req
	return true
}
func (s *Server) consume(state, secret string) (request, bool) {
	s.lock.Lock()
	defer s.lock.Unlock()
	req, ok := s.pending[state]
	if !ok || !time.Now().Before(req.Expires) || subtle.ConstantTimeCompare([]byte(secret), []byte(req.Secret)) != 1 {
		return request{}, false
	}
	delete(s.pending, state)
	return req, true
}
func subject(a *saml.Assertion, sp *saml.ServiceProvider, reqID string) (string, []string, error) {
	invalid := errors.New("invalid SAML assertion")
	if a == nil || a.ID == "" || a.Issuer.Value != sp.IDPMetadata.EntityID || a.Subject == nil || len(a.Subject.SubjectConfirmations) != 1 || len(a.AuthnStatements) == 0 || a.Conditions == nil || len(a.Conditions.AudienceRestrictions) != 1 || a.Conditions.AudienceRestrictions[0].Audience.Value != sp.EntityID {
		return "", nil, invalid
	}
	b := a.Subject.SubjectConfirmations[0]
	if b.Method != "urn:oasis:names:tc:SAML:2.0:cm:bearer" || b.SubjectConfirmationData == nil || b.SubjectConfirmationData.InResponseTo != reqID || b.SubjectConfirmationData.Recipient != sp.AcsURL.String() || !time.Now().Before(b.SubjectConfirmationData.NotOnOrAfter) || !time.Now().Before(a.Conditions.NotOnOrAfter) {
		return "", nil, invalid
	}
	var ids, groups []string
	for _, stmt := range a.AttributeStatements {
		for _, attr := range stmt.Attributes {
			for _, v := range attr.Values {
				switch attr.Name {
				case "keycloakId":
					ids = append(ids, v.Value)
				case "groups":
					groups = append(groups, v.Value)
				}
			}
		}
	}
	if len(ids) != 1 || !validID(ids[0]) {
		return "", nil, invalid
	}
	return ids[0], groups, nil
}

// Only the browser SP endpoints are served on Grafana's main port. The SCIM
// listener has its own service and ingress policy and is never mounted here.
func (s *Server) Browser(next http.Handler, login func(http.ResponseWriter, *http.Request, Ref, Profile, Session) error) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", next)
	mux.HandleFunc("POST /login/saml/slo", s.finishLogout)
	mux.HandleFunc("GET /login/saml/slo", s.finishLogout)
	mux.HandleFunc("GET /login/saml/metadata", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		_ = xml.NewEncoder(w).Encode(s.sp.Metadata())
	})
	mux.HandleFunc("GET /login/saml", func(w http.ResponseWriter, r *http.Request) { s.Begin(w, r, "/") })
	mux.HandleFunc("POST /login/saml/acs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		c, e := r.Cookie(cookie)
		if e != nil || r.URL.RawQuery != "" || r.ParseForm() != nil || len(r.PostForm["RelayState"]) != 1 || len(r.PostForm["SAMLResponse"]) != 1 || r.Form.Has("SAMLart") {
			http.Error(w, "Invalid login response", 400)
			return
		}
		req, ok := s.consume(r.PostForm.Get("RelayState"), c.Value)
		if !ok {
			http.Error(w, "Start a new login", 400)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: cookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode})
		assertion, e := s.sp.ParseResponse(r, []string{req.ID})
		if e != nil {
			http.Error(w, "SAML validation failed", 403)
			return
		}
		id, groups, e := subject(assertion, s.sp, req.ID)
		if e != nil {
			http.Error(w, "Missing or invalid SAML identity", 403)
			return
		}
		if assertion.Subject.NameID == nil || assertion.Subject.NameID.Value == "" || len(assertion.AuthnStatements) != 1 || assertion.AuthnStatements[0].SessionIndex == "" {
			http.Error(w, "Missing SAML session", 403)
			return
		}
		session := Session{Name: assertion.Subject.NameID.Value, Index: assertion.AuthnStatements[0].SessionIndex}
		e = s.store.authorize(r.Context(), id, groups, func(ref Ref, p Profile) error { return login(w, r, ref, p, session) })
		if e != nil {
			http.Error(w, "Grafana access requires an active provisioned account and a matching Keycloak group.", 403)
			return
		}
		http.Redirect(w, r, req.ReturnTo, 303)
	})
	return mux
}
