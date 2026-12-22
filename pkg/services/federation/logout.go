package federation

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/crewjam/saml"
)

const logoutCookie = "__Host-grafana-slo"

// Scope revocation to the exact Keycloak session, including repeated logins
// in the same browser. Never fall back to a username-wide logout.
type Session struct{ Name, Index string }
type Revoke func(context.Context, Session) error

type replayCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (c *replayCache) Consume(id string, expiry time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.seen == nil {
		c.seen = make(map[string]time.Time)
	}
	for k, end := range c.seen {
		if !now.Before(end) {
			delete(c.seen, k)
		}
	}
	if _, ok := c.seen[id]; ok || len(c.seen) >= 8192 {
		return saml.ErrAssertionReplayed
	}
	c.seen[id] = expiry
	return nil
}

// Keep the signed SOAP binding on the same restricted listener as SCIM.
// The web listener only handles a response to a browser-initiated logout.
func internal(sp *saml.ServiceProvider, base string, scim http.Handler, revoke Revoke) (http.Handler, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Path != "/scim/v2" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid private service URL")
	}
	u.Path = "/login/saml/soap"
	soap := *sp
	soap.SloURL = *u
	soap.LogoutBindings = []string{saml.SOAPBinding}
	mux := http.NewServeMux()
	mux.Handle("/", scim)
	mux.HandleFunc("POST "+u.Path, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		req, err := soap.ValidateSOAPLogoutRequest(r)
		if err != nil || req.NameID == nil || req.NameID.Value == "" || req.Destination != u.String() || len(req.AllSessionIndexes()) == 0 {
			_ = saml.WriteSOAPFault(w, "Invalid logout request")
			return
		}
		for _, idx := range req.AllSessionIndexes() {
			if idx.Value == "" {
				_ = saml.WriteSOAPFault(w, "Invalid session index")
				return
			}
		}
		status := saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}
		for _, idx := range req.AllSessionIndexes() {
			if revoke(r.Context(), Session{Name: req.NameID.Value, Index: idx.Value}) != nil {
				status.StatusCode.Value = saml.StatusResponder
				break
			}
		}
		resp, err := soap.MakeSOAPLogoutResponse(req.ID, status)
		if err != nil {
			_ = saml.WriteSOAPFault(w, "Cannot sign response")
			return
		}
		_ = saml.WriteSOAPLogoutResponse(w, resp)
	})
	return mux, nil
}

func (s *Server) Logout(w http.ResponseWriter, r *http.Request, session Session) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if session.Name == "" || session.Index == "" {
		http.Error(w, "Keycloak session unavailable. Sign out at Keycloak.", 502)
		return
	}
	state, secret := random(), random()
	var id string
	target, err := s.sp.MakeRedirectLogoutRequest(session.Name, state, saml.WithSessionIndex(session.Index), func(req *saml.LogoutRequest) {
		id = req.ID
		req.NameID = &saml.NameID{Value: session.Name, Format: string(saml.UnspecifiedNameIDFormat)}
	})
	if err != nil || id == "" || !s.remember("logout:"+state, request{id, secret, "", time.Now().Add(5 * time.Minute)}) {
		http.Error(w, "Unable to start single logout. Sign out at Keycloak.", 503)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: logoutCookie, Value: secret, Path: "/", MaxAge: 300, Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode})
	http.Redirect(w, r, target.String(), 303)
}

func (s *Server) finishLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	cookie, err := r.Cookie(logoutCookie)
	if err != nil || (r.Method == "POST" && r.URL.RawQuery != "") || r.ParseForm() != nil || len(r.Form["RelayState"]) != 1 || len(r.Form["SAMLResponse"]) != 1 || r.Form.Has("SAMLRequest") || r.Form.Has("SAMLart") {
		http.Error(w, "Unexpected logout response", 400)
		return
	}
	state, ok := s.consume("logout:"+r.Form.Get("RelayState"), cookie.Value)
	if !ok {
		http.Error(w, "Expired or invalid logout request", 400)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: logoutCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode})
	resp, err := s.sp.ParseLogoutResponse(r, []string{state.ID})
	if err != nil || resp.Status.StatusCode.StatusCode != nil {
		http.Error(w, "Grafana signed out. Could not confirm complete Keycloak logout.", 403)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	_, _ = w.Write([]byte(`<!doctype html><html lang="en"><title>Signed out</title><h1>Signed out of Grafana and Keycloak</h1><a href="/login">Sign in again</a></html>`))
}
