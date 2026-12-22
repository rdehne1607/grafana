package api

import (
	"embed"
	"net/http"
	"strings"

	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/federation"
	"github.com/grafana/grafana/pkg/services/login"
)

//go:embed federationui/*
var federationUI embed.FS

func (hs *HTTPServer) manageFederation(c *contextmodel.ReqContext) {
	w, r := c.Resp, c.Req
	if hs.federation == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	actor := federation.Actor{ID: c.UserID, UID: c.UserUID, Subject: c.GetAuthID(), Local: c.IsGrafanaAdmin && c.UserID == 1}
	if !c.IsRealUser() || (!actor.Local && (c.OrgID != 1 || c.OrgRole != "Admin" || c.UserToken == nil || c.UserToken.ExternalSessionId == 0 || c.GetAuthenticatedBy() != login.SAMLAuthModule)) {
		http.Error(w, "Federation administrator access required", 403)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		hs.federation.Manage(w, r, actor)
		if r.Method != "GET" {
			hs.log.Info("Federation policy request", "userId", c.UserID, "method", r.Method, "status", w.Status())
		}
		return
	}
	if !hs.federation.Allowed(r.Context(), actor) {
		http.Error(w, "Provisioned administration required", 403)
		return
	}
	file, mime := "index.html", "text/html"
	switch r.URL.Path {
	case "/admin/federation/app.js":
		file, mime = "app.js", "text/javascript"
	case "/admin/federation/app.css":
		file, mime = "app.css", "text/css"
	}
	body, err := federationUI.ReadFile("federationui/" + file)
	if err != nil {
		w.WriteHeader(500)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("Content-Type", mime+"; charset=utf-8")
	_, _ = w.Write(body)
}
