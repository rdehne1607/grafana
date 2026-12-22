/*
Copyright 2026 Headlamp contributors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Adapted for Grafana from rdehne1607/headlamp feature/native-scim.
package federation

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/elimity-com/scim"
	"github.com/elimity-com/scim/optional"
	"github.com/elimity-com/scim/schema"
)

func (d *directory) handler(cfg Target, policy func() Policy) (http.Handler, error) {
	server, err := scim.NewServer(&scim.ServerArgs{
		ServiceProviderConfig: &scim.ServiceProviderConfig{SupportPatch: true, SupportFiltering: true, MaxResults: 500,
			AuthenticationSchemes: []scim.AuthenticationScheme{{Type: scim.AuthenticationTypeOauthBearerToken,
				Name: "Bearer", Description: "Provisioning token", Primary: true}}},
		ResourceTypes: []scim.ResourceType{
			{ID: optional.NewString("User"), Name: "User", Endpoint: "/Users", Schema: schema.CoreUserSchema(), Handler: collection{d, false}},
			{ID: optional.NewString("Group"), Name: "Group", Endpoint: "/Groups", Schema: schema.CoreGroupSchema(), Handler: collection{d, true}},
		},
	}, scim.WithBaseURL(cfg.BaseURL))
	if err != nil {
		return nil, err
	}
	route := http.StripPrefix(cfg.Path, server)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/scim+json")
		if len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+cfg.Token)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:Error"}, "status": "401"})
			return
		}
		if !strings.HasPrefix(r.URL.Path, cfg.Path+"/") {
			http.NotFound(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBytes)
		switch r.URL.Path {
		case cfg.Path + "/Bulk":
			serveBulk(w, r, cfg.BaseURL, server, policy().BulkLimit)
			return
		case cfg.Path + "/ServiceProviderConfig":
			if r.Method == "GET" {
				advertiseBulk(w, r, route, policy().BulkLimit)
				return
			}
		}
		route.ServeHTTP(w, r)
	}), nil
}
