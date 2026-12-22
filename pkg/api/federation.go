package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"strings"

	"github.com/grafana/grafana/pkg/apimachinery/identity"
	"github.com/grafana/grafana/pkg/infra/network"
	"github.com/grafana/grafana/pkg/services/accesscontrol"
	"github.com/grafana/grafana/pkg/services/auth"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/federation"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/org"
	pref "github.com/grafana/grafana/pkg/services/preference"
	"github.com/grafana/grafana/pkg/services/team"
	"github.com/grafana/grafana/pkg/services/user"
)

var errMismatch = errors.New("federation binding mismatch")

// Bind only accounts created by this directory. A matching login or email is
// never sufficient to adopt a local administrator, user or service account.
func (hs *HTTPServer) boundUser(ctx context.Context, ref federation.Ref) (*user.User, error) {
	u, e := hs.userService.GetByID(ctx, &user.GetUserByIDQuery{ID: ref.ID})
	if e != nil {
		return nil, e
	}
	if ref.ID <= 1 || ref.UID == "" || u.UID != ref.UID || u.IsAdmin || u.IsServiceAccount {
		return nil, errMismatch
	}
	return u, nil
}
func (hs *HTTPServer) federatedLogin(w http.ResponseWriter, r *http.Request, ref federation.Ref, p federation.Profile, session federation.Session) error {
	ctx := identity.WithServiceIdentityContext(r.Context(), 1)
	u, e := hs.boundUser(ctx, ref)
	if e != nil || u.IsDisabled || !strings.EqualFold(u.Login, p.Login) || u.OrgID != 1 {
		return errMismatch
	}
	orgs, e := hs.orgService.GetUserOrgList(ctx, &org.GetUserOrgListQuery{UserID: u.ID})
	if e != nil || len(orgs) != 1 || orgs[0].OrgID != 1 || string(orgs[0].Role) != p.Role {
		return errMismatch
	}
	info, e := hs.authInfoService.GetAuthInfo(ctx, &login.GetAuthInfoQuery{UserId: u.ID, AuthModule: login.SAMLAuthModule})
	if e != nil || info == nil || info.UserId != u.ID || info.AuthModule != login.SAMLAuthModule {
		return errMismatch
	}
	external := &auth.ExternalSession{UserID: u.ID, UserAuthID: info.Id, AuthModule: login.SAMLAuthModule, NameID: session.Name, SessionID: session.Index}
	ip, _ := network.GetIPFromAddress(r.RemoteAddr)
	token, e := hs.AuthTokenService.CreateToken(ctx, &auth.CreateTokenCommand{User: u, ExternalSession: external, ClientIP: ip, UserAgent: r.UserAgent()})
	if e != nil {
		return e
	}
	authn.WriteSessionCookie(w, hs.Cfg, token)
	return nil
}

func (hs *HTTPServer) applyDirectory(ctx context.Context, old, next federation.Projection, b *federation.Bindings) (err error) {
	defer func() {
		if err != nil {
			hs.log.Warn("SCIM projection failed", "type", fmt.Sprintf("%T", err))
		}
	}()
	ctx = identity.WithServiceIdentityContext(ctx, 1)
	for id, p := range next.Users {
		ref, ok := b.Users[id]
		previous := old.Users[id]
		if ok && previous == p {
			continue
		}
		if !ok {
			u, e := hs.userService.Create(ctx, &user.CreateUserCommand{Email: p.Email, Login: p.Login, Name: p.Name, OrgID: 1, DefaultOrgRole: p.Role, IsDisabled: !p.Active})
			if e != nil {
				return e
			}
			if u.ID <= 1 || u.OrgID != 1 || u.IsAdmin || u.UID == "" {
				return errMismatch
			}
			b.Users[id] = federation.Ref{ID: u.ID, UID: u.UID}
			if e = hs.authInfoService.SetAuthInfo(ctx, &login.SetAuthInfoCommand{UserId: u.ID, UserUID: u.UID, AuthModule: login.SAMLAuthModule, AuthId: id, ExternalUID: id}); e != nil {
				return e
			}
			continue
		}
		u, e := hs.boundUser(ctx, ref)
		if e != nil {
			return e
		}
		disabled := !p.Active
		if e = hs.userService.Update(ctx, &user.UpdateUserCommand{UserID: u.ID, UID: u.UID, Login: p.Login, Name: p.Name, Email: p.Email, IsDisabled: &disabled}); e != nil {
			return e
		}
		if previous.Role != p.Role {
			if e = hs.orgService.UpdateOrgUser(ctx, &org.UpdateOrgUserCommand{UserID: u.ID, OrgID: 1, Role: org.RoleType(p.Role)}); e != nil {
				return e
			}
		}
		if previous.Active && (disabled || previous.Role != p.Role) {
			if e = hs.AuthTokenService.RevokeAllUserTokens(ctx, u.ID); e != nil {
				return e
			}
		}
	}
	for gid, g := range next.Teams {
		ref, ok := b.Teams[gid]
		before := old.Teams[gid]
		if !ok {
			t, e := hs.TeamService.CreateTeam(ctx, &team.CreateTeamCommand{OrgID: 1, Name: g.Name, ExternalUID: gid, IsProvisioned: true})
			if e != nil {
				return e
			}
			if t.ID == 0 || t.UID == "" {
				return errMismatch
			}
			ref = federation.Ref{ID: t.ID, UID: t.UID}
			b.Teams[gid] = ref
		} else {
			t, e := hs.TeamService.GetTeamByID(ctx, &team.GetTeamByIDQuery{ID: ref.ID, OrgID: 1})
			if e != nil {
				return e
			}
			if t.UID != ref.UID {
				return errMismatch
			}
			if t.Name != g.Name {
				if e = hs.TeamService.UpdateTeam(ctx, &team.UpdateTeamCommand{ID: t.ID, OrgID: 1, Name: g.Name, ExternalUID: gid}); e != nil {
					return e
				}
			}
		}
		ids := maps.Clone(g.Members)
		maps.Copy(ids, before.Members)
		for id := range ids {
			if g.Members[id] == before.Members[id] {
				continue
			}
			member := b.Users[id]
			if _, e := hs.boundUser(ctx, member); e != nil {
				return e
			}
			permission := ""
			if g.Members[id] {
				permission = team.PermissionTypeMember.String()
			}
			if _, e := hs.teamPermissionsService.SetUserPermission(ctx, 1, accesscontrol.User{ID: member.ID}, strconv.FormatInt(ref.ID, 10), permission); e != nil {
				return e
			}
		}
	}
	for gid, ref := range b.Teams {
		if _, ok := next.Teams[gid]; ok {
			continue
		}
		t, e := hs.TeamService.GetTeamByID(ctx, &team.GetTeamByIDQuery{ID: ref.ID, OrgID: 1})
		if e != nil {
			return e
		}
		if t.UID != ref.UID {
			return errMismatch
		}
		if e = hs.TeamService.DeleteTeam(ctx, &team.DeleteTeamCommand{ID: ref.ID, OrgID: 1}); e != nil {
			return e
		}
		delete(b.Teams, gid)
	}
	for id, ref := range b.Users {
		if _, ok := next.Users[id]; ok {
			continue
		}
		if _, e := hs.boundUser(ctx, ref); e != nil {
			return e
		}
		if e := hs.AuthTokenService.RevokeAllUserTokens(ctx, ref.ID); e != nil {
			return e
		}
		if e := hs.userService.Delete(ctx, &user.DeleteUserCommand{UserID: ref.ID}); e != nil {
			return e
		}
		// Match AdminDeleteUser, serially on the shared transaction.
		if e := hs.starService.DeleteByUser(ctx, ref.ID); e != nil {
			return e
		}
		if e := hs.orgService.DeleteUserFromAll(ctx, ref.ID); e != nil {
			return e
		}
		if e := hs.preferenceService.Delete(ctx, &pref.DeleteCommand{UserID: ref.ID}); e != nil {
			return e
		}
		if e := hs.TeamService.RemoveUsersMemberships(ctx, ref.ID); e != nil {
			return e
		}
		if e := hs.authInfoService.DeleteUserAuthInfo(ctx, ref.ID); e != nil {
			return e
		}
		if e := hs.QuotaService.DeleteQuotaForUser(ctx, ref.ID); e != nil {
			return e
		}
		if e := hs.accesscontrolService.DeleteUserPermissions(ctx, accesscontrol.GlobalOrgID, ref.ID); e != nil {
			return e
		}
		delete(b.Users, id)
	}
	return nil
}

// Revoke each local token linked to this one SAML session. Rotation preserves
// ExternalSessionId. Other devices and non-SAML logins stay signed in.
func (hs *HTTPServer) revokeFederatedSession(ctx context.Context, session federation.Session) error {
	ctx = identity.WithServiceIdentityContext(ctx, 1)
	if session.Index == "" || session.Name == "" {
		return errMismatch
	}
	matches, err := hs.AuthTokenService.FindExternalSessions(ctx, &auth.ListExternalSessionQuery{NameID: session.Name, SessionID: session.Index})
	if err != nil {
		return err
	}
	for _, m := range matches {
		if m.AuthModule != login.SAMLAuthModule || m.NameID != session.Name || m.SessionID != session.Index || m.UserID <= 1 {
			continue
		}
		token, err := hs.AuthTokenService.GetTokenByExternalSessionID(ctx, m.ID)
		if errors.Is(err, auth.ErrUserTokenNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if token.UserId != m.UserID || token.ExternalSessionId != m.ID {
			return errMismatch
		}
		if err = hs.AuthTokenService.RevokeToken(ctx, token, false); err != nil && !errors.Is(err, auth.ErrUserTokenNotFound) {
			return err
		}
	}
	return nil
}

func (hs *HTTPServer) federatedSession(ctx context.Context, token *auth.UserToken) (*federation.Session, error) {
	if hs.federation == nil || token == nil || token.ExternalSessionId == 0 {
		return nil, nil
	}
	external, err := hs.AuthTokenService.GetExternalSession(ctx, token.ExternalSessionId)
	if err != nil {
		return nil, err
	}
	if external.UserID != token.UserId || external.ID != token.ExternalSessionId {
		return nil, errMismatch
	}
	if external.AuthModule != login.SAMLAuthModule {
		return nil, nil
	}
	return &federation.Session{Name: external.NameID, Index: external.SessionID}, nil
}
