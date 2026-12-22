# Native SAML and SCIM for Grafana OSS 13.4.1

This fork adds an opt-in SAML service provider and a SCIM 2.0 listener to the
OSS server. It uses the open-source crewjam SAML library and elimity-com/scim.
The directory and PATCH handlers adapt Apache-2.0 code from the
[Headlamp fork](https://github.com/rdehne1607/headlamp/tree/feature/native-scim/backend/pkg/provisioning).
All normal Grafana routes and the local login work without the configuration file.

## Scope

Use one Grafana replica with the default SQLite database and organization 1.
Keep the original local server administrator. SCIM does not adopt local identities,
grant server administration or create passwords. Each target is an independent
directory for one group UUID. Add targets to configure additional teams.
The active admin grant takes precedence over viewer access. Use only one
non-admin role when combining grants. A group rename updates its team.
A Keycloak group rename also requires updating group filters and the configured
SAML group path. Provisioning new unrelated groups requires explicit configuration.

Set OSS_FEDERATION_CONFIG to a read-only JSON file mounted by the deployment.
Never put this file in the source tree or image. Supply these fields.

* Origin is the public-facing HTTPS origin without a trailing slash. Grafana root_url must equal this origin plus a slash. Enable secure cookies.
* Issuer is the Keycloak realm URL. Metadata is the trusted IdP descriptor XML for that realm. Refresh it before IdP signing key rotation.
* Certificate and PrivateKey hold the service provider PEM certificate and RSA PKCS#1 private key. Use at least 2048 bits. Rotate the SP key and registered certificate together.
* Targets is a list of objects. Each contains GroupID (canonical UUID), GroupName (top-level name), Role (Admin, Editor or Viewer), Token (at least 40 random characters unique to the target) and BaseURL (internal URL ending in /scim/v2).

Use the SP entity ID and metadata at /login/saml/metadata. Keycloak must verify
signed Redirect requests and return a signed encrypted POST to /login/saml/acs.
Send keycloakId from the immutable user ID and groups as full paths. The SP
requires a pending one-time request and matching browser cookie. GET /login
starts sign-in. Use /login?disableAutoLogin=true for local recovery.
Configure the IdP's POST and Redirect logout URLs as /login/saml/slo on
the Grafana origin. Use a signed SOAP backchannel at /login/saml/soap on
the first SCIM target's private origin. Disable front-channel propagation.
Require signatures in both directions and include a NameID and SessionIndex
in each assertion. The Keycloak username NameID uses the unspecified format.
Grafana stores these links using the native encrypted external session
store. A signed logout revokes only tokens matching both fields. Sign out
sessions created by earlier builds before switching over. Local logins
remain independent. Browser transactions expire in five minutes.

Route port 8789 only from the trusted provisioner. Use an isolated private
network or add transport encryption for traffic crossing an untrusted network.
Send a per-group bearer token to /scim/v2. Users and Groups support discovery,
filtering, pagination, POST, GET, PUT, PATCH and DELETE. Use canonical UUIDs as
externalId. Provision users before referencing them from a group. PATCH active
to false to disable a grant without deleting the user. DELETE removes the
Grafana user when the final SCIM profile is deleted. Each write projects team
membership and roles into Grafana. The database also stores directory state and
native IDs in its KV store. Back up the database and credentials together.
The bounded snapshot is designed for small installations, with a 4 MiB
aggregate limit and 500 results per page. Use the IdP to administer memberships.

## Validation

Run `CGO_ENABLED=0 go test -tags oss ./pkg/services/federation` and
`CGO_ENABLED=0 go build -tags oss ./pkg/cmd/grafana` from the repository root.
Use the matching OSS release frontend and set main.version, main.commit,
main.buildBranch and main.buildstamp at link time. No Enterprise modules are needed.
