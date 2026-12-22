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
The highest enabled group role takes precedence over lower grants. A
group rename updates its team.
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

## Administration

The image must include this fork's conf/defaults.ini. In grafana.ini use

```ini
[auth.federation]
config_file = /etc/federation/config.json
saml_enabled = true
auto_login = true
display_name = Keycloak
request_timeout_seconds = 300
scim_group_roles = {}
scim_bulk_max_operations = 100
```

The same keys work with the GF_AUTH_FEDERATION_ environment prefix.
OSS_FEDERATION_CONFIG is the fallback for config_file. Mount the secret
separately. Never put credentials in a policy or Terraform variable for that
policy. The file pins the IdP, SP key pair, service URLs, group identifiers,
maximum roles and SCIM tokens. Changing the pins requires a coordinated
deployment. The management API cannot change them.

Open Administration → General → SAML and SCIM or /admin/federation.
The original local administrator and provisioned administrators with a
linked SAML session can change policy. Lowering the last administrator
grant may require local recovery. Only new sign-ins are gated by saml_enabled.
Disabling automatic login leaves the manual sign-in button available.
Request timeouts must be 60–600 seconds. Single logout remains available.

SCIM keeps processing deprovisioning. Map a pinned group name to Disabled,
Viewer, Editor or Admin at or below its maximum. Omitted groups receive
their pinned maximum. A disabled grant removes access through that group.
The highest remaining role wins. Role changes revoke affected sessions.
The native API and UI share one complete override in the Grafana database.
A saved override survives restarts and takes precedence over the INI file.
Restoring defaults can also restore access, so review the group limits.

| Request | Behavior |
|---|---|
| GET /api/admin/federation | Effective six-field JSON policy and ETag |
| GET /api/admin/federation/status | Policy, file defaults, endpoints, certificate expiry, group counts and limits |
| PUT /api/admin/federation | Replace the entire policy with validated JSON |
| DELETE /api/admin/federation | Remove the override and reapply file defaults |

Send X-Grafana-Federation with value 1 on writes and Content-Type
application/json on PUT. To protect concurrent edits send the ETag from
GET as If-Match. A stale edit returns HTTP 412. The browser does this
automatically. Use one writer for automated updates. The [Terraform module](../../../terraform/federation)
uses the same policy endpoint. Neither API returns credentials.

## SCIM bulk provisioning

POST a SCIM 2.0 BulkRequest to /scim/v2/Bulk on the private SCIM listener.
Read ServiceProviderConfig.bulk first. The default is 100 operations per
request with a 512 KiB payload ceiling. Set scim_bulk_max_operations between
0 and 100 in the same policy. Zero disables bulk processing while retaining
the individual endpoints. Each batch uses exactly one target token.

POST creates a user or the pinned group. Include a unique bulkId per POST
and a canonical externalId UUID in each new resource. PUT, PATCH and DELETE
address one existing resource. Direct group members may use bulkId references
to users created in the batch, including forward references. Nested groups
and SCIM resource versions are unsupported. Never place real credentials
in request examples or logs.

Each operation commits independently with the same role and revocation
checks as a single write. The response lists attempted operations in input
order. Check each status even on HTTP 200. Unspecified or zero failOnErrors
continues after a failure. A positive threshold stops further processing
when reached. Reconcile partial progress before retrying. Malformed batch
envelopes, duplicate POST identifiers and over-limit batches fail before
any write.
