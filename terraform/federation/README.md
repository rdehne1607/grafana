# Grafana OSS federation policy

Use this module with the matching Grafana OSS fork. It manages one complete
policy using the Mastercard REST API provider. It has no Keycloak, SCIM
bearer, certificate or private key inputs. It does not create users.

Review [the example](example/main.tf), copy the module directory, then
run Terraform from its example directory. Set TF_VAR_grafana_url to the
HTTPS origin without a trailing slash. Supply the original Grafana
administrator credential via a private terminal or environment injection.
The root provider authenticates over HTTPS or a loopback-only test listener.

```bash
read -rsp 'Grafana admin password ' TF_VAR_password
export TF_VAR_password
terraform init
terraform validate
terraform plan
terraform apply
unset TF_VAR_password
```

The first apply writes an override even when the values match the INI file.
A later apply will replace UI edits with the declared policy. Destroy
deletes the override and restores the file defaults, which can change access.
To stop tracking the policy without changing Grafana use terraform state rm
module.federation.restapi_object.policy. Protect state, plan and logs.
Use a dedicated provider configuration with the headers in the example.
Do not enable provider debugging or save a plan containing the password.
