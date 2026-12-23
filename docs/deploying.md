# Deploying

The deploy workflow (`.github/workflows/deploy.yml`) does nothing until the repository variable
`DEPLOY_ENABLED` is `true`. Once it is on, a pull request is planned against the tenant, and a
merge to `main` is planned and applied after the `production` environment's reviewers approve it.
It signs in with OIDC, so no secret is stored, through
[libre-devops/terraform-azure](https://github.com/libre-devops/terraform-azure).

## 1. Two identities

Plans run on pull request branches, which anyone who can push a branch controls, so they get an
identity that can only read. Applies get one that can write, and only the `production`
environment can use it.

| | Plans | Applies |
| - | ----- | ------- |
| Federated credential subject | `repo:<owner>/xdr-detections:pull_request` | `repo:<owner>/xdr-detections:environment:production` |
| Microsoft Graph application permissions | `CustomDetection.Read.All` | `CustomDetection.ReadWrite.All`, and `ThreatHunting.Read.All` for the in-tenant query check |
| On the state container | Storage Blob Data Contributor (a plan locks the state) | Storage Blob Data Contributor |
| On the state's storage account | A custom role with `Microsoft.Storage/storageAccounts/read` and `Microsoft.Storage/storageAccounts/write`, to open its firewall to the runner and close it | The same |

Grant admin consent for the Graph permissions. Without `ThreatHunting.Read.All`, change the
default of `remote_query_validation` in `terraform/variables.tf` to `false`.

Storage Account Contributor also opens the firewall, but it can read the account's keys, and with
them every state in the account.

Two identities also keep plans from using up the applies' calls. Graph allows each application 300
lists and 1,500 reads of detection rules an hour, then refuses them (429) until the hour is up. A
plan reads each rule once, and creating or deleting a rule reads it about four times, so with 73
rules a plan takes 73 reads and a first apply about 300. Deploy
[about 20 rules at a time](../README.md#deploy-about-20-rules-at-a-time) to stay well inside it.

## 2. The state

A storage account and a blob container for Terraform's state. The workflow opens the account's
firewall to the runner for the run and closes it after. The state is stored as
`xdr-detections.terraform.tfstate`, in the Terraform workspace `prod` unless the repository
variable `TERRAFORM_WORKSPACE` names another.

## 3. The production environment

In the repository's settings, create the environment `production` with:

- **required reviewers**: who approves each apply;
- **deployment branches**: `main` only, so no other branch can use the applying identity;
- the environment variable `AZURE_CLIENT_ID`: the applying identity's client id.

## 4. The repository variables

| Variable | Value |
| -------- | ----- |
| `AZURE_CLIENT_ID` | the planning identity's client id (the environment's own overrides it for applies) |
| `AZURE_TENANT_ID` | the tenant's id |
| `AZURE_SUBSCRIPTION_ID` | the subscription holding the state's storage account |
| `TFSTATE_RESOURCE_GROUP` | the storage account's resource group |
| `TFSTATE_STORAGE_ACCOUNT` | the storage account |
| `TFSTATE_BLOB_CONTAINER` | the container |
| `DEPLOY_ENABLED` | `true`, last of all |

Protect `main` so that a pull request needs the CI checks and a code owner's review to merge.

## Rules to set for your tenant

Most rules run as they are. These hold something only you know, and say so in their opening
comment. Set each before `DEPLOY_ENABLED` is `true`:

| Rule | What to set |
| ---- | ----------- |
| [entra-break-glass-sign-in](../rules/identity/entra-break-glass-sign-in.yaml) | The `emergency` list in its query: your emergency access accounts, in lower case. It holds two placeholders, so the rule alerts on nothing until you change them |
| [entra-hacking-tool-user-agent](../rules/identity/entra-hacking-tool-user-agent.yaml) | The `expected` list in its query: the IDs of the applications whose scripted sign-ins you accept. It holds the Azure CLI's |
| [entra-unmanaged-device-to-azure-management](../rules/identity/entra-unmanaged-device-to-azure-management.yaml) | Its `status`: `disabled` until Azure administration requires a managed device, since before then it alerts for every administrator |
| [directory-replication-by-a-non-domain-controller](../rules/identity/directory-replication-by-a-non-domain-controller.yaml) | The `known` list in its query: the short names, in lower case, of your Entra Connect servers, whose password hash sync replicates the directory, and of any domain controller without a Defender for Identity sensor. Until then it alerts for each sync |
| [adfs-dkm-key-read](../rules/identity/adfs-dkm-key-read.yaml) | The `service` list in its query: your AD FS service account's name, in lower case (a gMSA with its `$`). Until then it alerts for every read, the service's own included |

`just measure` counts what each rule would have raised in your tenant over the last 30 days: run
it before the first apply, and tune or disable what is loud.

## Planning from your own machine

To try the rules in a test tenant without the shared state:

```sh
cp terraform/backend_override.tf.example terraform/backend_override.tf
az login --tenant <test tenant>
terraform -chdir=terraform init -reconfigure
terraform -chdir=terraform plan -var id_prefix=test-
```

`backend_override.tf` is ignored by git. Never apply from it to a tenant the deploy workflow
manages: that state would not know the workflow's rules.
