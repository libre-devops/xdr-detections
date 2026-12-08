# Signs in from the environment: ARM_CLIENT_ID, ARM_TENANT_ID and ARM_USE_OIDC in the deploy
# workflow, or your Azure CLI session on your own machine. The identity needs
# CustomDetection.ReadWrite.All, and ThreatHunting.Read.All while remote_query_validation is on.
provider "msgraph" {}
