module "detection_rules" {
  source  = "libre-devops/xdr-custom-detection-rules/msgraph"
  version = "4.0.0"

  # Every file under rules/ is a rule, and its first folder its category. The module's own
  # baseline is left out, so that nothing reaches the tenant without its tests in this repository.
  custom_detections_dir = "${path.module}/../rules"
  baseline_enabled      = false

  id_prefix               = var.id_prefix
  remote_query_validation = var.remote_query_validation
}
