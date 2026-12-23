module "detection_rules" {
  source  = "libre-devops/xdr-custom-detection-rules/msgraph"
  version = "4.2.0"

  # Every file under rules/ is a rule, and its first folder its category. The module's own
  # baseline is left out, so that nothing reaches the tenant without its tests in this repository.
  custom_detections_dir = "${path.module}/../rules"
  baseline_enabled      = false

  # What the rules should not alert on, each with its reason and the last day it applies: the
  # first plan after that day stops applying it. Tested with the rules: just test.
  exclusions_dir = "${path.module}/../exclusions"
  as_of          = var.as_of

  id_prefix               = var.id_prefix
  remote_query_validation = var.remote_query_validation
  rule_count_warning      = var.rule_count_warning
}
