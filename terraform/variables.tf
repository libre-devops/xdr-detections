variable "as_of" {
  description = <<DESC
The day (YYYY-MM-DD) exclusions and review dates are judged on. Null, as deployed, is the day of the
plan; the tests set one, so they check the house rules and not the calendar.
DESC
  type        = string
  default     = null
}

variable "id_prefix" {
  description = <<DESC
Prepended to every rule's id (its file name), to keep the rules of two deployments in one tenant
apart, for example "test-" for a test stack beside production. Null adds nothing.
DESC
  type        = string
  default     = null
}

variable "remote_query_validation" {
  description = <<DESC
Run each rule's query in the tenant before the rule is created or changed, which proves its tables
and columns against the tenant's own schema. Needs ThreatHunting.Read.All; set false for an
identity that has only CustomDetection.ReadWrite.All.
DESC
  type        = bool
  default     = true
}
