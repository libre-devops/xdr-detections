output "exclusions" {
  description = "The line each tuned rule's query ends with, by rule id, and the exclusions past their date, no longer applied."
  value       = module.detection_rules.exclusions
}

output "ids" {
  description = "Each rule's id, as Graph knows it."
  value       = module.detection_rules.ids
}

output "mitre_coverage" {
  description = "ATT&CK tactics and techniques, each with the rules that cover it."
  value       = module.detection_rules.mitre_coverage
}

output "rules" {
  description = "Each rule's name, category, file, status, schedule, severity, ATT&CK mapping and metadata."
  value       = module.detection_rules.rules
}

output "rules_by_category" {
  description = "Rule ids grouped by category (the first folder under rules/)."
  value       = module.detection_rules.rules_by_category
}
