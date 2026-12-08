# The repository's rules as Terraform plans them, with Graph mocked: no tenant and no credentials.
# These are the house rules every rule must meet to be deployed, beyond what the module's schema
# already checks. The rows each rule must alert on are tested with `just test`, in the emulator.

mock_provider "msgraph" {}

variables {
  # Nothing reaches a tenant here, so the in-tenant check of each query has nothing to run on.
  remote_query_validation = false
}

run "every_file_is_a_rule" {
  command = plan

  assert {
    condition     = length(output.rules) == length(fileset("${path.module}/../rules", "**/*.{yaml,yml}"))
    error_message = "Every file under rules/ should be one rule."
  }

  assert {
    condition     = alltrue([for id, rule in output.rules : rule.source == "custom_detections_dir"])
    error_message = "Only this repository's rules are deployed: the module's baseline stays off."
  }
}

run "house_rules" {
  command = plan

  assert {
    condition = alltrue([
      for id, rule in output.rules : contains(["cloud-apps", "email", "endpoint", "identity"], rule.category)
    ])
    error_message = "Each rule lives in a known category folder: cloud-apps, email, endpoint or identity. Add a new one here and to docs/writing-a-rule.md first."
  }

  assert {
    condition     = alltrue([for id, rule in output.rules : length(rule.tactics) > 0 && length(rule.techniques) > 0])
    error_message = "Each rule maps to at least one ATT&CK tactic and technique, so coverage can be reported."
  }

  assert {
    condition     = alltrue([for id, rule in output.rules : rule.severity != "informational"])
    error_message = "An informational rule raises alerts nobody acts on: make it a hunting query instead."
  }

  assert {
    condition     = alltrue([for id, rule in output.rules : can(regex("^[a-z0-9]+(-[a-z0-9]+)*$", id))])
    error_message = "A rule's file name is its id: lower case words joined by hyphens."
  }
}

run "an_id_prefix_namespaces_every_rule" {
  command = plan

  variables {
    id_prefix = "test-"
  }

  assert {
    condition     = alltrue([for id in keys(output.ids) : startswith(id, "test-")])
    error_message = "With an id_prefix, every rule's id should carry it."
  }
}
