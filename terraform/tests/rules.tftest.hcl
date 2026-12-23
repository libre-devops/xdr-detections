# The repository's rules as Terraform plans them, with Graph mocked: no tenant and no credentials.
# These are the house rules every rule must meet to be deployed, beyond what the module's schema
# already checks. The rows each rule must alert on are tested with `just test`, in the emulator.

mock_provider "msgraph" {}

variables {
  # Nothing reaches a tenant here, so the in-tenant check of each query has nothing to run on.
  remote_query_validation = false
  # A fixed day, before any exclusion here lapses or any rule's review falls due, so the runs check
  # the house rules and not the calendar: just lint fails on an exclusion past its date.
  as_of = "2027-01-01"
  # Nothing is deployed here, so Graph's hourly limit does not matter, and a warning fails a test.
  rule_count_warning = null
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

  assert {
    condition = alltrue([
      for id, rule in output.rules : alltrue([
        for key in ["owner", "review_by", "licences", "false_positives", "references"] : length(try(rule.metadata[key], "")) > 0
      ])
    ])
    error_message = "Each rule says who owns it, when to review it, the licences its tables need, its known false positives and its references, in its metadata block (schema/rule-metadata.schema.json)."
  }
}

run "exclusions_apply_to_the_rule_they_name" {
  command = plan

  assert {
    condition     = keys(output.exclusions.applied) == ["lolbin-remote-download"]
    error_message = "exclusions/build-agents.yaml should tune lolbin-remote-download, and nothing else."
  }

  assert {
    condition     = strcontains(output.exclusions.applied["lolbin-remote-download"], "tolower(tostring(DeviceName)) !in (@\"build-agent-01.contoso.com\", @\"build-agent-02.contoso.com\")")
    error_message = "The build agents are left out by the host's name, in any case."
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
