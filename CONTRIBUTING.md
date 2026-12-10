# Contributing to Libre DevOps repositories

Your contributions mean a lot to us, and we welcome the community at every opportunity, whether
you are reporting an issue, reviewing code, proposing a fix, suggesting a feature, or interested
in becoming a maintainer.

## Development happens on GitHub

We use GitHub to host the code, track issues and feature requests, and review pull requests.
The most effective way to propose a change is a pull request following the
[GitHub flow](https://docs.github.com/en/get-started/using-github/github-flow).

## Workflow

1. Fork the repository and branch from `main`.
2. Make your change, keeping it consistent with the
   [Libre DevOps standards](https://libredevops.org/docs/documents).
3. For a new rule, start from the templates with `just new <category> <name>`, and write its cases
   before its query: [Writing a rule](docs/writing-a-rule.md) walks through it. For a new hunt,
   `just new-hunt <category> <name>` does the same: see [Hunting](docs/hunting.md).
4. Run `just check`, which runs everything CI does: the YAML, schema and continuous rule checks
   ([ldo](https://github.com/libre-devops/ldo-cli)), with each action type and exclusion, the
   detection gate that parses every query and checks the same
   ([LibreDevOpsHelpers](https://www.powershellgallery.com/packages/LibreDevOpsHelpers)), every
   rule's and hunt's tests in the Kusto emulator, the Terraform and its house rules, and the
   PowerShell.
   [How it works](docs/how-it-works.md) shows how the pieces fit together.
5. Run `just catalogue`, and commit `docs/rules.md`, `docs/hunts.md`, `docs/coverage.md`,
   `docs/attack-navigator.json` and `README.md` with your change. A rule or hunt that
   `coverage/plan.yaml` planned comes out of the plan in the same change.
6. If you can sign in to the tenant, count the alerts each new or changed rule would have raised
   over the last 30 days with `just measure`, for the pull request.

## Keep PowerShell clean

The scripts in `scripts/` follow the
[PowerShell standards](https://libredevops.org/docs/documents/powershell-standards/):
comment-based help, `$ErrorActionPreference = 'Stop'`, approved verbs, and no `Write-Host`.
`just pwsh-check` runs PSScriptAnalyzer with `PSScriptAnalyzerSettings.psd1` and the Pester tests
in `scripts/tests`; a test never reaches a tenant, so anything that would is mocked.

## Pull requests

- Keep changes focused and the history readable: a rule and its tests in one pull request.
- Fill in the pull request template, including how the rule was tested.
- Ensure CI is green before review. The people in [CODEOWNERS](.github/CODEOWNERS) review every
  change.

## Reporting issues

Open an issue with what you saw and what you expected. For a rule that misfires, include the
events (with anything identifying removed), so they can become a test case. Include versions
where they matter: Terraform, the module, ldo and LibreDevOpsHelpers.

## Licence

By contributing, you agree that your contributions are licensed under the
[MIT License](./LICENSE).
