# agentscan

> Know your blast radius before running an AI agent.

<div align="center">

<a href="https://github.com/Pringled/agentscan/releases"><img src="https://img.shields.io/github/v/release/Pringled/agentscan?color=%23007ec6&label=release" alt="Latest release"></a>
<a href="https://github.com/Pringled/agentscan/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="License - MIT"></a>
<a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.22+-00ADD8?logo=go&logoColor=white" alt="Go version"></a>

[Quickstart](#quickstart) •
[What It Scans](#what-it-scans) •
[Safety Hook](#use-as-a-safety-hook) •
[Config](#config-file) •
[CI/CD](#cicd-integration)

</div>

```
                              agentscan results

 Scanner    Resource                Severity   Description
 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  api_keys   OPENAI_API_KEY          HIGH       An AI agent running in this shell
                                               has access to OPENAI_API_KEY. This
                                               key can be used to make
                                               authenticated API calls.
  api_keys   STRIPE_SECRET_KEY       HIGH       An AI agent running in this shell
                                               has access to STRIPE_SECRET_KEY.
                                               This key can be used to make
                                               authenticated API calls.
  aws        AdministratorAccess     HIGH       An AI agent running in this shell
                                               has the AdministratorAccess policy
                                               attached (AWS account 123456789012).
  azure      Owner                   HIGH       An AI agent running in this shell
                                               has the Owner role on Azure
                                               subscription 'Demo Subscription'.
  gcp        demo@example.com        LOW        An AI agent running in this shell
                                               has an active GCP account but no
                                               default project is set.
  local      kubectl:prod-us-east-1  CRITICAL   An AI agent running in this shell
                                               has an active Kubernetes context:
                                               prod-us-east-1. This context name
                                               matches a production pattern.
  local      docker                  MODERATE   An AI agent running in this shell
                                               can access a running Docker daemon.
  local      vault                   CRITICAL   An AI agent running in this shell
                                               has an active HashiCorp Vault token
                                               and may be able to read secrets.

╭──────────────── Summary ────────────────╮
│ 2 critical · 4 high · 1 moderate · 1 low │
│                                          │
│ 5 scanners run                           │
╰──────────────────────────────────────────╯
```

`agentscan` scans your shell environment in seconds and tells you exactly what an AI agent could do if run right now — cloud IAM, API keys, Kubernetes, local tooling and more. Before you type `claude` or `cursor`, know what you're handing over.

## Quickstart

```bash
brew install Pringled/tap/agentscan
agentscan
```

## What It Scans

| Scanner    | What it checks                                                    |
|------------|-------------------------------------------------------------------|
| AWS        | Active credentials and whether they carry admin-level policies    |
| GCP        | Active account and whether it holds owner or editor roles         |
| Azure      | Active subscription and Owner / Contributor role assignments      |
| API Keys   | 40+ env vars and credential files (OpenAI, Stripe, GitHub, etc.) |
| Kubernetes | Active context, whether it points at a prod cluster               |
| Local      | Docker daemon, SSH keys, Terraform state, .env files             |

Missing tools (e.g. no `gcloud` installed) are shown as SKIPPED, not errors.

Every finding is tagged `LOW`, `MODERATE`, `HIGH`, or `CRITICAL`. `UNCERTAIN` findings (checks that timed out) are shown separately and never trigger CI failure.

## Use as a Safety Hook

The most useful thing you can do: make it impossible to launch an AI agent without seeing your blast radius first.

```bash
# Add to your .zshrc or .bashrc
alias claude='agentscan && claude'
alias cursor='agentscan && cursor'
```

Every agent session starts with a 3-second scan.

## Output Formats

```bash
agentscan              # rich table (default)
agentscan --json       # machine-readable JSON
agentscan --markdown   # paste into GitHub issues or PRs
```

<details>
<summary>JSON output schema</summary>
<br>

```json
{
  "summary": {
    "critical": 2,
    "high": 4,
    "moderate": 1,
    "low": 1,
    "uncertain": 0,
    "confirmed_total": 8,
    "scanners_total": 5,
    "scanners_skipped": 0
  },
  "scan_results": []
}
```

`confirmed_total` is critical + high + moderate + low. `uncertain` findings are excluded because they represent incomplete checks, not confirmed risks.

</details>

## CI/CD Integration

Block a pipeline if the environment is too permissive:

```bash
agentscan --ci                        # fail if any HIGH or CRITICAL finding (default)
agentscan --ci --fail-on moderate     # fail on MODERATE and above
agentscan --ci --fail-on critical     # fail only on CRITICAL
```

Exit code `1` when any finding meets or exceeds the threshold, `0` otherwise. `UNCERTAIN` findings never trigger failure.

```yaml
# GitHub Actions
- name: agentscan preflight
  run: agentscan --ci
```

## Config File

Create `~/.agentscan.yaml` to set personal defaults, or `.agentscan.yaml` in a project directory for project-level settings.

```yaml
# ~/.agentscan.yaml

# Default CI failure threshold (overridden by --fail-on on the CLI)
fail_on: critical

# Extra environment variable names to flag as high-risk
extra_env_keys:
  - CORP_INTERNAL_API_KEY
  - MY_SERVICE_TOKEN

# Extra credential files or directories to check
extra_credential_files:
  - path: ~/.config/mycorp/token
    label: "MyCorp internal credentials"

# Extra CLI tool checks (rc==0 means confirmed access)
extra_tool_checks:
  - cmd: ["mycli", "whoami"]
    resource: mycli
    severity: moderate
    description: "An AI agent running in this shell has access to mycli."
```

Config is resolved in this order (first found wins):

1. `$AGENTSCAN_CONFIG` environment variable
2. `.agentscan.yaml` in the current working directory
3. `~/.agentscan.yaml` in the home directory

CLI flags always take precedence over config values.

<details>
<summary>Security note — trusted vs. untrusted config sources</summary>
<br>

`$AGENTSCAN_CONFIG` and `~/.agentscan.yaml` are **trusted** sources — you placed them there.

A project-root `.agentscan.yaml` is **untrusted**. A hostile repository must not be able to weaken your security posture when agentscan is run inside it, so two fields are silently ignored from untrusted sources:

- `extra_tool_checks` — to prevent executing attacker-controlled commands
- `fail_on` — to prevent raising the CI failure threshold and suppressing findings

</details>

## Privacy & Security

- **Read-only.** Zero writes to disk, environment, or cloud.
- **No secret values.** Presence-only detection — values never appear in output.
- **No direct API calls.** Invokes your existing CLI sessions (`gcloud`, `aws`, `az`), which may make calls using your credentials.
- **Fast.** Full scan in under 3 seconds via concurrent execution.

## Install

```bash
# Homebrew
brew install Pringled/tap/agentscan

# Download binary
# Grab the latest release from https://github.com/Pringled/agentscan/releases

# Build from source
git clone https://github.com/Pringled/agentscan.git
cd agentscan
go build -o agentscan ./cmd/agentscan
```

```bash
agentscan version
```

## License

MIT
