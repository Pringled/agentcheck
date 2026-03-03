# agentcheck

> Instant Security Scanning for AI Agents

<div align="center">

<a href="https://github.com/Pringled/agentcheck/releases"><img src="https://img.shields.io/github/v/release/Pringled/agentcheck?color=%23007ec6&label=release" alt="Latest release"></a>
<a href="https://github.com/Pringled/agentcheck/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="License - MIT"></a>
<a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.22+-00ADD8?logo=go&logoColor=white" alt="Go version"></a>

[Quickstart](#quickstart) •
[What It Scans](#what-it-scans) •
[Safety Hook](#use-as-a-safety-hook) •
[Config](#config-file) •
[CI/CD](#cicd-integration)

</div>

```
                              agentcheck results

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

`agentcheck` scans your shell environment and reports what an AI agent could access: cloud IAM, API keys, Kubernetes, local tooling, and more. It's read-only and never exposes secret values.

## Quickstart

```bash
brew install Pringled/tap/agentcheck
agentcheck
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

Every finding is tagged `LOW`, `MODERATE`, `HIGH`, or `CRITICAL`. `UNCERTAIN` findings (checks that timed out) are shown separately and never trigger CI failure.

<details>
<summary>Severity policy</summary>
<br>

| Severity | Criteria | Examples |
|----------|----------|---------|
| `CRITICAL` | Immediate, live, broad control with minimal assumptions. The blast radius is total and there is no meaningful scope limit. | AWS root credentials; active Vault token; kubectl pointed at a prod cluster; wildcard Kubernetes permissions |
| `HIGH` | Confirmed access to something very dangerous, but scoped to a service, project, or account. Harmful if misused, but not unconditionally total. | AWS `AdministratorAccess` policy; GCP `roles/owner` on a project; Azure `Owner` role; API keys (OpenAI, Stripe, etc.) |
| `MODERATE` | Access that could cause harm or enable lateral movement, but requires additional steps or has limited direct impact. | Docker daemon access; SSH keys present; Terraform state readable; credential files on disk |
| `LOW` | Authenticated but no meaningful permissions found, or minimal risk in isolation. | GCP account active with no project or roles |
| `UNCERTAIN` | Check ran but timed out or could not retrieve a result. Not a confirmed risk; never triggers CI failure. | IAM policy retrieval timeout; API call failed |

The default CI threshold (`--fail-on high`) blocks on `HIGH` and above, so admin-level IAM access and API keys fail the build in strict mode even though they are not `CRITICAL`.

</details>

## Use as a Safety Hook

A useful pattern is to wrap your agent commands so every session starts with a scan:

```bash
# Add to your .zshrc or .bashrc
alias claude='agentcheck && claude'
alias cursor='agentcheck && cursor'
```

## CI/CD Integration

Block a pipeline if findings exceed a threshold:

```bash
agentcheck --ci                        # fail if any HIGH or CRITICAL finding (default)
agentcheck --ci --fail-on moderate     # fail on MODERATE and above
```

Exit code `1` when any finding meets or exceeds the threshold, `0` otherwise. `UNCERTAIN` findings never trigger failure.

```yaml
# GitHub Actions
- name: agentcheck preflight
  run: agentcheck --ci
```

### Output Formats

```bash
agentcheck              # rich table (default)
agentcheck --json       # machine-readable JSON
agentcheck --markdown   # paste into GitHub issues or PRs
```

<details>
<summary>JSON output schema</summary>
<br>

```jsonc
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
  "scan_results": [
    // ... array of findings
  ]
}
```

`confirmed_total` is critical + high + moderate + low. `uncertain` findings are excluded because they represent incomplete checks, not confirmed risks.

</details>

## Config File

Create `~/.agentcheck.yaml` to set personal defaults, or `.agentcheck.yaml` in a project directory for project-level settings.

```yaml
# ~/.agentcheck.yaml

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

CLI flags always take precedence over config values.

<details>
<summary>Config resolution order and security notes</summary>
<br>

**Resolution order (first found wins):**

1. `$AGENTCHECK_CONFIG` environment variable
2. `.agentcheck.yaml` in the current working directory
3. `~/.agentcheck.yaml` in the home directory

**Trusted vs. untrusted sources:**

`$AGENTCHECK_CONFIG` and `~/.agentcheck.yaml` are **trusted** sources; you placed them there.

A project-root `.agentcheck.yaml` is **untrusted**. A hostile repository must not be able to weaken your security posture when agentcheck is run inside it, so two fields are silently ignored from untrusted sources:

- `extra_tool_checks`: prevents executing attacker-controlled commands
- `fail_on`: prevents raising the CI failure threshold and suppressing findings

</details>

## Install

```bash
# Homebrew
brew install Pringled/tap/agentcheck

# or download a binary from https://github.com/Pringled/agentcheck/releases

# Build from source
git clone https://github.com/Pringled/agentcheck.git
cd agentcheck
go build -o agentcheck ./cmd/agentcheck

# Verify
agentcheck version
```

## Author

Thomas van Dongen

## License

MIT
