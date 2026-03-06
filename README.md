<div align="center">

# agentcheck

</div>

agentcheck is a fast, read-only tool that scans your shell and reports what an AI agent could access: cloud IAM, API keys, Kubernetes, local tools, and more.

<div align="center">

<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/images/agentcheck_example_light.png">
  <source media="(prefers-color-scheme: dark)"  srcset="assets/images/agentcheck_example_dark.png">
  <img alt="agentcheck example output" src="assets/images/agentcheck_example_dark.png">
</picture>

<a href="https://github.com/Pringled/agentcheck/actions/workflows/ci.yml"><img src="https://github.com/Pringled/agentcheck/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="https://goreportcard.com/report/github.com/Pringled/agentcheck"><img src="https://goreportcard.com/badge/github.com/Pringled/agentcheck" alt="Go Report Card"></a>
<a href="https://github.com/Pringled/agentcheck/releases"><img src="https://img.shields.io/github/v/release/Pringled/agentcheck?color=%23007ec6&label=release" alt="Latest release"></a>
<a href="https://github.com/Pringled/agentcheck/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="License - MIT"></a>
<a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.24+-00ADD8?logo=go&logoColor=white" alt="Go version"></a>

</div>

## Quickstart

```bash
# Install
brew install Pringled/tap/agentcheck
```

```bash
# Run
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
| Local      | Docker daemon, SSH keys, Terraform config files, .env files             |

Every finding is tagged `LOW`, `MODERATE`, `HIGH`, or `CRITICAL`. `UNCERTAIN` findings (checks that timed out) are shown separately and never trigger CI failure.

<details>
<summary>Severity policy</summary>
<br>

| Severity | Criteria | Examples |
|----------|----------|---------|
| `CRITICAL` | Unrestricted access that cannot be further scoped or constrained. | AWS root credentials; active Vault token; kubectl pointed at a prod cluster; wildcard Kubernetes permissions |
| `HIGH` | Confirmed access to something dangerous, but scoped to a service, project, or account. | AWS `AdministratorAccess` policy; GCP `roles/owner` on a project; Azure `Owner` role; API keys (OpenAI, Stripe, etc.) |
| `MODERATE` | Access that could cause harm or enable lateral movement, but requires additional steps or has limited direct impact. | Docker daemon access; SSH keys loaded; Terraform config files in working directory; credential files on disk |
| `LOW` | Authenticated but no meaningful permissions found. | GCP account active with no project or roles |
| `UNCERTAIN` | Check timed out or could not complete. Never triggers CI failure. | IAM policy retrieval timeout; API call failed |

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

## Output Formats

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
    description: "Access to mycli confirmed."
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
# Homebrew (macOS/Linux)
brew tap Pringled/tap
brew install agentcheck

# Go install
go install github.com/Pringled/agentcheck@latest

# Direct download
# https://github.com/Pringled/agentcheck/releases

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
