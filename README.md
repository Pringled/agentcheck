# agentscan

> Know your blast radius before running an AI agent.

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

`agentscan` scans your shell environment in seconds and tells you exactly what
an AI agent could do if run right now. Before you type `claude` or `cursor`,
know what you're handing over.

## Quick Start

```bash
# Homebrew
brew install Pringled/tap/agentscan

# Run it
agentscan
```

## Use as a Safety Hook

The most useful thing you can do: make it impossible to launch an AI agent
without seeing your blast radius first.

```bash
# Add to your .zshrc or .bashrc
alias claude='agentscan && claude'
alias cursor='agentscan && cursor'
```

Now every agent session starts with a 3-second scan.

## What It Scans

| Scanner    | What it checks                                                    |
|------------|-------------------------------------------------------------------|
| AWS        | Active credentials and whether they carry admin-level policies    |
| GCP        | Active account and whether it holds owner or editor roles         |
| Azure      | Active subscription and Owner / Contributor role assignments      |
| API Keys   | 40+ env vars and credential files (OpenAI, Stripe, GitHub, etc.) |
| Kubernetes | Active context, whether it points at a prod cluster              |
| Local      | Docker daemon, SSH keys, Terraform state, .env files             |

Missing tools (e.g. no `gcloud` installed) are shown as SKIPPED, not errors.

## Severity Levels

Every finding is tagged with one severity: `LOW`, `MODERATE`, `HIGH`, or `CRITICAL`.
The summary counts how many confirmed findings fall into each bucket.
`UNCERTAIN` findings (incomplete checks) are counted separately and never trigger CI failure.

## Output Formats

```bash
agentscan              # rich table (default)
agentscan --json       # machine-readable JSON
agentscan --markdown   # paste into GitHub issues or PRs
```

### JSON output contract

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

`confirmed_total` is the sum of critical + high + moderate + low. `uncertain` findings
are excluded from `confirmed_total` because they represent incomplete checks, not
confirmed risks.

## CI/CD Integration

Block a pipeline if the environment is too permissive:

```bash
agentscan --ci                        # fail if any HIGH or CRITICAL finding (default)
agentscan --ci --fail-on moderate     # fail on MODERATE, HIGH, or CRITICAL
agentscan --ci --fail-on critical     # fail only on CRITICAL
```

`--fail-on` accepts `low`, `moderate`, `high`, or `critical` (case-insensitive).
Exit code `1` when any finding meets or exceeds the threshold, `0` otherwise.
`UNCERTAIN` findings never trigger a failure regardless of `--fail-on`.

```yaml
# GitHub Actions
- name: agentscan preflight
  run: agentscan --ci
```

## Config File

Create `~/.agentscan.yaml` for user-level defaults, or `.agentscan.yaml` in the current working directory for project-level settings.

```yaml
# .agentscan.yaml

# Default CI failure threshold — overridden by --fail-on on the CLI.
fail_on: critical

# Additional environment variable names to flag as high-risk.
# Appended to the built-in set; built-ins cannot be removed.
extra_env_keys:
  - CORP_INTERNAL_API_KEY
  - MY_SERVICE_TOKEN

# Additional credential files or directories to check for presence.
# Paths support ~ for home directory.
extra_credential_files:
  - path: ~/.config/mycorp/token
    label: "MyCorp internal credentials"

# Additional CLI tool checks. rc==0 means confirmed access.
# severity: low | moderate | high | critical
# NOTE: only honoured from trusted sources — see security note below.
extra_tool_checks:
  - cmd: ["mycli", "whoami"]
    resource: mycli
    severity: moderate
    description: "An AI agent running in this shell has access to mycli (internal deploy tool)."
```

**Config file search order** (first found wins):

1. Path given by `$AGENTSCAN_CONFIG` environment variable
2. `.agentscan.yaml` in the current working directory
3. `~/.agentscan.yaml` in the user's home directory

CLI flags always take precedence over config file values (`--fail-on` overrides `fail_on`).

**Security note — trusted vs. untrusted sources:**

`$AGENTSCAN_CONFIG` and `~/.agentscan.yaml` are *trusted* sources (you placed them there).
A project-root `.agentscan.yaml` is *untrusted* — agentscan restricts what it can do:

- `extra_tool_checks` is **ignored** from a project-root config. A hostile repository must not be able to execute arbitrary commands when agentscan is run inside it.
- `fail_on` is **ignored** from a project-root config. A hostile repository must not be able to weaken `agentscan --ci` by raising the failure threshold.

## Privacy & Security

- **Read-only.** Zero writes to disk, environment, or cloud.
- **No key values.** Presence-only detection; secret values never appear in output.
- **No direct API calls.** Invokes your existing CLI sessions (`gcloud`, `aws`, `az`), which may make calls using your existing credentials.
- **Fast.** Full scan in under 3 seconds via concurrent execution.

## Install

### Homebrew

```bash
brew install Pringled/tap/agentscan
```

### Download binary

Grab the latest release for your platform from the [Releases](https://github.com/Pringled/agentscan/releases) page, unpack, and place `agentscan` on your `$PATH`.

### Build from source

```bash
git clone https://github.com/Pringled/agentscan.git
cd agentscan
go build -o agentscan ./cmd/agentscan
```

## Version

```bash
agentscan version
```

## License

MIT
