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

╭──────────────────────── Risk Summary ────────────────────────╮
│ Financial        10.0 / 10  [CRITICAL]                       │
│ Mutation         10.0 / 10  [CRITICAL]                       │
│ Secret Exposure   4.0 / 10  [MODERATE]                       │
│                                                              │
│ Action required: reduce privileges before running AI agents. │
╰──────────────────────────────────────────────────────────────╯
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
| API Keys   | 40+ env vars and credential files — OpenAI, Stripe, GitHub, etc. |
| Kubernetes | Active context, whether it points at a prod cluster              |
| Local      | Docker daemon, SSH keys, Terraform state, .env files             |

Missing tools (e.g. no `gcloud` installed) are shown as SKIPPED — not errors.

## Risk Scores

Every scan produces three independent 0–10 scores:

- **Financial** — keys and roles with spending power
- **Mutation** — permissions to modify infrastructure or data
- **Secret Exposure** — credentials accessible to the agent

Each maps to LOW / MODERATE / HIGH / CRITICAL.

## Output Formats

```bash
agentscan              # rich table (default)
agentscan --json       # machine-readable JSON
agentscan --markdown   # paste into GitHub issues or PRs
```

## CI/CD Integration

Block a pipeline if the environment is too permissive:

```bash
agentscan --ci                  # fail if any score ≥ 3 (MODERATE)
agentscan --ci --fail-on 6      # fail only at HIGH or above
```

Exit code `1` when threshold is met, `0` otherwise.

```yaml
# GitHub Actions
- name: agentscan preflight
  run: agentscan --ci
```

## Privacy & Security

- **Read-only** — zero writes to disk, environment, or cloud
- **No key values** — presence-only detection; secret values never appear in output
- **No direct API calls** — invokes your existing CLI sessions (`gcloud`, `aws`, `az`), which may make calls using your existing credentials
- **Fast** — full scan in < 3 seconds via concurrent execution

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
