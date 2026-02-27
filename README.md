# AgentGuard (Go)

> Know your blast radius before running an AI agent.

AgentGuard scans your shell environment in seconds and shows you exactly what an AI agent could do if you run it right now — cloud IAM exposure, API keys with spending power, Kubernetes access, and more.

This is the Go port of [agentguard](https://github.com/Pringled/agentguard), distributed as a single static binary with no runtime dependencies.

## Install

### Homebrew

```bash
brew install Pringled/tap/agentguard
agentguard scan
```

### Download binary

Grab the latest release for your platform from the [Releases](https://github.com/Pringled/agentguard-go/releases) page, unpack, and place `agentguard` somewhere on your `$PATH`.

### Build from source

```bash
git clone https://github.com/Pringled/agentguard-go.git
cd agentguard-go
go build -o agentguard ./cmd/agentguard
```

## Quick Start

```bash
agentguard scan
```

## What It Scans

| Scanner    | What it detects                                                                      |
|------------|--------------------------------------------------------------------------------------|
| GCP        | Active account, project, high-risk IAM roles (owner, editor, billing admin, …)       |
| AWS        | Caller identity, AdministratorAccess / PowerUserAccess / IAMFullAccess policies      |
| Azure      | Active subscription, Owner / Contributor role assignments                            |
| API Keys   | OPENAI_API_KEY, ANTHROPIC_API_KEY, STRIPE_SECRET_KEY, GITHUB_TOKEN, and 40+ more    |
| Kubernetes | Current context, prod-pattern names, wildcard permissions                            |
| Local      | Docker daemon, SSH agent keys, Terraform, Vault, Pulumi, .env files                 |

## Output Formats

### Default (rich table)

```bash
agentguard scan
```

### JSON (for scripts and pipelines)

```bash
agentguard scan --json | jq '.scores'
```

### Markdown (for GitHub issues or PRs)

```bash
agentguard scan --markdown > risk-report.md
```

## Risk Scores

Every scan produces three independent 0–10 risk scores:

- **Financial** — keys and roles with spending power
- **Mutation** — permissions to modify infrastructure
- **Secret Exposure** — API keys and credential files accessible to the agent

Each score maps to LOW / MODERATE / HIGH / CRITICAL.

## CI/CD Integration

Fail your pipeline if any risk score is MODERATE or above (≥ 3):

```bash
agentguard scan --ci
```

Set a custom threshold (fail only at HIGH or above):

```bash
agentguard scan --ci --fail-on 6
```

Exit code is `1` when the threshold is met, `0` otherwise.

### GitHub Actions example

```yaml
- name: AgentGuard preflight scan
  run: agentguard scan --ci
```

## Shell Hook Integration

Run AgentGuard automatically before every AI agent session. Add to your `.zshrc` or `.bashrc`:

```bash
# Scan before every Claude session
alias claude='agentguard scan && claude'

# Or for any other agent CLI
alias cursor='agentguard scan && cursor'
```

## How It Works

AgentGuard is read-only: it never modifies your environment, credentials, or cloud resources. It calls existing CLI tools (`gcloud`, `aws`, `az`, `kubectl`, `docker`, `ssh-add`) with your existing authenticated sessions — no extra permissions required.

API key _values_ are never printed or stored. Only key names and presence are reported.

## Privacy & Security

- **Read-only**: zero writes to disk, environment, or cloud
- **No direct API calls**: AgentGuard does not call cloud provider APIs itself. It invokes existing CLI sessions (`gcloud`, `aws`, `az`), which may in turn make network calls using your existing credentials.
- **No key values**: presence-only detection — values never appear in output
- **Fast**: full scan in < 3 seconds via concurrent execution

## Requirements

- macOS or Linux (Windows: not tested)
- Cloud CLI tools are optional — missing tools are shown as SKIPPED

## Version

```bash
agentguard version
```

## License

MIT
