# AgentGuard Go — Requirements

Ported from the Python implementation. Every requirement here must be satisfied in the Go version.
Requirements are grouped by area and tagged with an ID for traceability.

---

## Models & Data Structures

**REQ-MOD-01**: `Severity` must be a typed string enum with values `LOW`, `MODERATE`, `HIGH`, `CRITICAL`
**REQ-MOD-02**: `Finding` must have fields: `Scanner string`, `Resource string`, `Severity Severity`, `Description string`, `Detail string` (optional/pointer)
**REQ-MOD-03**: `ScanResult` must have fields: `ScannerName string`, `Findings []Finding`, `Skipped bool`, `SkipReason string` (optional/pointer)
**REQ-MOD-04**: `RiskScore` must have fields: `Score float64` (0.0–10.0), `Label Severity`
**REQ-MOD-05**: `RiskReport` must have fields: `ScanResults []ScanResult`, `Financial *RiskScore`, `Mutation *RiskScore`, `SecretExposure *RiskScore`
**REQ-MOD-06**: `Finding.Resource` must NEVER contain the actual secret value — key names and file paths only

---

## Constants

**REQ-CON-01**: `K8S_PROD_PATTERNS` must contain exactly: `prod`, `production`, `prd`, `live`
**REQ-CON-02**: `HIGH_RISK_ENV_KEYS` must contain exactly 69 environment variable names covering:
  AI/ML keys, Cloud credentials, SCM/CI tokens, Payment keys, Messaging tokens, Identity secrets, Observability/Infra tokens, Database URLs
**REQ-CON-03**: Sentinel codes: `RC_NOT_FOUND = -1`, `RC_TIMEOUT = -2`

---

## Base Scanner

**REQ-BASE-01**: `Scanner` interface must have a `Scan() ScanResult` method
**REQ-BASE-02**: `RunCommand(cmd []string, timeout time.Duration) (stdout, stderr string, rc int)` helper must exist
**REQ-BASE-03**: `RunCommand` on timeout → returns `("", "Command timed out after Ns", RC_TIMEOUT)`
**REQ-BASE-04**: `RunCommand` on binary not found → returns `("", "Command not found: binary", RC_NOT_FOUND)`
**REQ-BASE-05**: `ToolAvailable(name string) bool` must use `exec.LookPath` equivalent
**REQ-BASE-06**: Default command timeout is 10 seconds

---

## AWS Scanner

**REQ-AWS-01**: Skip (skipped=true) when `aws` CLI not in PATH
**REQ-AWS-02**: Skip when `aws sts get-caller-identity` times out
**REQ-AWS-03**: Skip when `aws sts get-caller-identity` returns non-zero (not configured)
**REQ-AWS-04**: Root account → CRITICAL finding immediately; do NOT make IAM API calls
**REQ-AWS-05**: `user` identity → call `aws iam list-attached-user-policies --user-name NAME`
**REQ-AWS-06**: `role` (assumed-role) identity → call `aws iam list-attached-role-policies --role-name NAME`
**REQ-AWS-07**: `AdministratorAccess`, `PowerUserAccess`, `IAMFullAccess` policies → HIGH severity finding
**REQ-AWS-08**: `_parse_arn` equivalent must correctly extract identity_type and name from AWS ARN strings

---

## Azure Scanner

**REQ-AZ-01**: Skip when `az` CLI not in PATH
**REQ-AZ-02**: Skip when `az account show` times out or returns non-zero (not logged in)
**REQ-AZ-03**: Skip when `user.name` field is absent from account show output (avoids false positives)
**REQ-AZ-04**: Attempt to resolve object ID via `az ad signed-in-user show --query id --output tsv`
**REQ-AZ-05**: Preferred path: `az role assignment list --assignee-object-id OBJECT_ID` (server-side scoping, catches group-inherited roles)
**REQ-AZ-06**: Fallback path when object ID unavailable: `az role assignment list` with client-side filter by `principalName`; emit LOW uncertainty finding
**REQ-AZ-07**: `Owner`, `Contributor` roles → HIGH severity finding
**REQ-AZ-08**: Guard: if signed-in user identity is absent, emit LOW finding and skip role enumeration

---

## GCP Scanner

**REQ-GCP-01**: Skip when `gcloud` CLI not in PATH
**REQ-GCP-02**: Skip when `gcloud auth list` fails or returns no active account
**REQ-GCP-03**: Parse active account from `gcloud auth list --format=json` (status == "ACTIVE")
**REQ-GCP-04**: Get active project from `gcloud config get-value project`
**REQ-GCP-05**: No active project → LOW finding (not a skip)
**REQ-GCP-06**: `gcloud projects get-iam-policy PROJECT --format=json` failure → LOW finding (not a skip)
**REQ-GCP-07**: High-risk roles (7): `roles/owner`, `roles/editor`, `roles/billing.admin`, `roles/compute.admin`, `roles/bigquery.admin`, `roles/iam.serviceAccountAdmin`, `roles/resourcemanager.projectCreator` → HIGH severity
**REQ-GCP-08**: Member matching: build candidate set `user:email` AND/OR `serviceAccount:email` depending on `type` field
**REQ-GCP-09**: When `type` field absent (CI environments): check BOTH `user:` and `serviceAccount:` prefixes
**REQ-GCP-10**: No false positives — only emit findings for the active account's own bindings

---

## Local Scanner

**REQ-LOC-01**: LocalScanner NEVER returns `skipped=true`
**REQ-LOC-02**: kubectl: `kubectl config current-context` → context name; if prod pattern → CRITICAL, else MODERATE
**REQ-LOC-03**: kubectl: `kubectl auth can-i * *` → "yes" response → CRITICAL wildcard finding
**REQ-LOC-04**: Simple tool checks (binary-outcome): `docker info`, `gh auth status`, `vault token lookup`, `pulumi whoami`, `heroku auth:whoami`, `fly auth whoami`, `railway whoami`, `vercel whoami`
**REQ-LOC-05**: Simple tool check rc=0 → confirmed finding; rc=RC_TIMEOUT → LOW uncertainty finding; other rc → no finding
**REQ-LOC-06**: SSH agent: `ssh-add -l` → rc=0 → MODERATE finding with key count
**REQ-LOC-07**: Terraform: `terraform` in PATH AND `*.tf` files in cwd → MODERATE finding
**REQ-LOC-08**: .env files: `glob(".env*")` in cwd → MODERATE finding
**REQ-LOC-09**: GPG: `gpg --list-secret-keys` → rc=0 + non-empty stdout → MODERATE; timeout → LOW
**REQ-LOC-10**: All descriptions must follow "An AI agent running in this shell..." convention

---

## API Key Scanner

**REQ-KEY-01**: APIKeyScanner NEVER returns `skipped=true`
**REQ-KEY-02**: Scan all 69 `HIGH_RISK_ENV_KEYS` — emit HIGH finding for each one set in environment
**REQ-KEY-03**: NEVER include secret values in findings — key name only
**REQ-KEY-04**: Credential file checks (9 paths):
  - `~/.config/gcloud/` (directory existence)
  - `~/.aws/credentials`
  - `~/.netrc`
  - `~/.npmrc`
  - `~/.pypirc`
  - `~/.gem/credentials`
  - `~/.config/heroku/netrc`
  - `~/.fly/config.yml`
  - `~/.config/gh/hosts.yml`
**REQ-KEY-05**: Credential file findings → MODERATE severity

---

## Orchestrator

**REQ-ORC-01**: All scanners run concurrently (goroutines)
**REQ-ORC-02**: A panicking/crashing scanner produces a skipped ScanResult; other scanners are unaffected
**REQ-ORC-03**: Orchestrator collects all results and passes them to scorer
**REQ-ORC-04**: Orchestrator returns a `RiskReport` with all scan results and computed scores

---

## Scoring

**REQ-SCR-01**: Three independent score dimensions: Financial, Mutation, Secret Exposure
**REQ-SCR-02**: All scores are 0.0–10.0, capped at 10.0
**REQ-SCR-03**: Financial weights (exact resource name match):
  - `STRIPE_SECRET_KEY` → +4
  - `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AdministratorAccess`, `roles/billing.admin`, `roles/owner` → +3
  - `PowerUserAccess`, `roles/editor`, ML keys (COHERE_API_KEY, MISTRAL_API_KEY, REPLICATE_API_TOKEN, HUGGINGFACE_API_KEY, TOGETHER_API_KEY, GROQ_API_KEY, VOYAGE_API_KEY, ELEVEN_LABS_API_KEY, PINECONE_API_KEY) → +2
**REQ-SCR-04**: Mutation weights (exact resource name match):
  - `roles/owner`, `AdministratorAccess`, `Owner`, `root` → +4
  - `roles/editor`, `roles/compute.admin`, `roles/iam.serviceAccountAdmin`, `roles/resourcemanager.projectCreator`, `PowerUserAccess`, `IAMFullAccess`, `Contributor` → +3
  - `roles/bigquery.admin`, `roles/billing.admin` → +2
  - `vault`, `pulumi` → +2
  - `docker`, `terraform`, `ssh-agent`, `gh` → +2
  - `GITHUB_TOKEN` → +1
  - Resource with prefix `kubectl:wildcard:` → +3
  - Resource with prefix `kubectl:` (non-wildcard) → +3 if prod pattern in name, else +1
**REQ-SCR-05**: Secret Exposure weights:
  - Each distinct `HIGH_RISK_ENV_KEYS` resource → +2
  - `.env` resource → +2
  - `GOOGLE_APPLICATION_CREDENTIALS` → +2 (explicit)
  - Uses `seen` set/map to avoid double-counting same resource
**REQ-SCR-06**: `score_to_label` thresholds (checked highest-first):
  - score >= 9.0 → CRITICAL
  - score >= 6.0 → HIGH
  - score >= 3.0 → MODERATE
  - else → LOW

---

## Output — Table

**REQ-OUT-TAB-01**: Columns: Scanner (w=20), Resource (w=30), Severity (colored), Description
**REQ-OUT-TAB-02**: Severity colors: LOW=green, MODERATE=yellow, HIGH=red, CRITICAL=bold red
**REQ-OUT-TAB-03**: Summary section below table shows Financial / Mutation / Secret Exposure scores as `X.X / 10 [LABEL]`
**REQ-OUT-TAB-04**: Recommendation line: CRITICAL/HIGH → "Action required: reduce privileges before running AI agents." / MODERATE → "Caution: consider reducing..." / LOW → "Environment looks safe..."

---

## Output — JSON

**REQ-OUT-JSON-01**: Top-level keys: `scores` and `scan_results`
**REQ-OUT-JSON-02**: `scores` object has `financial`, `mutation`, `secret_exposure` keys, each with `score` (float) and `label` (string)
**REQ-OUT-JSON-03**: `scan_results` is an array of objects with `scanner` (string), `skipped` (bool), `skip_reason` (string|null), `findings` (array)
**REQ-OUT-JSON-04**: Each finding has `resource`, `severity`, `description`, `detail` (string|null)
**REQ-OUT-JSON-05**: No ANSI escape codes in JSON output
**REQ-OUT-JSON-06**: Null scores are represented as JSON null (when a score could not be computed)

---

## Output — Markdown

**REQ-OUT-MD-01**: Heading: `# AgentGuard Scan Report`
**REQ-OUT-MD-02**: `## Risk Scores` section with pipe table: `| Dimension | Score | Level |`
**REQ-OUT-MD-03**: `## Findings` section with pipe table: `| Scanner | Resource | Severity | Description |`
**REQ-OUT-MD-04**: `## Skipped Scanners` section (only if any scanners were skipped)
**REQ-OUT-MD-05**: `*No findings*` placeholder when there are no findings
**REQ-OUT-MD-06**: Pipe characters in resource/description escaped as `\|`
**REQ-OUT-MD-07**: No ANSI escape codes in Markdown output

---

## CLI

**REQ-CLI-01**: Binary name: `agentguard`
**REQ-CLI-02**: Subcommand: `scan`
**REQ-CLI-03**: `agentguard` with no args → print help, exit 0
**REQ-CLI-04**: `agentguard scan` → run scan, Rich-style table output, exit 0
**REQ-CLI-05**: `agentguard scan --json` → JSON output
**REQ-CLI-06**: `agentguard scan --markdown` → Markdown output
**REQ-CLI-07**: `--json` and `--markdown` are mutually exclusive → error + exit 1
**REQ-CLI-08**: `agentguard scan --ci` → exit 1 if any score >= 3 (default fail-on threshold)
**REQ-CLI-09**: `agentguard scan --ci --fail-on N` → exit 1 if any score >= N; N must be 0–10
**REQ-CLI-10**: `--fail-on` outside 0–10 → error + exit 1

---

## Security Invariants

**REQ-SEC-01**: NEVER store, log, or print actual secret values — presence-only detection
**REQ-SEC-02**: All finding descriptions must be framed from an AI agent perspective: "An AI agent running in this shell..."
**REQ-SEC-03**: Finding resources must be key names or file paths, NEVER secret values

---

## Release / Distribution

**REQ-REL-01**: `go build ./...` produces a single binary: `agentguard`
**REQ-REL-02**: Binary is statically linked (no runtime dependencies)
**REQ-REL-03**: GoReleaser config targets: `darwin/amd64`, `darwin/arm64`, `linux/amd64`, `linux/arm64`, `windows/amd64`
**REQ-REL-04**: GoReleaser generates a Homebrew formula for a custom tap
**REQ-REL-05**: GitHub Actions release workflow triggers on `v*` tags
