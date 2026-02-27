# AgentGuard Go — Roadmap

> Port of the Python `agentguard` tool to Go.
> Goal: identical feature set, single static binary, clean Homebrew distribution.
> Module path: `github.com/Pringled/agentguard`

---

## Project Goal

Produce a single self-contained binary (`agentguard`) that scans the current shell environment
and reports what an AI agent could do if run right now — covering cloud IAM, API keys, local
tooling, and Kubernetes access. The binary must be distributable via a Homebrew tap with no
runtime dependencies.

---

## Phases

### Phase 1 — Project Scaffold & Core Types
**Goal:** A compilable Go module with all shared types, constants, the base scanner interface,
and a stub CLI. No scanner logic yet — just the skeleton every subsequent phase builds on.

**Deliverables:**
- `go.mod` at repo root (`github.com/Pringled/agentguard`)
- `cmd/agentguard/main.go` — entry point
- `internal/models/` — `Severity`, `Finding`, `ScanResult`, `RiskScore`, `RiskReport` structs
- `internal/constants/` — `K8S_PROD_PATTERNS`, `HIGH_RISK_ENV_KEYS` (69 keys)
- `internal/scanner/` — `Scanner` interface + `BaseScanner` helper (RunCommand, ToolAvailable, sentinel codes)
- `internal/cli/` — `scan` subcommand wired up (calls orchestrator, no output yet)
- `Makefile` with `build`, `test`, `lint` targets
- Unit tests for models, constants, base scanner

**Success Criteria:**
- `go build ./...` succeeds with zero errors
- `go test ./...` passes
- `agentguard scan` runs without panic (may produce no output yet)

---

### Phase 2 — Local & API Key Scanners
**Goal:** The two scanners that require no cloud credentials work end-to-end: local tooling
detection (kubectl, docker, ssh-agent, terraform, .env files, deploy CLIs, GPG) and API key
detection (69 env vars + 9 credential files).

**Deliverables:**
- `internal/scanners/local.go` — full port of `LocalScanner`
- `internal/scanners/apikeys.go` — full port of `APIKeyScanner`
- Unit tests for both scanners (mirrors Python test coverage)

**Success Criteria:**
- All local scanner findings (kubectl prod/non-prod/wildcard, docker, ssh-agent, terraform, .env,
  gh, vault, pulumi, heroku, fly, railway, vercel, gpg) are detected
- RC_TIMEOUT produces LOW uncertainty findings (not silence)
- LocalScanner never returns skipped=true
- APIKeyScanner detects all 69 env keys without leaking values
- APIKeyScanner detects all 9 credential files
- `go test ./internal/scanners/...` passes

---

### Phase 3 — Cloud Scanners (AWS, Azure, GCP)
**Goal:** All three cloud scanners work with the same logic as the Python originals, including
edge cases (AWS root account, Azure object-ID scoping + fallback, GCP missing type field).

**Deliverables:**
- `internal/scanners/aws.go`
- `internal/scanners/azure.go`
- `internal/scanners/gcp.go`
- Unit tests for all three (mirrors Python test coverage including edge cases)

**Success Criteria:**
- AWS: root→CRITICAL, user/role policy listing, skip on not-installed/timeout/not-configured
- Azure: Owner/Contributor findings, object-ID server-side scoping, group-inherited roles,
  fallback path with LOW uncertainty finding, missing-user-identity guard
- GCP: owner/editor/high-risk roles detected, member matching with and without `type` field,
  no false positives for other principals, skip on not-installed/no-account
- `go test ./internal/scanners/...` passes

---

### Phase 4 — Orchestrator & Scoring
**Goal:** Scanners run concurrently (goroutines), results are collected, and the three risk
scores (Financial, Mutation, Secret Exposure) are computed with the exact same weights and
capping logic as the Python version.

**Deliverables:**
- `internal/orchestrator/` — runs scanners concurrently, recovers from panics, produces `RiskReport`
- `internal/scoring/` — `RiskScorer` with `FINANCIAL_WEIGHTS`, `MUTATION_WEIGHTS`, secret exposure logic
- Unit tests for orchestrator (crash recovery, concurrent collection) and scorer (numeric assertions)

**Success Criteria:**
- Scanners run concurrently via goroutines
- A panicking scanner produces a skipped result; other scanners continue
- Financial, Mutation, Secret Exposure scores match Python logic exactly (same weights, same cap)
- `score_to_label` thresholds: 9→CRITICAL, 6→HIGH, 3→MODERATE, else→LOW
- `go test ./internal/orchestrator/... ./internal/scoring/...` passes

---

### Phase 5 — Output Formatters & Full CLI
**Goal:** All three output formats work (Rich-style table via `tablewriter`, JSON, Markdown)
and the CLI is fully wired: `--json`, `--markdown`, `--ci`, `--fail-on N`, mutual exclusion,
exit codes.

**Deliverables:**
- `internal/output/table.go` — colored terminal table + summary panel + recommendation
- `internal/output/json.go` — JSON output (matching Python schema exactly)
- `internal/output/markdown.go` — Markdown pipe-table output
- `internal/cli/` — complete CLI with all flags, validation, mutual exclusion, exit codes
- Integration tests: scan runs end-to-end, CI flag exit codes, --fail-on validation

**Success Criteria:**
- Table output: scanner/resource/severity (colored)/description columns; Financial/Mutation/Secret
  Exposure scores shown; recommendation line matches severity
- JSON output matches Python schema exactly (scores + scan_results nesting)
- Markdown output: correct headings, pipe tables, skipped section, `*No findings*` placeholder
- `--json` and `--markdown` are mutually exclusive (error + exit 1)
- `--fail-on` accepts 0–10, rejects values outside range
- `--ci` exits 1 when any score ≥ fail-on threshold
- `agentguard scan` runs end-to-end without panic
- `go test ./...` passes

---

### Phase 6 — Release Pipeline
**Goal:** GoReleaser produces cross-platform binaries and Homebrew formula on every GitHub tag.
A custom tap (`Pringled/homebrew-tap`) is set up so `brew install Pringled/tap/agentguard` works.

**Deliverables:**
- `.goreleaser.yaml` — builds for darwin/linux/windows (amd64+arm64), generates Homebrew formula
- `Formula/agentguard.rb` in `homebrew-tap` repo (or generated automatically)
- GitHub Actions workflow: `release.yml` — triggers on `v*` tag, runs GoReleaser
- `README.md` — updated with install instructions and usage

**Success Criteria:**
- `goreleaser build --snapshot --clean` succeeds locally
- GitHub Actions workflow file is valid YAML
- README install section shows `brew install Pringled/tap/agentguard`
- Release workflow triggers on `v*` tags

---

## Key Design Decisions (carry over from Python)

1. **Never log secret values** — key names and file paths only
2. **All descriptions start with** "An AI agent running in this shell..."
3. **Scanners never crash the run** — panics/errors → skipped result
4. **LocalScanner never returns skipped=true**
5. **Concurrent execution** via goroutines (replacing Python ThreadPoolExecutor)
6. **Sentinel codes** RC_NOT_FOUND=-1, RC_TIMEOUT=-2 distinguish failure modes
7. **Score deduplication** in secret exposure via a `seen` map
8. **Timeout finding pattern** — LOW uncertainty finding instead of silence

## Module Path

`github.com/Pringled/agentguard`

## Go Version

1.22+ (for range-over-integer, structured slog, etc.)

## Key External Dependencies

- `github.com/spf13/cobra` — CLI framework (replaces argparse)
- `github.com/olekukonko/tablewriter` — terminal table (replaces rich)
- `encoding/json` — stdlib, no extra dep needed
- GoReleaser — release tooling (dev/CI only)
