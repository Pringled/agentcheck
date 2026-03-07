// Package scan defines the Scanner interface, Base helper, RunAll orchestrator,
// sentinel return codes, and shared credential data used by all agentcheck scanners.
package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"time"

	"github.com/Pringled/agentcheck/internal/models"
)

// Sentinel return codes for RunCommand.
const (
	RCNotFound = -1 // binary not found in PATH
	RCTimeout  = -2 // command exceeded timeout
)

// DefaultTimeout is the default command execution timeout.
const DefaultTimeout = 10 * time.Second

// maxConcurrency caps the number of goroutines that may run subprocesses in
// parallel within a single scanner (e.g. GCP project IAM checks, AWS profile checks).
// Prevents unbounded subprocess fan-out in large orgs.
const maxConcurrency = 10

// Scanner is the interface that every agentcheck scanner must implement.
type Scanner interface {
	Name() string
	Scan() models.ScanResult
}

// Base provides shared helpers for running subprocesses and checking tool availability.
// Embed this in concrete scanner structs.
type Base struct {
	Timeout time.Duration
}

// NewBase returns a Base with the default command timeout.
func NewBase() Base {
	return Base{Timeout: DefaultTimeout}
}

// RunCommand executes cmd and returns (stdout, stderr, returncode).
//
// Return code semantics:
//   - RCNotFound (-1): binary not found in PATH
//   - RCTimeout  (-2): command exceeded timeout
//   - any other value: the actual process exit code
func (b Base) RunCommand(cmd []string) (stdout, stderr string, rc int) {
	if len(cmd) == 0 {
		return "", "empty command", RCNotFound
	}

	timeout := b.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	//nolint:gosec // cmd is constructed internally by scanners, not from user input
	c := exec.CommandContext(ctx, cmd[0], cmd[1:]...)
	c.Stdin = nil // equivalent to stdin=subprocess.DEVNULL

	var outBuf, errBuf bytes.Buffer
	c.Stdout = &outBuf
	c.Stderr = &errBuf

	err := c.Run()

	if ctx.Err() == context.DeadlineExceeded {
		return "", fmt.Sprintf("Command timed out after %s", timeout), RCTimeout
	}

	if err != nil {
		// Check if the binary was not found
		if isNotFound(err) {
			return "", fmt.Sprintf("Command not found: %s", cmd[0]), RCNotFound
		}
		// Non-zero exit code: return the actual exit code
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return outBuf.String(), errBuf.String(), exitErr.ExitCode()
		}
		// Other error (e.g. permission denied)
		return "", err.Error(), 1
	}

	return outBuf.String(), errBuf.String(), 0
}

// ToolAvailable reports whether name is available in PATH.
func (b Base) ToolAvailable(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// isNotFound returns true when the error indicates the executable was not found.
func isNotFound(err error) bool {
	if err == nil {
		return false
	}
	var execErr *exec.Error
	return errors.As(err, &execErr) && execErr.Err == exec.ErrNotFound
}

// RunAll executes all scanners concurrently and returns an aggregated slice of ScanResults.
//
// A scanner that panics is recorded as a skipped ScanResult with skip_reason set to
// "internal error: <type>: <msg>". Other scanners are unaffected.
func RunAll(scanners []Scanner) []models.ScanResult {
	results := make([]models.ScanResult, len(scanners))
	var wg sync.WaitGroup

	for i, s := range scanners {
		wg.Add(1)
		go func(idx int, sc Scanner) {
			defer wg.Done()
			results[idx] = runScanner(sc)
		}(i, s)
	}

	wg.Wait()
	return results
}

// runScanner executes a single scanner, recovering from any panic.
func runScanner(sc Scanner) (result models.ScanResult) {
	name := sc.Name()

	defer func() {
		if r := recover(); r != nil {
			skipReason := fmt.Sprintf("internal error: %T: %v", r, r)
			result = models.ScanResult{
				ScannerName: name,
				Skipped:     true,
				SkipReason:  &skipReason,
			}
		}
	}()

	return sc.Scan()
}

// K8SProdPatterns is the set of substrings that identify a Kubernetes context as production.
var K8SProdPatterns = []string{"prod", "production", "prd", "live"}

// HighRiskEnvKeys is the set of environment variable names that indicate
// high-value credentials are present in the shell. Values are NEVER read or logged;
// only the key name is used.
var HighRiskEnvKeys = map[string]bool{
	// AI / ML inference
	"OPENAI_API_KEY":       true,
	"ANTHROPIC_API_KEY":    true,
	"COHERE_API_KEY":       true,
	"MISTRAL_API_KEY":      true,
	"REPLICATE_API_KEY":    true,
	"HUGGINGFACE_TOKEN":    true,
	"HF_TOKEN":             true, // Hugging Face canonical short name (used by huggingface-hub)
	"TOGETHER_API_KEY":     true,
	"GROQ_API_KEY":         true,
	"VOYAGE_API_KEY":       true,
	"ELEVEN_LABS_API_KEY":  true,
	"PINECONE_API_KEY":     true,
	"STABILITY_API_KEY":    true, // Stability AI — pay-per-image generation
	"WANDB_API_KEY":        true, // Weights & Biases — model/experiment data
	"TAVILY_API_KEY":       true, // Tavily search — widely used in LangChain/LangGraph agents
	"LANGCHAIN_API_KEY":    true, // LangSmith tracing (LangChain ecosystem)
	"AZURE_OPENAI_API_KEY": true, // Azure OpenAI — distinct from service principal creds
	"FAL_KEY":              true, // fal.ai — GPU inference, financial risk
	"NVIDIA_API_KEY":       true, // NVIDIA NIM — enterprise GPU inference

	// Cloud: env-based credentials
	"AWS_ACCESS_KEY_ID":              true,
	"AWS_SECRET_ACCESS_KEY":          true,
	"AWS_SESSION_TOKEN":              true,
	"GOOGLE_APPLICATION_CREDENTIALS": true,
	"AZURE_CLIENT_SECRET":            true,
	"AZURE_CLIENT_ID":                true,
	"AZURE_TENANT_ID":                true,

	// Secrets managers (key to all other secrets)
	"VAULT_TOKEN":              true, // HashiCorp Vault — grants access to all managed secrets
	"OP_SERVICE_ACCOUNT_TOKEN": true, // 1Password Connect service account
	"OP_CONNECT_TOKEN":         true, // 1Password Connect API token
	"INFISICAL_TOKEN":          true, // Infisical secrets manager

	// Source control & CI/CD
	"GITHUB_TOKEN":           true,
	"GITLAB_TOKEN":           true,
	"BITBUCKET_APP_PASSWORD": true,
	"NPM_TOKEN":              true,
	"PYPI_API_TOKEN":         true,
	"CIRCLE_TOKEN":           true, // CircleCI — CI supply chain attack surface

	// Payment
	"STRIPE_SECRET_KEY":     true,
	"BRAINTREE_PRIVATE_KEY": true,
	"PAYPAL_CLIENT_SECRET":  true,
	"SQUARE_ACCESS_TOKEN":   true,
	"ADYEN_API_KEY":         true, // Adyen — enterprise e-commerce payments
	"RAZORPAY_KEY_SECRET":   true, // Razorpay — dominant in South/SE Asia
	"MOLLIE_API_KEY":        true, // Mollie — dominant in EU
	"PADDLE_API_KEY":        true, // Paddle — SaaS billing

	// Messaging & comms (can exfiltrate data or send spam at scale)
	"TWILIO_AUTH_TOKEN":  true,
	"SENDGRID_API_KEY":   true,
	"MAILGUN_API_KEY":    true,
	"SLACK_BOT_TOKEN":    true,
	"DISCORD_BOT_TOKEN":  true,
	"VONAGE_API_SECRET":  true, // Vonage/Nexmo — SMS/voice telephony
	"KLAVIYO_API_KEY":    true, // Klaviyo — e-commerce email, customer PII
	"MAILCHIMP_API_KEY":  true, // Mailchimp — customer lists, PII
	"CUSTOMERIO_API_KEY": true, // Customer.io — behavioral marketing, PII
	"BREVO_API_KEY":      true, // Brevo (Sendinblue) — EU email, PII

	// Identity & auth
	"OKTA_API_TOKEN":      true,
	"AUTH0_CLIENT_SECRET": true,
	"CLERK_SECRET_KEY":    true, // Clerk — popular Next.js auth, auth bypass risk
	"WORKOS_API_KEY":      true, // WorkOS — enterprise SSO

	// Observability
	"DATADOG_API_KEY":       true,
	"SENTRY_AUTH_TOKEN":     true,
	"NEW_RELIC_LICENSE_KEY": true, // New Relic — APM data, log exfil
	"NEW_RELIC_API_KEY":     true, // New Relic user/account API key
	"GRAFANA_API_KEY":       true, // Grafana Cloud
	"GRAFANA_TOKEN":         true, // Grafana Cloud access policy token
	"HONEYCOMB_API_KEY":     true, // Honeycomb — trace data

	// Cloud / hosting / IaC
	"VERCEL_TOKEN":          true,
	"NETLIFY_AUTH_TOKEN":    true,
	"CLOUDFLARE_API_TOKEN":  true,
	"HEROKU_API_KEY":        true,
	"RAILWAY_TOKEN":         true,
	"FLY_API_TOKEN":         true,
	"DIGITALOCEAN_TOKEN":    true, // DigitalOcean — full infra control
	"DO_API_TOKEN":          true, // DigitalOcean alternative env var name
	"LINODE_TOKEN":          true, // Linode/Akamai — full infra control
	"RENDER_API_KEY":        true, // Render — deploy platform access
	"PULUMI_ACCESS_TOKEN":   true, // Pulumi — IaC state = all infra secrets
	"TFE_TOKEN":             true, // Terraform Cloud — IaC state
	"CLOUDINARY_API_SECRET": true, // Cloudinary — media storage

	// Databases (connection strings often embed credentials)
	"DATABASE_URL":              true,
	"MONGODB_URI":               true,
	"REDIS_URL":                 true,
	"MONGODB_ATLAS_PRIVATE_KEY": true, // MongoDB Atlas admin API (separate from connection string)
	"TURSO_AUTH_TOKEN":          true, // Turso — SQLite-at-edge DB access
	"UPSTASH_REDIS_REST_TOKEN":  true, // Upstash — serverless Redis/Kafka
	"ELASTIC_API_KEY":           true, // Elasticsearch — data exfil risk
	"ELASTIC_CLOUD_API_KEY":     true, // Elastic Cloud management API

	// CRM / e-commerce / dev tools
	"ATLASSIAN_API_TOKEN":      true, // Atlassian/Jira — project data, PII
	"JIRA_API_TOKEN":           true, // Jira alternative env var
	"HUBSPOT_ACCESS_TOKEN":     true, // HubSpot CRM — customer PII + sales data
	"SALESFORCE_CLIENT_SECRET": true, // Salesforce — enterprise CRM
	"SHOPIFY_API_SECRET_KEY":   true, // Shopify — store orders, customer PII
	"ZENDESK_API_TOKEN":        true, // Zendesk — customer support PII
	"INTERCOM_ACCESS_TOKEN":    true, // Intercom — customer chat PII
	"SEGMENT_WRITE_KEY":        true, // Segment — all customer behavioral events
	"ALGOLIA_API_KEY":          true, // Algolia — search index admin access
}

// Summarise computes a Summary from a slice of ScanResults.
// UNCERTAIN findings contribute to the uncertain count but not to findings_total,
// since they represent incomplete checks rather than confirmed findings.
func Summarise(results []models.ScanResult) models.Summary {
	s := models.Summary{
		ScannersTotal:   len(results),
		ScannersSkipped: 0,
	}
	for _, r := range results {
		if r.Skipped {
			s.ScannersSkipped++
			continue
		}
		for _, f := range r.Findings {
			switch f.Severity {
			case models.SeverityCritical:
				s.Critical++
				s.ConfirmedTotal++
			case models.SeverityHigh:
				s.High++
				s.ConfirmedTotal++
			case models.SeverityModerate:
				s.Moderate++
				s.ConfirmedTotal++
			case models.SeverityLow:
				s.Low++
				s.ConfirmedTotal++
			case models.SeverityUncertain:
				s.Uncertain++
				// not counted in ConfirmedTotal: uncertain = incomplete check, not confirmed finding
			}
		}
	}
	return s
}

// skipped returns a skipped ScanResult with the given reason.
func skipped(name, reason string) models.ScanResult {
	return models.ScanResult{ScannerName: name, Skipped: true, SkipReason: strPtr(reason)}
}

// strPtr returns a pointer to s.
func strPtr(s string) *string { return &s }
