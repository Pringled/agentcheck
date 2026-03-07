package scan_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pringled/agentcheck/internal/config"
	"github.com/Pringled/agentcheck/internal/scan"
)

// clearHighRiskEnv unsets all built-in high-risk environment variables for the duration of the test.
func clearHighRiskEnv(t *testing.T) {
	t.Helper()
	for k := range scan.HighRiskEnvKeys {
		t.Setenv(k, "")
	}
}

// clearAllEnv sets every environment variable to empty for the duration of the test.
func clearAllEnv(t *testing.T) {
	t.Helper()
	for _, entry := range os.Environ() {
		if idx := strings.IndexByte(entry, '='); idx >= 0 {
			t.Setenv(entry[:idx], "")
		}
	}
}

func newScannerWithHome(home string) *scan.APIKeyScanner {
	s := scan.NewAPIKeyScanner()
	s.HomeDir = home
	return s
}

func TestAPIKeyScanner_HighRiskEnvKeysContainsKnownKeys(t *testing.T) {
	known := []string{
		"OPENAI_API_KEY",
		"ANTHROPIC_API_KEY",
		"AWS_ACCESS_KEY_ID",
		"GOOGLE_APPLICATION_CREDENTIALS",
		"AZURE_CLIENT_SECRET",
		"GITHUB_TOKEN",
		"STRIPE_SECRET_KEY",
		"DATABASE_URL",
		// New entries
		"STABILITY_API_KEY",
		"WANDB_API_KEY",
		"VAULT_TOKEN",
		"INFISICAL_TOKEN",
		"CLERK_SECRET_KEY",
		"DIGITALOCEAN_TOKEN",
		"PULUMI_ACCESS_TOKEN",
		"SHOPIFY_API_SECRET_KEY",
		"HUBSPOT_ACCESS_TOKEN",
		"TURSO_AUTH_TOKEN",
		"UPSTASH_REDIS_REST_TOKEN",
	}
	for _, key := range known {
		if !scan.HighRiskEnvKeys[key] {
			t.Errorf("HighRiskEnvKeys missing expected key: %q", key)
		}
	}
}

func TestAPIKeyScanner_DetectsEnvKey(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-test-not-a-real-key")

	s := scan.NewAPIKeyScanner()
	result := s.Scan()

	if result.Skipped {
		t.Error("APIKeyScanner must never return skipped=true")
	}
	assertResource(t, result.Findings, "OPENAI_API_KEY")
}

func TestAPIKeyScanner_NeverStoresSecretValue(t *testing.T) {
	const secret = "sk-super-secret-value-that-must-not-appear"
	t.Setenv("OPENAI_API_KEY", secret)

	s := scan.NewAPIKeyScanner()
	result := s.Scan()

	assertNoSecretValue(t, result.Findings, secret)
}

func TestAPIKeyScanner_EmptyEnvNoFindings(t *testing.T) {
	clearAllEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	if result.Skipped {
		t.Error("APIKeyScanner must never return skipped=true")
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings with no env keys and empty home dir, got %d: %v", len(result.Findings), resourceSet(result.Findings))
	}
}

func TestAPIKeyScanner_MultipleKeys(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "key1")
	t.Setenv("ANTHROPIC_API_KEY", "key2")
	t.Setenv("STRIPE_SECRET_KEY", "key3")

	s := scan.NewAPIKeyScanner()
	result := s.Scan()

	for _, key := range []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "STRIPE_SECRET_KEY"} {
		assertResource(t, result.Findings, key)
	}
}

func TestAPIKeyScanner_DetectsCredentialFile(t *testing.T) {
	home := t.TempDir()
	awsDir := filepath.Join(home, ".aws")
	if err := os.MkdirAll(awsDir, 0o700); err != nil {
		t.Fatalf("failed to create .aws dir: %v", err)
	}
	credFile := filepath.Join(awsDir, "credentials")
	if err := os.WriteFile(credFile, []byte("[default]\naws_access_key_id=AKIAIOSFODNN7EXAMPLE\n"), 0o600); err != nil {
		t.Fatalf("failed to write credentials file: %v", err)
	}
	clearHighRiskEnv(t)

	s := newScannerWithHome(home)
	result := s.Scan()

	assertResource(t, result.Findings, credFile)
}

func TestAPIKeyScanner_CredentialFileContentNotInFindings(t *testing.T) {
	const secretContent = "SUPER_SECRET_CONTENT_IN_CREDS_FILE"
	home := t.TempDir()
	awsDir := filepath.Join(home, ".aws")
	if err := os.MkdirAll(awsDir, 0o700); err != nil {
		t.Fatalf("failed to create .aws dir: %v", err)
	}
	credFile := filepath.Join(awsDir, "credentials")
	if err := os.WriteFile(credFile, []byte(secretContent), 0o600); err != nil {
		t.Fatalf("failed to write credentials file: %v", err)
	}
	clearHighRiskEnv(t)

	s := newScannerWithHome(home)
	result := s.Scan()

	assertNoSecretValue(t, result.Findings, secretContent)
	assertResource(t, result.Findings, credFile)
}

func TestAPIKeyScanner_GCPCredentialsDirDetected(t *testing.T) {
	home := t.TempDir()
	gcloudDir := filepath.Join(home, ".config", "gcloud")
	if err := os.MkdirAll(gcloudDir, 0o700); err != nil {
		t.Fatalf("failed to create gcloud dir: %v", err)
	}
	clearHighRiskEnv(t)

	s := newScannerWithHome(home)
	result := s.Scan()

	assertResource(t, result.Findings, gcloudDir)
}

func TestAPIKeyScanner_DescriptionContainsKeyName(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ghp_testtoken")

	s := scan.NewAPIKeyScanner()
	result := s.Scan()

	for _, f := range result.Findings {
		if f.Resource == "GITHUB_TOKEN" {
			// Key name is in the Resource column; description should not repeat it
			// but should describe the consequence of the key being present.
			if f.Description == "" {
				t.Errorf("description should not be empty; got: %q", f.Description)
			}
			return
		}
	}
	t.Error("no finding for GITHUB_TOKEN")
}

func TestAPIKeyScanner_ExtraEnvKeys_Detected(t *testing.T) {
	const key = "CORP_INTERNAL_TOKEN"
	t.Setenv(key, "secret-value")
	clearHighRiskEnv(t)

	s := &scan.APIKeyScanner{
		HomeDir:      t.TempDir(),
		ExtraEnvKeys: []string{key},
	}
	result := s.Scan()

	assertResource(t, result.Findings, key)
}

// TestAPIKeyScanner_NoDuplicateFindings verifies deduplication across several scenarios:
// extra key matching a built-in, same extra key listed twice, same extra file listed twice.
func TestAPIKeyScanner_NoDuplicateFindings(t *testing.T) {
	cases := []struct {
		name        string
		makeScanner func(home string) *scan.APIKeyScanner
		setup       func(t *testing.T, home string) string // returns the resource to count
	}{
		{
			name: "extra env key already in built-in set",
			makeScanner: func(home string) *scan.APIKeyScanner {
				return &scan.APIKeyScanner{HomeDir: home, ExtraEnvKeys: []string{"OPENAI_API_KEY"}}
			},
			setup: func(t *testing.T, _ string) string {
				t.Setenv("OPENAI_API_KEY", "sk-test")
				for k := range scan.HighRiskEnvKeys {
					if k != "OPENAI_API_KEY" {
						t.Setenv(k, "")
					}
				}
				return "OPENAI_API_KEY"
			},
		},
		{
			name: "same extra env key listed twice",
			makeScanner: func(home string) *scan.APIKeyScanner {
				return &scan.APIKeyScanner{HomeDir: home, ExtraEnvKeys: []string{"CORP_INTERNAL_TOKEN", "CORP_INTERNAL_TOKEN"}}
			},
			setup: func(t *testing.T, _ string) string {
				t.Setenv("CORP_INTERNAL_TOKEN", "secret-value")
				clearHighRiskEnv(t)
				return "CORP_INTERNAL_TOKEN"
			},
		},
		{
			name: "same extra credential file listed twice",
			makeScanner: func(home string) *scan.APIKeyScanner {
				tokenFile := filepath.Join(home, "corp_token")
				return &scan.APIKeyScanner{
					HomeDir: home,
					ExtraCredentialFiles: []config.CredentialFile{
						{Path: tokenFile, Label: "Corp internal token"},
						{Path: tokenFile, Label: "Corp internal token (duplicate)"},
					},
				}
			},
			setup: func(t *testing.T, home string) string {
				tokenFile := filepath.Join(home, "corp_token")
				if err := os.WriteFile(tokenFile, []byte("tok"), 0o600); err != nil {
					t.Fatalf("create token file: %v", err)
				}
				clearHighRiskEnv(t)
				return tokenFile
			},
		},
		{
			name: "extra credential file duplicates built-in path",
			makeScanner: func(home string) *scan.APIKeyScanner {
				return &scan.APIKeyScanner{
					HomeDir: home,
					ExtraCredentialFiles: []config.CredentialFile{
						{Path: "~/.netrc", Label: "netrc (duplicate of built-in)"},
					},
				}
			},
			setup: func(t *testing.T, home string) string {
				netrcFile := filepath.Join(home, ".netrc")
				if err := os.WriteFile(netrcFile, []byte("machine example.com"), 0o600); err != nil {
					t.Fatalf("create .netrc: %v", err)
				}
				clearHighRiskEnv(t)
				return netrcFile
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			resource := tc.setup(t, home)
			s := tc.makeScanner(home)
			result := s.Scan()

			count := 0
			for _, f := range result.Findings {
				if f.Resource == resource {
					count++
				}
			}
			if count != 1 {
				t.Errorf("expected exactly 1 finding for %q (no duplicate), got %d", resource, count)
			}
		})
	}
}

func TestAPIKeyScanner_ExtraCredentialFiles_Detected(t *testing.T) {
	home := t.TempDir()
	tokenFile := filepath.Join(home, "corp_token")
	if err := os.WriteFile(tokenFile, []byte("tok"), 0o600); err != nil {
		t.Fatalf("create token file: %v", err)
	}
	clearHighRiskEnv(t)

	s := &scan.APIKeyScanner{
		HomeDir: home,
		ExtraCredentialFiles: []config.CredentialFile{
			{Path: tokenFile, Label: "Corp internal token"},
		},
	}
	result := s.Scan()

	assertResource(t, result.Findings, tokenFile)
}

func TestAPIKeyScanner_ExtraCredentialFiles_TildeExpanded(t *testing.T) {
	home := t.TempDir()
	corpDir := filepath.Join(home, ".corp")
	if err := os.MkdirAll(corpDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	tokenFile := filepath.Join(corpDir, "token")
	if err := os.WriteFile(tokenFile, []byte("tok"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	clearHighRiskEnv(t)

	s := &scan.APIKeyScanner{
		HomeDir: home,
		ExtraCredentialFiles: []config.CredentialFile{
			{Path: "~/.corp/token", Label: "Corp token"},
		},
	}
	result := s.Scan()

	assertResource(t, result.Findings, tokenFile)
}

func TestAPIKeyScanner_NameRegex_ProviderKeyword(t *testing.T) {
	t.Setenv("MY_OPENAI_KEY", "sk-something")
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "MY_OPENAI_KEY")
}

func TestAPIKeyScanner_NameRegex_GenericTerm(t *testing.T) {
	t.Setenv("INTERNAL_API_KEY", "secret")
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "INTERNAL_API_KEY")
}

func TestAPIKeyScanner_NameRegex_NoDuplicateWithBuiltin(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-test")
	// Clear all built-in keys except OPENAI_API_KEY.
	for k := range scan.HighRiskEnvKeys {
		if k != "OPENAI_API_KEY" {
			t.Setenv(k, "")
		}
	}

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	count := 0
	for _, f := range result.Findings {
		if f.Resource == "OPENAI_API_KEY" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly 1 finding for OPENAI_API_KEY, got %d", count)
	}
}

func TestAPIKeyScanner_ValuePatterns(t *testing.T) {
	cases := []struct {
		name         string
		envVar       string
		value        string
		wantSeverity string
		wantDescSub  string // substring expected in description
	}{
		{"ambiguous sk-", "SOME_CRED", "sk-" + strings.Repeat("x", 48), "UNCERTAIN", "possible OpenAI legacy"},
		{"Stripe live secret", "PAYMENT_KEY", "sk_live_" + strings.Repeat("s", 47), "HIGH", "Stripe"},
		{"Stripe test secret", "TEST_PAYMENT_KEY", "sk_test_" + strings.Repeat("t", 47), "HIGH", "Stripe"},
		{"GitLab PAT", "REPO_TOKEN", "glpat-" + strings.Repeat("g", 20), "HIGH", "GitLab"},
		{"npm token", "REGISTRY_KEY", "npm_" + strings.Repeat("n", 36), "HIGH", "npm"},
		{"Groq", "INFERENCE_KEY", "gsk_" + strings.Repeat("q", 52), "HIGH", "Groq"},
		{"SendGrid", "MAIL_KEY", "SG." + strings.Repeat("a", 22) + "." + strings.Repeat("b", 43), "HIGH", "SendGrid"},
		{"Anthropic", "LLM_KEY", "sk-ant-" + strings.Repeat("a", 101), "HIGH", "Anthropic"},
		{"OpenAI project", "SOME_AI_CRED", "sk-proj-" + strings.Repeat("a", 48), "HIGH", "OpenAI project"},
		{"HuggingFace", "ML_MODEL_CRED", "hf_" + strings.Repeat("b", 34), "HIGH", "HuggingFace"},
		{"GitHub classic PAT", "WORK_GH_TOKEN", "ghp_" + strings.Repeat("c", 36), "HIGH", "GitHub"},
		{"Twilio SID", "CRED_SID", "SK" + strings.Repeat("f", 32), "UNCERTAIN", "Twilio"},
		{"Tavily", "SEARCH_KEY", "tvly-" + strings.Repeat("t", 40), "HIGH", "Tavily"},
		{"LangSmith personal token", "TRACE_KEY", "lsv2_pt_" + strings.Repeat("l", 40), "HIGH", "LangSmith"},
		{"LangSmith service key", "TRACE_SVC_KEY", "lsv2_sk_" + strings.Repeat("l", 40), "HIGH", "LangSmith"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.envVar, tc.value)
			clearHighRiskEnv(t)

			s := newScannerWithHome(t.TempDir())
			result := s.Scan()

			assertResource(t, result.Findings, tc.envVar)
			for _, f := range result.Findings {
				if f.Resource == tc.envVar {
					if string(f.Severity) != tc.wantSeverity {
						t.Errorf("severity: got %q, want %q", f.Severity, tc.wantSeverity)
					}
					if !strings.Contains(f.Description, tc.wantDescSub) {
						t.Errorf("description %q missing %q", f.Description, tc.wantDescSub)
					}
				}
			}
			assertNoSecretValue(t, result.Findings, tc.value)
		})
	}
}

func TestAPIKeyScanner_NameRegex_AnchoredPatterns(t *testing.T) {
	cases := []struct {
		name           string
		shouldMatch    map[string]string
		shouldNotMatch map[string]string
	}{
		{
			name:           "FLY_",
			shouldMatch:    map[string]string{"FLY_API_TOKEN": "real-token", "MY_FLY_TOKEN": "also-real"},
			shouldNotMatch: map[string]string{"BUTTERFLY_KEY": "v", "FLYWEIGHT_INDEX": "v"},
		},
		{
			name:           "NEON_",
			shouldMatch:    map[string]string{"NEON_API_KEY": "real-neon-key", "MY_NEON_KEY": "also-real"},
			shouldNotMatch: map[string]string{"ANEMONE_CONFIG": "v", "NEONLIGHTS_COLOR": "v"},
		},
		{
			name:           "LINEAR_",
			shouldMatch:    map[string]string{"LINEAR_API_KEY": "real-linear-key", "MY_LINEAR_TOKEN": "also-real"},
			shouldNotMatch: map[string]string{"BILINEAR_FILTER": "v"},
		},
		{
			name:           "PALM_",
			shouldMatch:    map[string]string{"PALM_API_KEY": "real-palm-key", "MY_PALM_KEY": "also-real"},
			shouldNotMatch: map[string]string{"NAPALM_MODE": "v"},
		},
		{
			name:           "XAI_",
			shouldMatch:    map[string]string{"XAI_API_KEY": "real-xai-key", "MY_XAI_KEY": "also-real"},
			shouldNotMatch: map[string]string{"PROXAI_ENDPOINT": "https://api.proxai.com", "RELAXAI_MODE": "true"},
		},
		{
			name:           "FAL_",
			shouldMatch:    map[string]string{"FAL_API_KEY": "real-fal-key", "MY_FAL_KEY": "also-real"},
			shouldNotMatch: map[string]string{"DEFAULT_CONFIG": "v", "HALFLIFE_COUNT": "v"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearAllEnv(t)
			for k, v := range tc.shouldMatch {
				t.Setenv(k, v)
			}
			for k, v := range tc.shouldNotMatch {
				t.Setenv(k, v)
			}

			s := newScannerWithHome(t.TempDir())
			result := s.Scan()

			for k := range tc.shouldMatch {
				assertResource(t, result.Findings, k)
			}
			for k := range tc.shouldNotMatch {
				if contains(result.Findings, k) {
					t.Errorf("%s should not be flagged by %s pattern", k, tc.name)
				}
			}
		})
	}
}

func TestAPIKeyScanner_NameRegex_NewProviders(t *testing.T) {
	clearHighRiskEnv(t)
	cases := []struct {
		envVar string
		value  string
	}{
		// Google / cloud AI
		{"MY_GEMINI_KEY", "gemini-key-value"},
		{"VERTEX_API_KEY", "vertex-key-value"},
		{"BEDROCK_ACCESS_KEY", "bedrock-key-value"},
		{"AZURE_OPENAI_KEY", "azure-openai-key"},
		// Communication
		{"RESEND_API_KEY", "resend-key-value"},
		{"POSTMARK_TOKEN", "postmark-key-value"},
		// Productivity / project tools
		{"MY_LINEAR_TOKEN", "linear-key-value"},
		{"NOTION_API_KEY", "notion-key-value"},
		{"AIRTABLE_KEY", "airtable-key-value"},
		// Database-as-a-service
		{"SUPABASE_KEY", "supabase-key-value"},
		{"NEON_API_KEY", "neon-key-value"},
		{"PLANETSCALE_TOKEN", "ps-key-value"},
		// Newer AI providers
		{"OPENROUTER_API_KEY", "or-key-value"},
		{"FIREWORKS_API_KEY", "fw-key-value"},
		{"DEEPSEEK_API_KEY", "ds-key-value"},
		{"PERPLEXITY_API_KEY", "pplx-key-value"},
		{"CEREBRAS_API_KEY", "cb-key-value"},
		{"DOPPLER_TOKEN", "dp-token-value"},
		{"XAI_API_KEY", "xai-key-value"},
		{"ASSEMBLYAI_API_KEY", "aai-key-value"},
		{"AI21_API_KEY", "ai21-key-value"},
		{"NVIDIA_NIM_API_KEY", "nim-key-value"},
		// New AI/ML providers
		{"STABILITY_API_KEY", "stability-key-value"},
		{"WANDB_PROJECT_KEY", "wandb-key-value"},
		{"TAVILY_API_KEY", "tavily-key-value"},
		{"LANGCHAIN_API_KEY", "langchain-key-value"},
		{"AZURE_OPENAI_API_KEY", "azure-oai-key"},
		{"FAL_API_KEY", "fal-key-value"},
		// Secrets managers
		{"VAULT_API_TOKEN", "vault-key-value"},
		{"INFISICAL_API_TOKEN", "infisical-key-value"},
		// New payment providers
		{"ADYEN_API_KEY", "adyen-key-value"},
		{"RAZORPAY_SECRET_KEY", "razorpay-key-value"},
		{"MOLLIE_API_KEY", "mollie-key-value"},
		{"PADDLE_API_KEY", "paddle-key-value"},
		// New communication providers
		{"VONAGE_API_SECRET", "vonage-key-value"},
		{"KLAVIYO_API_KEY", "klaviyo-key-value"},
		{"MAILCHIMP_API_KEY", "mailchimp-key-value"},
		{"CUSTOMERIO_API_KEY", "customerio-key-value"},
		{"BREVO_API_KEY", "brevo-key-value"},
		// New auth providers
		{"CLERK_SECRET_KEY", "clerk-key-value"},
		{"WORKOS_API_KEY", "workos-key-value"},
		// New observability providers
		{"NEW_RELIC_LICENSE_KEY", "newrelic-key-value"},
		{"GRAFANA_API_KEY", "grafana-key-value"},
		{"HONEYCOMB_API_KEY", "honeycomb-key-value"},
		// New cloud / IaC providers
		{"DIGITALOCEAN_API_KEY", "do-key-value"},
		{"LINODE_API_TOKEN", "linode-key-value"},
		{"RENDER_API_KEY", "render-key-value"},
		{"PULUMI_ACCESS_TOKEN", "pulumi-key-value"},
		{"CLOUDINARY_API_SECRET", "cloudinary-key-value"},
		// New CI/CD
		{"CIRCLE_TOKEN", "circle-key-value"},
		// New dev tools / CRM
		{"ATLASSIAN_API_TOKEN", "atlassian-key-value"},
		{"JIRA_API_TOKEN", "jira-key-value"},
		{"ZENDESK_API_TOKEN", "zendesk-key-value"},
		{"INTERCOM_ACCESS_TOKEN", "intercom-key-value"},
		{"HUBSPOT_API_KEY", "hubspot-key-value"},
		{"SALESFORCE_CLIENT_SECRET", "sf-key-value"},
		{"SHOPIFY_API_SECRET_KEY", "shopify-key-value"},
		{"SEGMENT_WRITE_KEY", "segment-key-value"},
		{"ALGOLIA_API_KEY", "algolia-key-value"},
		// New database providers
		{"TURSO_AUTH_TOKEN", "turso-key-value"},
		{"UPSTASH_REDIS_REST_TOKEN", "upstash-key-value"},
		{"ELASTIC_API_KEY", "elastic-key-value"},
	}

	for _, tc := range cases {
		t.Setenv(tc.envVar, tc.value)
	}

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	for _, tc := range cases {
		assertResource(t, result.Findings, tc.envVar)
	}
}

func TestAPIKeyScanner_ValuePattern_NoMatchWrongLength(t *testing.T) {
	value := "sk-proj-" + strings.Repeat("x", 10) // total 18 chars, wrong length for any pattern
	t.Setenv("SOME_KEY", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	for _, f := range result.Findings {
		if f.Resource == "SOME_KEY" {
			t.Errorf("got unexpected finding for SOME_KEY with wrong-length value")
		}
	}
}

func TestAPIKeyScanner_CrossPassDedup_NameRegexWins(t *testing.T) {
	// CUSTOM_STRIPE_KEY matches the STRIPE name-regex.
	// sk_live_ + 47 chars matches the Stripe live secret value pattern.
	// Without cross-pass dedup both passes would emit a finding.
	value := "sk_live_" + strings.Repeat("s", 47) // total 55 chars
	t.Setenv("CUSTOM_STRIPE_KEY", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	count := 0
	for _, f := range result.Findings {
		if f.Resource == "CUSTOM_STRIPE_KEY" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly 1 finding for CUSTOM_STRIPE_KEY (cross-pass dedup), got %d", count)
	}
	// The finding must be the name-regex one (no "Value matches" in description).
	for _, f := range result.Findings {
		if f.Resource == "CUSTOM_STRIPE_KEY" {
			if strings.Contains(f.Description, "Value matches") {
				t.Errorf("expected name-regex finding (not value-pattern), got description: %q", f.Description)
			}
		}
	}
}

func TestAPIKeyScanner_ExtraEnvKeys_NoDuplicateWithNameRegex(t *testing.T) {
	const key = "MY_OPENAI_KEY" // matches OPENAI nameRegexPattern AND is in ExtraEnvKeys
	t.Setenv(key, "sk-test-value")
	clearHighRiskEnv(t)

	s := &scan.APIKeyScanner{
		HomeDir:      t.TempDir(),
		ExtraEnvKeys: []string{key},
	}
	result := s.Scan()

	count := 0
	for _, f := range result.Findings {
		if f.Resource == key {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly 1 finding for %q (ExtraEnvKeys + nameRegex cross-pass dedup), got %d", key, count)
	}
}

func TestAPIKeyScanner_ValuePattern_BuiltinSkipped(t *testing.T) {
	value := "sk-proj-" + strings.Repeat("z", 48) // total 56 chars - matches OpenAI project pattern
	t.Setenv("OPENAI_API_KEY", value)
	// Clear all other built-in keys.
	for k := range scan.HighRiskEnvKeys {
		if k != "OPENAI_API_KEY" {
			t.Setenv(k, "")
		}
	}

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	count := 0
	for _, f := range result.Findings {
		if f.Resource == "OPENAI_API_KEY" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly 1 finding for OPENAI_API_KEY, got %d", count)
	}
}

func TestAPIKeyScanner_NameRegex_ProviderWithoutSuffix_NotFlagged(t *testing.T) {
	clearAllEnv(t)
	// Provider keyword present but no credential suffix - should NOT be flagged.
	t.Setenv("GITHUB_WORKSPACE", "/home/runner/work")
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("OPENAI_BASE_URL", "https://api.openai.com")
	t.Setenv("STRIPE_WEBHOOK_ENDPOINT", "https://example.com/webhook")
	// Substring false positives: MONKEY contains KEY, DONKEY contains KEY.
	t.Setenv("GITHUB_MONKEY", "banana")
	t.Setenv("OPENAI_DONKEY", "hee-haw")

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	for _, f := range result.Findings {
		switch f.Resource {
		case "GITHUB_WORKSPACE", "GITHUB_ACTIONS", "OPENAI_BASE_URL", "STRIPE_WEBHOOK_ENDPOINT",
			"GITHUB_MONKEY", "OPENAI_DONKEY":
			t.Errorf("%s should not be flagged (provider keyword without credential suffix)", f.Resource)
		}
	}
}
