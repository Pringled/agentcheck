package output_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Pringled/agentguard-go/internal/models"
	"github.com/Pringled/agentguard-go/internal/output"
	"github.com/Pringled/agentguard-go/internal/scoring"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func makeReport(findings ...models.Finding) models.RiskReport {
	var results []models.ScanResult
	if len(findings) > 0 {
		results = []models.ScanResult{{
			ScannerName: "test",
			Findings:    findings,
		}}
	}
	return scoring.RiskScorer{}.Compute(results)
}

func finding(resource, scanner string, sev models.Severity) models.Finding {
	return models.Finding{
		Scanner:     scanner,
		Resource:    resource,
		Severity:    sev,
		Description: "An AI agent running in this shell can access " + resource + ".",
	}
}

func skipReason(s string) *string { return &s }

// ---------------------------------------------------------------------------
// JSON formatter
// ---------------------------------------------------------------------------

func TestJSONFormatter_TopLevelKeys(t *testing.T) {
	var buf bytes.Buffer
	report := makeReport()
	if err := (output.JSONFormatter{Out: &buf}).Render(report); err != nil {
		t.Fatalf("Render error: %v", err)
	}
	var obj map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &obj); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, buf.String())
	}
	if _, ok := obj["scores"]; !ok {
		t.Error("JSON missing top-level 'scores' key")
	}
	if _, ok := obj["scan_results"]; !ok {
		t.Error("JSON missing top-level 'scan_results' key")
	}
}

func TestJSONFormatter_ScoresShape(t *testing.T) {
	var buf bytes.Buffer
	report := makeReport(finding("OPENAI_API_KEY", "api_keys", models.SeverityHigh))
	if err := (output.JSONFormatter{Out: &buf}).Render(report); err != nil {
		t.Fatalf("Render error: %v", err)
	}
	var obj struct {
		Scores map[string]struct {
			Score float64 `json:"score"`
			Label string  `json:"label"`
		} `json:"scores"`
	}
	if err := json.Unmarshal(buf.Bytes(), &obj); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, key := range []string{"financial", "mutation", "secret_exposure"} {
		if _, ok := obj.Scores[key]; !ok {
			t.Errorf("scores missing key %q", key)
		}
	}
}

func TestJSONFormatter_FindingFields(t *testing.T) {
	var buf bytes.Buffer
	report := makeReport(finding("STRIPE_SECRET_KEY", "api_keys", models.SeverityHigh))
	if err := (output.JSONFormatter{Out: &buf}).Render(report); err != nil {
		t.Fatalf("Render error: %v", err)
	}
	var obj struct {
		ScanResults []struct {
			Findings []struct {
				Resource    string  `json:"resource"`
				Severity    string  `json:"severity"`
				Description string  `json:"description"`
				Detail      *string `json:"detail"`
			} `json:"findings"`
		} `json:"scan_results"`
	}
	if err := json.Unmarshal(buf.Bytes(), &obj); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(obj.ScanResults) == 0 || len(obj.ScanResults[0].Findings) == 0 {
		t.Fatal("expected at least one finding in JSON output")
	}
	f := obj.ScanResults[0].Findings[0]
	if f.Resource != "STRIPE_SECRET_KEY" {
		t.Errorf("resource = %q; want STRIPE_SECRET_KEY", f.Resource)
	}
	if f.Severity != "HIGH" {
		t.Errorf("severity = %q; want HIGH", f.Severity)
	}
}

func TestJSONFormatter_NoANSICodes(t *testing.T) {
	var buf bytes.Buffer
	report := makeReport(finding("OPENAI_API_KEY", "api_keys", models.SeverityCritical))
	if err := (output.JSONFormatter{Out: &buf}).Render(report); err != nil {
		t.Fatalf("Render error: %v", err)
	}
	// ANSI escape sequences start with ESC (0x1b)
	if strings.ContainsRune(buf.String(), '\x1b') {
		t.Error("JSON output must not contain ANSI escape codes")
	}
}

func TestJSONFormatter_SkippedScanner(t *testing.T) {
	reason := "internal error: RuntimeError: boom"
	report := models.RiskReport{
		ScanResults: []models.ScanResult{{
			ScannerName: "aws",
			Skipped:     true,
			SkipReason:  &reason,
		}},
		Financial:      &models.RiskScore{Score: 0, Label: models.SeverityLow},
		Mutation:       &models.RiskScore{Score: 0, Label: models.SeverityLow},
		SecretExposure: &models.RiskScore{Score: 0, Label: models.SeverityLow},
	}
	var buf bytes.Buffer
	if err := (output.JSONFormatter{Out: &buf}).Render(report); err != nil {
		t.Fatalf("Render error: %v", err)
	}
	var obj struct {
		ScanResults []struct {
			Skipped    bool    `json:"skipped"`
			SkipReason *string `json:"skip_reason"`
		} `json:"scan_results"`
	}
	if err := json.Unmarshal(buf.Bytes(), &obj); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(obj.ScanResults) == 0 {
		t.Fatal("expected scan_results in JSON")
	}
	if !obj.ScanResults[0].Skipped {
		t.Error("skipped must be true")
	}
	if obj.ScanResults[0].SkipReason == nil || *obj.ScanResults[0].SkipReason != reason {
		t.Errorf("skip_reason = %v; want %q", obj.ScanResults[0].SkipReason, reason)
	}
}

// ---------------------------------------------------------------------------
// Markdown formatter
// ---------------------------------------------------------------------------

func TestMarkdownFormatter_Heading(t *testing.T) {
	var buf bytes.Buffer
	report := makeReport()
	(output.MarkdownFormatter{Out: &buf}).Render(report)
	if !strings.Contains(buf.String(), "# AgentGuard Scan Report") {
		t.Error("Markdown output missing heading '# AgentGuard Scan Report'")
	}
}

func TestMarkdownFormatter_RiskScoresSection(t *testing.T) {
	var buf bytes.Buffer
	report := makeReport()
	(output.MarkdownFormatter{Out: &buf}).Render(report)
	out := buf.String()
	if !strings.Contains(out, "## Risk Scores") {
		t.Error("Markdown missing '## Risk Scores' section")
	}
	if !strings.Contains(out, "| Dimension | Score | Level |") {
		t.Error("Markdown missing score table header")
	}
	for _, dim := range []string{"Financial", "Mutation", "Secret Exposure"} {
		if !strings.Contains(out, dim) {
			t.Errorf("Markdown missing score dimension %q", dim)
		}
	}
}

func TestMarkdownFormatter_FindingsSection(t *testing.T) {
	var buf bytes.Buffer
	report := makeReport(finding("OPENAI_API_KEY", "api_keys", models.SeverityHigh))
	(output.MarkdownFormatter{Out: &buf}).Render(report)
	out := buf.String()
	if !strings.Contains(out, "## Findings") {
		t.Error("Markdown missing '## Findings' section")
	}
	if !strings.Contains(out, "| Scanner | Resource | Severity | Description |") {
		t.Error("Markdown missing findings table header")
	}
	if !strings.Contains(out, "OPENAI_API_KEY") {
		t.Error("Markdown missing finding resource")
	}
}

func TestMarkdownFormatter_NoFindings(t *testing.T) {
	var buf bytes.Buffer
	report := makeReport()
	(output.MarkdownFormatter{Out: &buf}).Render(report)
	if !strings.Contains(buf.String(), "*No findings*") {
		t.Error("Markdown must show '*No findings*' placeholder when there are no findings")
	}
}

func TestMarkdownFormatter_SkippedScannersSection(t *testing.T) {
	reason := "binary not found"
	report := models.RiskReport{
		ScanResults: []models.ScanResult{{
			ScannerName: "aws",
			Skipped:     true,
			SkipReason:  &reason,
		}},
		Financial:      &models.RiskScore{Score: 0, Label: models.SeverityLow},
		Mutation:       &models.RiskScore{Score: 0, Label: models.SeverityLow},
		SecretExposure: &models.RiskScore{Score: 0, Label: models.SeverityLow},
	}
	var buf bytes.Buffer
	(output.MarkdownFormatter{Out: &buf}).Render(report)
	out := buf.String()
	if !strings.Contains(out, "## Skipped Scanners") {
		t.Error("Markdown must show '## Skipped Scanners' when scanners were skipped")
	}
	if !strings.Contains(out, "binary not found") {
		t.Error("Markdown skipped section must include skip reason")
	}
}

func TestMarkdownFormatter_NoSkippedSection_WhenNoneSkipped(t *testing.T) {
	var buf bytes.Buffer
	report := makeReport(finding("OPENAI_API_KEY", "api_keys", models.SeverityHigh))
	(output.MarkdownFormatter{Out: &buf}).Render(report)
	if strings.Contains(buf.String(), "## Skipped Scanners") {
		t.Error("Markdown must NOT show '## Skipped Scanners' when no scanners were skipped")
	}
}

func TestMarkdownFormatter_EscapesPipeInResource(t *testing.T) {
	f := models.Finding{
		Scanner:     "test",
		Resource:    "foo|bar",
		Severity:    models.SeverityHigh,
		Description: "An AI agent running in this shell can access foo|bar.",
	}
	report := makeReport(f)
	var buf bytes.Buffer
	(output.MarkdownFormatter{Out: &buf}).Render(report)
	if strings.Contains(buf.String(), "foo|bar") && !strings.Contains(buf.String(), `foo\|bar`) {
		t.Error("pipe characters in resource must be escaped as \\| in Markdown")
	}
}

func TestMarkdownFormatter_NoANSICodes(t *testing.T) {
	var buf bytes.Buffer
	report := makeReport(finding("OPENAI_API_KEY", "api_keys", models.SeverityCritical))
	(output.MarkdownFormatter{Out: &buf}).Render(report)
	if strings.ContainsRune(buf.String(), '\x1b') {
		t.Error("Markdown output must not contain ANSI escape codes")
	}
}

// ---------------------------------------------------------------------------
// Table formatter (smoke tests — visual output; no ANSI check since color.NoColor may be off)
// ---------------------------------------------------------------------------

func TestTableFormatter_NoFindings(t *testing.T) {
	var buf bytes.Buffer
	report := makeReport()
	(output.TableFormatter{Out: &buf}).Render(report)
	out := buf.String()
	if !strings.Contains(out, "No findings") {
		t.Error("table output must mention 'No findings' when no findings present")
	}
}

func TestTableFormatter_WithFindings_ContainsSummary(t *testing.T) {
	var buf bytes.Buffer
	report := makeReport(finding("OPENAI_API_KEY", "api_keys", models.SeverityHigh))
	(output.TableFormatter{Out: &buf}).Render(report)
	out := buf.String()
	if !strings.Contains(out, "Risk Summary") {
		t.Error("table output must contain 'Risk Summary'")
	}
	if !strings.Contains(out, "Financial") {
		t.Error("table output must contain 'Financial' score line")
	}
}

func TestTableFormatter_RecommendationCritical(t *testing.T) {
	// roles/owner + AdministratorAccess → mutation score >= 8 → HIGH recommendation
	var buf bytes.Buffer
	report := makeReport(
		finding("roles/owner", "gcp", models.SeverityHigh),
		finding("AdministratorAccess", "aws", models.SeverityHigh),
	)
	(output.TableFormatter{Out: &buf}).Render(report)
	if !strings.Contains(buf.String(), "Action required") {
		t.Error("expected 'Action required' recommendation for HIGH/CRITICAL score")
	}
}

func TestTableFormatter_RecommendationLow(t *testing.T) {
	var buf bytes.Buffer
	report := makeReport()
	(output.TableFormatter{Out: &buf}).Render(report)
	if !strings.Contains(buf.String(), "safe") {
		t.Error("expected safe recommendation for zero scores")
	}
}
