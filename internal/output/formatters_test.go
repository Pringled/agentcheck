package output_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Pringled/agentcheck/internal/models"
	"github.com/Pringled/agentcheck/internal/output"
	"github.com/Pringled/agentcheck/internal/scan"
)

// makeReport builds a RiskReport from zero or more findings, computing the Summary.
func makeReport(findings ...models.Finding) models.RiskReport {
	var results []models.ScanResult
	if len(findings) > 0 {
		results = []models.ScanResult{{
			ScannerName: "test",
			Findings:    findings,
		}}
	}
	return models.RiskReport{
		ScanResults: results,
		Summary:     scan.Summarise(results),
	}
}

func finding(resource, scanner string, sev models.Severity) models.Finding {
	return models.Finding{
		Scanner:     scanner,
		Resource:    resource,
		Severity:    sev,
		Description: "An AI agent running in this shell can access " + resource + ".",
	}
}

// renderJSON renders report through JSONFormatter and returns the raw JSON bytes.
func renderJSON(t *testing.T, report models.RiskReport) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := (output.JSONFormatter{Out: &buf}).Render(report); err != nil {
		t.Fatalf("JSONFormatter.Render error: %v", err)
	}
	return buf.Bytes()
}

func TestJSONFormatter_TopLevelKeys(t *testing.T) {
	raw := renderJSON(t, makeReport())
	var obj map[string]interface{}
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, raw)
	}
	for _, key := range []string{"summary", "scan_results"} {
		if _, ok := obj[key]; !ok {
			t.Errorf("JSON missing top-level key %q", key)
		}
	}
}

func TestJSONFormatter_SummaryShape(t *testing.T) {
	raw := renderJSON(t, makeReport(
		finding("OPENAI_API_KEY", "api_keys", models.SeverityHigh),
		finding("STRIPE_SECRET_KEY", "api_keys", models.SeverityCritical),
	))
	var obj struct {
		Summary struct {
			Critical        int `json:"critical"`
			High            int `json:"high"`
			Moderate        int `json:"moderate"`
			Low             int `json:"low"`
			Uncertain       int `json:"uncertain"`
			ConfirmedTotal  int `json:"confirmed_total"`
			ScannersTotal   int `json:"scanners_total"`
			ScannersSkipped int `json:"scanners_skipped"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	s := obj.Summary
	if s.Critical != 1 {
		t.Errorf("summary.critical = %d; want 1", s.Critical)
	}
	if s.High != 1 {
		t.Errorf("summary.high = %d; want 1", s.High)
	}
	if s.ConfirmedTotal != 2 {
		t.Errorf("summary.confirmed_total = %d; want 2", s.ConfirmedTotal)
	}
	if s.ScannersTotal != 1 {
		t.Errorf("summary.scanners_total = %d; want 1", s.ScannersTotal)
	}
}

func TestJSONFormatter_SummaryUncertainNotInConfirmedTotal(t *testing.T) {
	raw := renderJSON(t, makeReport(finding("docker", "local", models.SeverityUncertain)))
	var obj struct {
		Summary struct {
			Uncertain      int `json:"uncertain"`
			ConfirmedTotal int `json:"confirmed_total"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if obj.Summary.Uncertain != 1 {
		t.Errorf("summary.uncertain = %d; want 1", obj.Summary.Uncertain)
	}
	if obj.Summary.ConfirmedTotal != 0 {
		t.Errorf("summary.confirmed_total = %d; want 0 (uncertain not counted)", obj.Summary.ConfirmedTotal)
	}
}

func TestJSONFormatter_FindingFields(t *testing.T) {
	raw := renderJSON(t, makeReport(finding("STRIPE_SECRET_KEY", "api_keys", models.SeverityHigh)))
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
	if err := json.Unmarshal(raw, &obj); err != nil {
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

func TestJSONFormatter_SkippedScanner(t *testing.T) {
	reason := "internal error: RuntimeError: boom"
	report := models.RiskReport{
		ScanResults: []models.ScanResult{{
			ScannerName: "aws",
			Skipped:     true,
			SkipReason:  &reason,
		}},
		Summary: models.Summary{ScannersTotal: 1, ScannersSkipped: 1},
	}
	raw := renderJSON(t, report)
	var obj struct {
		Summary struct {
			ScannersSkipped int `json:"scanners_skipped"`
		} `json:"summary"`
		ScanResults []struct {
			Skipped    bool    `json:"skipped"`
			SkipReason *string `json:"skip_reason"`
		} `json:"scan_results"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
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
	if obj.Summary.ScannersSkipped != 1 {
		t.Errorf("summary.scanners_skipped = %d; want 1", obj.Summary.ScannersSkipped)
	}
}

func TestJSONFormatter_NoANSICodes(t *testing.T) {
	raw := renderJSON(t, makeReport(finding("OPENAI_API_KEY", "api_keys", models.SeverityCritical)))
	if strings.ContainsRune(string(raw), '\x1b') {
		t.Error("JSON output must not contain ANSI escape codes")
	}
}

// renderMarkdown renders report through MarkdownFormatter and returns the output string.
func renderMarkdown(t *testing.T, report models.RiskReport) string {
	t.Helper()
	var buf bytes.Buffer
	(output.MarkdownFormatter{Out: &buf}).Render(report)
	return buf.String()
}

func TestMarkdownFormatter_NoANSICodes(t *testing.T) {
	out := renderMarkdown(t, makeReport(finding("OPENAI_API_KEY", "api_keys", models.SeverityCritical)))
	if strings.ContainsRune(out, '\x1b') {
		t.Error("Markdown output must not contain ANSI escape codes")
	}
}

func TestMarkdownFormatter_Structure(t *testing.T) {
	out := renderMarkdown(t, makeReport(finding("OPENAI_API_KEY", "api_keys", models.SeverityHigh)))
	for _, want := range []string{
		"# agentcheck report",
		"## Summary",
		"## Findings",
		"| Scanner | Resource | Severity | Description |",
		"OPENAI_API_KEY",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Markdown missing %q", want)
		}
	}
	for _, dim := range []string{"Critical", "High", "Moderate", "Low"} {
		if !strings.Contains(out, dim) {
			t.Errorf("Markdown missing severity row %q", dim)
		}
	}
}

func TestMarkdownFormatter_SummaryCountsCorrect(t *testing.T) {
	out := renderMarkdown(t, makeReport(
		finding("OPENAI_API_KEY", "api_keys", models.SeverityHigh),
		finding("STRIPE_SECRET_KEY", "api_keys", models.SeverityCritical),
	))
	if !strings.Contains(out, "| Critical | 1 |") {
		t.Error("Markdown summary must show '| Critical | 1 |'")
	}
	if !strings.Contains(out, "| High | 1 |") {
		t.Error("Markdown summary must show '| High | 1 |'")
	}
	if !strings.Contains(out, "**2 confirmed findings**") {
		t.Error("Markdown summary must show '**2 confirmed findings**'")
	}
}

func TestMarkdownFormatter_NoFindings(t *testing.T) {
	if !strings.Contains(renderMarkdown(t, makeReport()), "*No findings*") {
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
		Summary: models.Summary{ScannersTotal: 1, ScannersSkipped: 1},
	}
	out := renderMarkdown(t, report)
	if !strings.Contains(out, "## Skipped Scanners") {
		t.Error("Markdown must show '## Skipped Scanners' when scanners were skipped")
	}
	if !strings.Contains(out, "binary not found") {
		t.Error("Markdown skipped section must include skip reason")
	}
}

func TestMarkdownFormatter_NoSkippedSection_WhenNoneSkipped(t *testing.T) {
	out := renderMarkdown(t, makeReport(finding("OPENAI_API_KEY", "api_keys", models.SeverityHigh)))
	if strings.Contains(out, "## Skipped Scanners") {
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
	out := renderMarkdown(t, makeReport(f))
	if strings.Contains(out, "foo|bar") && !strings.Contains(out, `foo\|bar`) {
		t.Error("pipe characters in resource must be escaped as \\| in Markdown")
	}
}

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
	if !strings.Contains(out, "Summary") {
		t.Error("table output must contain 'Summary'")
	}
	if !strings.Contains(out, "scanners:") {
		t.Error("table output must contain 'scanners:'")
	}
}
func TestTableFormatter_SummaryShowsSeverityCounts(t *testing.T) {
	var buf bytes.Buffer
	report := makeReport(
		finding("OPENAI_API_KEY", "api_keys", models.SeverityCritical),
		finding("STRIPE_SECRET_KEY", "api_keys", models.SeverityHigh),
	)
	(output.TableFormatter{Out: &buf}).Render(report)
	out := buf.String()
	if !strings.Contains(out, "critical") {
		t.Error("table summary must show 'critical' count")
	}
	if !strings.Contains(out, "high") {
		t.Error("table summary must show 'high' count")
	}
}

func TestTableFormatter_SummaryShowsScannerNames(t *testing.T) {
	var buf bytes.Buffer
	reason := "binary not found"
	report := models.RiskReport{
		ScanResults: []models.ScanResult{
			{ScannerName: "api_keys", Findings: []models.Finding{finding("OPENAI_API_KEY", "api_keys", models.SeverityHigh)}},
			{ScannerName: "aws", Skipped: true, SkipReason: &reason},
		},
		Summary: scan.Summarise([]models.ScanResult{
			{ScannerName: "api_keys", Findings: []models.Finding{finding("OPENAI_API_KEY", "api_keys", models.SeverityHigh)}},
			{ScannerName: "aws", Skipped: true, SkipReason: &reason},
		}),
	}
	(output.TableFormatter{Out: &buf}).Render(report)
	out := buf.String()
	if !strings.Contains(out, "scanners: api_keys") {
		t.Errorf("table summary must list run scanner names, got:\n%s", out)
	}
	if !strings.Contains(out, "skipped: aws") {
		t.Errorf("table summary must list skipped scanner names, got:\n%s", out)
	}
}
