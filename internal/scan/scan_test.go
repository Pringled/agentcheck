package scan_test

import (
	"fmt"
	"testing"

	"github.com/Pringled/agentcheck/internal/models"
	"github.com/Pringled/agentcheck/internal/scan"
)

// goodScanner is a minimal Scanner implementation used in orchestration tests.
type goodScanner struct {
	name     string
	findings []models.Finding
}

func (g goodScanner) Name() string { return g.name }
func (g goodScanner) Scan() models.ScanResult {
	return models.ScanResult{ScannerName: g.name, Findings: g.findings}
}

var _ scan.Scanner = goodScanner{}

// crashingScanner is a Scanner that panics during Scan().
type crashingScanner struct{ name string }

func (c crashingScanner) Name() string { return c.name }
func (c crashingScanner) Scan() models.ScanResult {
	panic(fmt.Sprintf("deliberate crash from %s", c.name))
}

var _ scan.Scanner = crashingScanner{}

func TestBase_DefaultTimeout(t *testing.T) {
	b := scan.NewBase()
	if b.Timeout != scan.DefaultTimeout {
		t.Errorf("Timeout = %v; want %v", b.Timeout, scan.DefaultTimeout)
	}
}

func TestRunCommand_NotFoundBinary(t *testing.T) {
	b := scan.NewBase()
	_, _, rc := b.RunCommand([]string{"__agentcheck_nonexistent_binary__"})
	if rc != scan.RCNotFound {
		t.Errorf("rc = %d; want RCNotFound (%d)", rc, scan.RCNotFound)
	}
}

func TestRunCommand_EmptyCommand(t *testing.T) {
	b := scan.NewBase()
	_, _, rc := b.RunCommand([]string{})
	if rc != scan.RCNotFound {
		t.Errorf("rc = %d; want RCNotFound (%d) for empty command", rc, scan.RCNotFound)
	}
}

func TestRunCommand_SuccessExitZero(t *testing.T) {
	b := scan.NewBase()
	stdout, _, rc := b.RunCommand([]string{"echo", "hello"})
	if rc != 0 {
		t.Errorf("rc = %d; want 0", rc)
	}
	if stdout == "" {
		t.Error("stdout should be non-empty for 'echo hello'")
	}
}

func TestRunCommand_NonZeroExitCode(t *testing.T) {
	b := scan.NewBase()
	_, _, rc := b.RunCommand([]string{"false"})
	if rc == 0 || rc == scan.RCNotFound || rc == scan.RCTimeout {
		t.Errorf("rc = %d; want a real non-zero exit code", rc)
	}
}

func TestToolAvailable_EchoExists(t *testing.T) {
	b := scan.NewBase()
	if !b.ToolAvailable("echo") {
		t.Error("'echo' should be available in PATH")
	}
}

func TestToolAvailable_NonexistentReturnsFalse(t *testing.T) {
	b := scan.NewBase()
	if b.ToolAvailable("__agentcheck_no_such_tool__") {
		t.Error("non-existent tool should return false")
	}
}

func TestRunAll_EmptyListReturnsNoResults(t *testing.T) {
	results := scan.RunAll([]scan.Scanner{})
	if len(results) != 0 {
		t.Errorf("len(results) = %d; want 0", len(results))
	}
}

func TestRunAll_ReturnsResultsFromGoodScanner(t *testing.T) {
	findings := []models.Finding{
		{Scanner: "good", Resource: "res1", Severity: models.SeverityLow, Description: "An AI agent running in this shell has access to res1."},
	}
	scanners := []scan.Scanner{goodScanner{name: "good", findings: findings}}
	results := scan.RunAll(scanners)
	if len(results) != 1 {
		t.Fatalf("len(results) = %d; want 1", len(results))
	}
	if results[0].ScannerName != "good" {
		t.Errorf("ScannerName = %q; want %q", results[0].ScannerName, "good")
	}
	if len(results[0].Findings) != 1 {
		t.Errorf("len(Findings) = %d; want 1", len(results[0].Findings))
	}
}

func TestRunAll_CrashingScannerProducesSkippedResult(t *testing.T) {
	scanners := []scan.Scanner{
		goodScanner{name: "good", findings: nil},
		crashingScanner{name: "crasher"},
	}
	results := scan.RunAll(scanners)
	if len(results) != 2 {
		t.Fatalf("len(results) = %d; want 2", len(results))
	}

	var skipped *models.ScanResult
	for i := range results {
		if results[i].Skipped {
			skipped = &results[i]
		}
	}
	if skipped == nil {
		t.Fatal("expected one skipped result for crashing scanner")
	}
	if skipped.ScannerName != "crasher" {
		t.Errorf("skipped ScannerName = %q; want %q", skipped.ScannerName, "crasher")
	}
	if skipped.SkipReason == nil {
		t.Fatal("SkipReason must not be nil for crashed scanner")
	}
	if *skipped.SkipReason == "" {
		t.Error("SkipReason must not be empty")
	}
}

func TestRunAll_MultipleScannersAllReturnResults(t *testing.T) {
	scanners := []scan.Scanner{
		goodScanner{name: "s1", findings: nil},
		goodScanner{name: "s2", findings: nil},
		goodScanner{name: "s3", findings: nil},
	}
	results := scan.RunAll(scanners)
	if len(results) != 3 {
		t.Errorf("len(results) = %d; want 3", len(results))
	}
}

func f(sev models.Severity) models.Finding {
	return models.Finding{
		Scanner:     "test",
		Resource:    "res",
		Severity:    sev,
		Description: "An AI agent running in this shell can access res.",
	}
}

func result(findings ...models.Finding) models.ScanResult {
	return models.ScanResult{ScannerName: "test", Findings: findings}
}

func skippedResult(name string) models.ScanResult {
	reason := "binary not found"
	return models.ScanResult{ScannerName: name, Skipped: true, SkipReason: &reason}
}

func TestSummarise(t *testing.T) {
	cases := []struct {
		name  string
		input []models.ScanResult
		want  models.Summary
	}{
		{
			name:  "nil input",
			input: nil,
			want:  models.Summary{},
		},
		{
			name:  "mixed severities",
			input: []models.ScanResult{result(f(models.SeverityCritical), f(models.SeverityHigh), f(models.SeverityModerate), f(models.SeverityLow))},
			want:  models.Summary{Critical: 1, High: 1, Moderate: 1, Low: 1, ConfirmedTotal: 4, ScannersTotal: 1},
		},
		{
			name:  "uncertain excluded from confirmed total",
			input: []models.ScanResult{result(f(models.SeverityUncertain), f(models.SeverityHigh))},
			want:  models.Summary{High: 1, Uncertain: 1, ConfirmedTotal: 1, ScannersTotal: 1},
		},
		{
			name:  "all uncertain gives confirmed total zero",
			input: []models.ScanResult{result(f(models.SeverityUncertain), f(models.SeverityUncertain))},
			want:  models.Summary{Uncertain: 2, ConfirmedTotal: 0, ScannersTotal: 1},
		},
		{
			name:  "skipped scanners counted separately",
			input: []models.ScanResult{result(f(models.SeverityHigh)), skippedResult("aws"), skippedResult("gcp")},
			want:  models.Summary{High: 1, ConfirmedTotal: 1, ScannersTotal: 3, ScannersSkipped: 2},
		},
		{
			name:  "no findings all scanners run",
			input: []models.ScanResult{result(), result()},
			want:  models.Summary{ScannersTotal: 2},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scan.Summarise(tc.input)
			if got != tc.want {
				t.Errorf("Summarise() =\n  %+v\nwant\n  %+v", got, tc.want)
			}
		})
	}
}
