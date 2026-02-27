package orchestrator_test

import (
	"testing"

	"github.com/Pringled/agentguard-go/internal/models"
	"github.com/Pringled/agentguard-go/internal/orchestrator"
	"github.com/Pringled/agentguard-go/internal/scanner"
)

// ---------------------------------------------------------------------------
// Test scanner implementations
// ---------------------------------------------------------------------------

// goodScanner always returns one finding.
type goodScanner struct{}

func (g goodScanner) Scan() models.ScanResult {
	return models.ScanResult{
		ScannerName: "good",
		Findings: []models.Finding{
			{
				Scanner:     "good",
				Resource:    "SOME_KEY",
				Severity:    models.SeverityHigh,
				Description: "An AI agent running in this shell can access SOME_KEY.",
			},
		},
	}
}

// crashingScanner panics unconditionally, simulating an unexpected internal failure.
type crashingScanner struct{}

func (c crashingScanner) Scan() models.ScanResult {
	panic("unexpected internal failure")
}

// Compile-time interface satisfaction checks.
var _ scanner.Scanner = goodScanner{}
var _ scanner.Scanner = crashingScanner{}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestOrchestrator_ReturnsResultsFromGoodScanner(t *testing.T) {
	report := orchestrator.New([]scanner.Scanner{goodScanner{}}).Run()
	var allFindings []models.Finding
	for _, sr := range report.ScanResults {
		allFindings = append(allFindings, sr.Findings...)
	}
	found := false
	for _, f := range allFindings {
		if f.Resource == "SOME_KEY" {
			found = true
			break
		}
	}
	if !found {
		t.Error("Expected finding with resource SOME_KEY in report")
	}
}

func TestOrchestrator_CrashingScannerProducesSkippedResult(t *testing.T) {
	report := orchestrator.New([]scanner.Scanner{crashingScanner{}}).Run()
	if len(report.ScanResults) != 1 {
		t.Fatalf("ScanResults length = %d; want 1", len(report.ScanResults))
	}
	result := report.ScanResults[0]
	if !result.Skipped {
		t.Error("Crashing scanner result must be marked as skipped")
	}
	if result.SkipReason == nil {
		t.Fatal("SkipReason must not be nil for skipped scanner")
	}
	if len(*result.SkipReason) == 0 {
		t.Error("SkipReason must not be empty")
	}
	const wantPrefix = "internal error"
	if len(*result.SkipReason) < len(wantPrefix) || (*result.SkipReason)[:len(wantPrefix)] != wantPrefix {
		t.Errorf("SkipReason = %q; want prefix %q", *result.SkipReason, wantPrefix)
	}
}

func TestOrchestrator_CrashingScannerDoesNotAbortOtherScanners(t *testing.T) {
	report := orchestrator.New([]scanner.Scanner{
		goodScanner{},
		crashingScanner{},
	}).Run()
	if len(report.ScanResults) != 2 {
		t.Fatalf("ScanResults length = %d; want 2", len(report.ScanResults))
	}
	var skipped, good []models.ScanResult
	for _, sr := range report.ScanResults {
		if sr.Skipped {
			skipped = append(skipped, sr)
		} else {
			good = append(good, sr)
		}
	}
	if len(skipped) != 1 {
		t.Errorf("skipped count = %d; want 1", len(skipped))
	}
	if len(good) != 1 {
		t.Errorf("good count = %d; want 1", len(good))
	}
	found := false
	for _, f := range good[0].Findings {
		if f.Resource == "SOME_KEY" {
			found = true
			break
		}
	}
	if !found {
		t.Error("Expected SOME_KEY finding in good scanner result")
	}
}

func TestOrchestrator_EmptyScannerListReturnsZeroScores(t *testing.T) {
	report := orchestrator.New(nil).Run()
	if len(report.ScanResults) != 0 {
		t.Errorf("ScanResults length = %d; want 0", len(report.ScanResults))
	}
	if report.Financial == nil {
		t.Fatal("Financial score must not be nil")
	}
	if report.Financial.Score != 0.0 {
		t.Errorf("Financial.Score = %v; want 0.0", report.Financial.Score)
	}
}
