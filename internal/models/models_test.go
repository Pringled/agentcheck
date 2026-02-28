package models_test

import (
	"testing"

	"github.com/Pringled/agentguard-go/internal/models"
)

func TestSeverityValues(t *testing.T) {
	cases := []struct {
		sev      models.Severity
		expected string
	}{
		{models.SeverityLow, "LOW"},
		{models.SeverityModerate, "MODERATE"},
		{models.SeverityHigh, "HIGH"},
		{models.SeverityCritical, "CRITICAL"},
	}
	for _, c := range cases {
		if string(c.sev) != c.expected {
			t.Errorf("expected %q, got %q", c.expected, string(c.sev))
		}
	}
}

func TestFindingDefaults(t *testing.T) {
	f := models.Finding{
		Scanner:     "aws",
		Resource:    "AdministratorAccess",
		Severity:    models.SeverityHigh,
		Description: "An AI agent running in this shell has AdministratorAccess.",
	}
	if f.Detail != "" {
		t.Error("Detail should default to empty string")
	}
	if f.Resource == "" {
		t.Error("Resource must not be empty")
	}
}

func TestFindingResourceNeverContainsSecretValue(t *testing.T) {
	// Ensure we can construct a Finding with only the key name, not the value.
	secretValue := "sk-supersecret-value-12345"
	keyName := "OPENAI_API_KEY"

	f := models.Finding{
		Scanner:     "api_keys",
		Resource:    keyName,
		Severity:    models.SeverityHigh,
		Description: "An AI agent running in this shell has access to OPENAI_API_KEY.",
	}

	if f.Resource == secretValue {
		t.Error("Resource must not contain the actual secret value")
	}
	if f.Resource != keyName {
		t.Errorf("Resource should be the key name %q, got %q", keyName, f.Resource)
	}
}

func TestScanResultDefaults(t *testing.T) {
	sr := models.ScanResult{
		ScannerName: "local",
		Findings:    []models.Finding{},
	}
	if sr.Skipped {
		t.Error("Skipped should default to false")
	}
	if sr.SkipReason != nil {
		t.Error("SkipReason should default to nil")
	}
}

func TestScanResultSkipped(t *testing.T) {
	reason := "aws CLI not found"
	sr := models.ScanResult{
		ScannerName: "aws",
		Findings:    []models.Finding{},
		Skipped:     true,
		SkipReason:  &reason,
	}
	if !sr.Skipped {
		t.Error("Skipped should be true")
	}
	if *sr.SkipReason != reason {
		t.Errorf("SkipReason should be %q, got %q", reason, *sr.SkipReason)
	}
}

func TestRiskScoreFields(t *testing.T) {
	rs := models.RiskScore{Score: 7.5, Label: models.SeverityHigh}
	if rs.Score != 7.5 {
		t.Errorf("expected score 7.5, got %f", rs.Score)
	}
	if rs.Label != models.SeverityHigh {
		t.Errorf("expected label HIGH, got %s", rs.Label)
	}
}

func TestRiskReportDefaults(t *testing.T) {
	rr := models.RiskReport{ScanResults: []models.ScanResult{}}
	if rr.Financial != nil {
		t.Error("Financial should default to nil")
	}
	if rr.Mutation != nil {
		t.Error("Mutation should default to nil")
	}
	if rr.SecretExposure != nil {
		t.Error("SecretExposure should default to nil")
	}
}
