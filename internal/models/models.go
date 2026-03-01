// Package models defines the core data structures for agentscan results and risk scoring.
package models

// Severity represents the risk level of a finding.
type Severity string

const (
	SeverityUncertain Severity = "UNCERTAIN" // check could not complete — unknown risk
	SeverityLow       Severity = "LOW"
	SeverityModerate  Severity = "MODERATE"
	SeverityHigh      Severity = "HIGH"
	SeverityCritical  Severity = "CRITICAL"
)

// Finding represents a single security concern detected during a scan.
// Resource must never contain actual secret values — key names and file paths only.
// Description should always start with "An AI agent running in this shell..."
type Finding struct {
	Scanner     string   `json:"scanner"`
	Resource    string   `json:"resource"`
	Severity    Severity `json:"severity"`
	Description string   `json:"description"`
	Detail      string   `json:"detail,omitempty"`
}

// ScanResult holds the output of a single scanner's execution.
type ScanResult struct {
	ScannerName string    `json:"scanner"`
	Findings    []Finding `json:"findings"`
	Skipped     bool      `json:"skipped"`
	SkipReason  *string   `json:"skip_reason"`
}

// RiskScore holds a computed risk score and its human-readable label.
type RiskScore struct {
	Score float64  `json:"score"`
	Label Severity `json:"label"`
}

// RiskReport is the top-level result of a full agentscan scan.
type RiskReport struct {
	ScanResults    []ScanResult `json:"scan_results"`
	Financial      *RiskScore   `json:"financial"`
	Mutation       *RiskScore   `json:"mutation"`
	SecretExposure *RiskScore   `json:"secret_exposure"`
}
