// Package models defines the core data structures for agentcheck results.
package models

import "strings"

// Severity represents the risk level of a finding.
type Severity string

const (
	SeverityUncertain Severity = "UNCERTAIN" // check could not complete; unknown risk
	SeverityLow       Severity = "LOW"
	SeverityModerate  Severity = "MODERATE"
	SeverityHigh      Severity = "HIGH"
	SeverityCritical  Severity = "CRITICAL"
)

// ParseSeverity validates and converts a severity string to a Severity value.
// Input is case-insensitive. Returns an error for unrecognised values.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(s) {
	case "low":
		return SeverityLow, nil
	case "moderate":
		return SeverityModerate, nil
	case "high":
		return SeverityHigh, nil
	case "critical":
		return SeverityCritical, nil
	default:
		return "", &UnknownSeverityError{Value: s}
	}
}

// ParseSeverityOrModerate converts a severity string to a Severity value.
// If the value is unrecognised or empty, it defaults to MODERATE.
// Use this for optional config fields where omission means "use the default".
func ParseSeverityOrModerate(s string) Severity {
	sev, err := ParseSeverity(s)
	if err != nil {
		return SeverityModerate
	}
	return sev
}

// Rank returns the numeric rank of a severity (higher = more severe).
// UNCERTAIN is not rankable for CI purposes and returns -1.
func (s Severity) Rank() int {
	switch s {
	case SeverityLow:
		return 1
	case SeverityModerate:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	default:
		return -1 // UNCERTAIN: not ranked for CI
	}
}

// UnknownSeverityError is returned by ParseSeverity for unrecognised values.
type UnknownSeverityError struct {
	Value string
}

func (e *UnknownSeverityError) Error() string {
	return "unknown severity: " + e.Value
}

// Finding represents a single security concern detected during a scan.
// Resource must never contain actual secret values; key names and file paths only.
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

// Summary holds objective counts derived from all scan results.
// These are counts of actual findings, not computed scores.
// ConfirmedTotal is critical+high+moderate+low; UNCERTAIN findings are excluded
// because they represent incomplete checks rather than confirmed findings.
type Summary struct {
	Critical        int `json:"critical"`
	High            int `json:"high"`
	Moderate        int `json:"moderate"`
	Low             int `json:"low"`
	Uncertain       int `json:"uncertain"`
	ConfirmedTotal  int `json:"confirmed_total"`
	ScannersTotal   int `json:"scanners_total"`
	ScannersSkipped int `json:"scanners_skipped"`
}

// RiskReport is the top-level result of a full agentcheck scan.
// Summary is declared first so that JSON encoding emits "summary" before "scan_results".
type RiskReport struct {
	Summary     Summary      `json:"summary"`
	ScanResults []ScanResult `json:"scan_results"`
}
