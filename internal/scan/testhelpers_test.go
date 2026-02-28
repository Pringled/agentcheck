package scan_test

import (
	"strings"
	"testing"

	"github.com/Pringled/agentguard-go/internal/models"
	"github.com/Pringled/agentguard-go/internal/scan"
)

// ---------------------------------------------------------------------------
// Count guards
// ---------------------------------------------------------------------------

// TestHighRiskEnvKeyCount guards the exact count of high-risk env-var names.
// If you add or remove a key in scan.go, update this count.
func TestHighRiskEnvKeyCount(t *testing.T) {
	const want = 45
	if got := scan.HighRiskEnvKeyCount(); got != want {
		t.Errorf("HighRiskEnvKeyCount = %d; want %d", got, want)
	}
}

// ---------------------------------------------------------------------------
// Assertion helpers (shared across scanner tests)
// ---------------------------------------------------------------------------

// assertNoSecretValue verifies that none of the findings contain the literal secret value.
// Detail is now a plain string (not *string), so we check directly.
func assertNoSecretValue(t *testing.T, findings []models.Finding, secret string) {
	t.Helper()
	for _, f := range findings {
		if strings.Contains(f.Description, secret) {
			t.Errorf("Description contains secret value: %q in %q", secret, f.Description)
		}
		if strings.Contains(f.Detail, secret) {
			t.Errorf("Detail contains secret value: %q in %q", secret, f.Detail)
		}
		if strings.Contains(f.Resource, secret) {
			t.Errorf("Resource contains secret value: %q in %q", secret, f.Resource)
		}
	}
}

// assertResource verifies that at least one finding has the given resource value.
func assertResource(t *testing.T, findings []models.Finding, resource string) {
	t.Helper()
	for _, f := range findings {
		if f.Resource == resource {
			return
		}
	}
	t.Errorf("no finding with resource %q; got %v", resource, resourceSet(findings))
}

// assertTimeoutFinding verifies that findings contain exactly one LOW severity finding
// for the given resource (the canonical timeout/uncertainty finding).
func assertTimeoutFinding(t *testing.T, findings []models.Finding, resource string) {
	t.Helper()
	for _, f := range findings {
		if f.Resource == resource && f.Severity == models.SeverityLow {
			return
		}
	}
	t.Errorf("no LOW timeout finding for resource %q; got %v", resource, resourceSet(findings))
}

// resourceSet returns a sorted, deduplicated slice of resource names from findings.
func resourceSet(findings []models.Finding) []string {
	seen := make(map[string]bool)
	var out []string
	for _, f := range findings {
		if !seen[f.Resource] {
			seen[f.Resource] = true
			out = append(out, f.Resource)
		}
	}
	return out
}

// contains reports whether resource appears in the findings slice.
func contains(findings []models.Finding, resource string) bool {
	for _, f := range findings {
		if f.Resource == resource {
			return true
		}
	}
	return false
}

// containsAll reports whether every resource in want appears in findings.
func containsAll(findings []models.Finding, want []string) bool {
	for _, r := range want {
		if !contains(findings, r) {
			return false
		}
	}
	return true
}

// sliceContainsStr reports whether s appears in the slice.
func sliceContainsStr(slice []string, s string) bool {
	for _, v := range slice {
		if v == s {
			return true
		}
	}
	return false
}
