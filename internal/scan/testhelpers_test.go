package scan_test

import (
	"strings"
	"testing"

	"github.com/Pringled/agentcheck/internal/models"
)

// assertNoSecretValue verifies that none of the findings contain the literal secret value.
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

// assertTimeoutFinding verifies that findings contain an UNCERTAIN severity finding
// for the given resource (the canonical timeout/uncertainty finding).
func assertTimeoutFinding(t *testing.T, findings []models.Finding, resource string) {
	t.Helper()
	for _, f := range findings {
		if f.Resource == resource && f.Severity == models.SeverityUncertain {
			return
		}
	}
	t.Errorf("no UNCERTAIN timeout finding for resource %q; got %v", resource, resourceSet(findings))
}

// resourceSet returns a deduplicated slice of resource names from findings.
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
