package scanners_test

import (
	"slices"
	"strings"
)

// contains reports whether substr appears in s (case-sensitive).
func contains(s, substr string) bool {
	return strings.Contains(s, substr)
}

// containsAll reports whether every element of substrs appears in s (case-sensitive).
func containsAll(s string, substrs ...string) bool {
	for _, sub := range substrs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}

// sliceContainsStr reports whether elem is in slice.
func sliceContainsStr(slice []string, elem string) bool {
	return slices.Contains(slice, elem)
}
