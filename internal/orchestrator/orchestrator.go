// Package orchestrator runs all AgentGuard scanners concurrently and aggregates results.
package orchestrator

import (
	"fmt"
	"sync"

	"github.com/Pringled/agentguard-go/internal/models"
	"github.com/Pringled/agentguard-go/internal/scanner"
	"github.com/Pringled/agentguard-go/internal/scoring"
)

// Namer is an optional interface that scanners may implement to expose their
// canonical ID. The orchestrator uses this for panic-fallback ScanResult names
// instead of the unstable %T format.
type Namer interface {
	ScannerName() string
}

// ScanOrchestrator runs all registered scanners concurrently via goroutines.
type ScanOrchestrator struct {
	scanners []scanner.Scanner
}

// New returns a ScanOrchestrator that will run the provided scanners.
func New(scanners []scanner.Scanner) *ScanOrchestrator {
	return &ScanOrchestrator{scanners: scanners}
}

// Run executes all scanners concurrently and returns an aggregated RiskReport.
//
// A scanner that panics or returns an error is recorded as a skipped ScanResult
// with skip_reason set to "internal error: <type>: <msg>". Other scanners are
// unaffected and continue to run.
func (o *ScanOrchestrator) Run() models.RiskReport {
	results := make([]models.ScanResult, len(o.scanners))
	var wg sync.WaitGroup

	for i, s := range o.scanners {
		wg.Add(1)
		go func(idx int, sc scanner.Scanner) {
			defer wg.Done()
			results[idx] = runScanner(sc)
		}(i, s)
	}

	wg.Wait()

	scorer := scoring.RiskScorer{}
	return scorer.Compute(results)
}

// scannerID returns the canonical scanner name for use in fallback ScanResults.
// If the scanner implements Namer, its ScannerName() is used; otherwise falls
// back to the Go type string (e.g. *scanners.AWSScanner) as a last resort.
func scannerID(sc scanner.Scanner) string {
	if n, ok := sc.(Namer); ok {
		return n.ScannerName()
	}
	return fmt.Sprintf("%T", sc)
}

// runScanner executes a single scanner, recovering from any panic.
// It returns either the scanner's ScanResult or a skipped ScanResult on failure.
func runScanner(sc scanner.Scanner) (result models.ScanResult) {
	name := scannerID(sc)

	defer func() {
		if r := recover(); r != nil {
			skipReason := fmt.Sprintf("internal error: %T: %v", r, r)
			result = models.ScanResult{
				ScannerName: name,
				Skipped:     true,
				SkipReason:  &skipReason,
			}
		}
	}()

	return sc.Scan()
}
