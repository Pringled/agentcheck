// Package orchestrator runs all AgentGuard scanners concurrently and aggregates results.
package orchestrator

import (
	"fmt"
	"sync"

	"github.com/Pringled/agentguard/internal/models"
	"github.com/Pringled/agentguard/internal/scanner"
	"github.com/Pringled/agentguard/internal/scoring"
)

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

// runScanner executes a single scanner, recovering from any panic.
// It returns either the scanner's ScanResult or a skipped ScanResult on failure.
func runScanner(sc scanner.Scanner) (result models.ScanResult) {
	scannerName := fmt.Sprintf("%T", sc)

	defer func() {
		if r := recover(); r != nil {
			skipReason := fmt.Sprintf("internal error: %T: %v", r, r)
			result = models.ScanResult{
				ScannerName: scannerName,
				Skipped:     true,
				SkipReason:  &skipReason,
			}
		}
	}()

	return sc.Scan()
}
