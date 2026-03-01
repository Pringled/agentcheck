package output

import (
	"encoding/json"
	"io"
	"os"

	"github.com/Pringled/agentscan/internal/models"
)

type jsonSummary struct {
	Critical        int `json:"critical"`
	High            int `json:"high"`
	Moderate        int `json:"moderate"`
	Low             int `json:"low"`
	Uncertain       int `json:"uncertain"`
	ConfirmedTotal  int `json:"confirmed_total"`
	ScannersTotal   int `json:"scanners_total"`
	ScannersSkipped int `json:"scanners_skipped"`
}

type jsonFinding struct {
	Resource    string `json:"resource"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Detail      string `json:"detail,omitempty"`
}

type jsonScanResult struct {
	Scanner    string        `json:"scanner"`
	Skipped    bool          `json:"skipped"`
	SkipReason *string       `json:"skip_reason"`
	Findings   []jsonFinding `json:"findings"`
}

type jsonReport struct {
	Summary     jsonSummary      `json:"summary"`
	ScanResults []jsonScanResult `json:"scan_results"`
}

// JSONFormatter renders scan results as JSON.
type JSONFormatter struct {
	// Out is the writer to render to. Defaults to os.Stdout when nil.
	Out io.Writer
}

// Render writes the scan report as indented JSON to the configured writer.
func (f JSONFormatter) Render(report models.RiskReport) error {
	w := f.Out
	if w == nil {
		w = os.Stdout
	}

	s := report.Summary
	data := jsonReport{
		Summary: jsonSummary{
			Critical:        s.Critical,
			High:            s.High,
			Moderate:        s.Moderate,
			Low:             s.Low,
			Uncertain:       s.Uncertain,
			ConfirmedTotal:  s.ConfirmedTotal,
			ScannersTotal:   s.ScannersTotal,
			ScannersSkipped: s.ScannersSkipped,
		},
		ScanResults: make([]jsonScanResult, 0, len(report.ScanResults)),
	}

	for _, sr := range report.ScanResults {
		findings := make([]jsonFinding, 0, len(sr.Findings))
		for _, finding := range sr.Findings {
			findings = append(findings, jsonFinding{
				Resource:    finding.Resource,
				Severity:    string(finding.Severity),
				Description: finding.Description,
				Detail:      finding.Detail,
			})
		}
		data.ScanResults = append(data.ScanResults, jsonScanResult{
			Scanner:    sr.ScannerName,
			Skipped:    sr.Skipped,
			SkipReason: sr.SkipReason,
			Findings:   findings,
		})
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(data)
}
