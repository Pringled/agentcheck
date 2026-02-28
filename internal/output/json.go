package output

import (
	"encoding/json"
	"io"
	"os"

	"github.com/Pringled/agentguard-go/internal/models"
)

// jsonScore is the JSON representation of a RiskScore.
type jsonScore struct {
	Score float64 `json:"score"`
	Label string  `json:"label"`
}

// jsonFinding is the JSON representation of a Finding.
type jsonFinding struct {
	Resource    string `json:"resource"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Detail      string `json:"detail,omitempty"`
}

// jsonScanResult is the JSON representation of a ScanResult.
type jsonScanResult struct {
	Scanner    string        `json:"scanner"`
	Skipped    bool          `json:"skipped"`
	SkipReason *string       `json:"skip_reason"`
	Findings   []jsonFinding `json:"findings"`
}

// jsonReport is the top-level JSON output structure.
type jsonReport struct {
	Scores      map[string]*jsonScore `json:"scores"`
	ScanResults []jsonScanResult      `json:"scan_results"`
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

	data := jsonReport{
		Scores: map[string]*jsonScore{
			"financial":       toJSONScore(report.Financial),
			"mutation":        toJSONScore(report.Mutation),
			"secret_exposure": toJSONScore(report.SecretExposure),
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

func toJSONScore(s *models.RiskScore) *jsonScore {
	if s == nil {
		return nil
	}
	return &jsonScore{Score: s.Score, Label: string(s.Label)}
}
