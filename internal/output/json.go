package output

import (
	"encoding/json"
	"io"
	"os"

	"github.com/Pringled/agentcheck/internal/models"
)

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
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(report)
}
