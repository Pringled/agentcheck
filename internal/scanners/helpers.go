package scanners

// strPtr returns a pointer to the given string (helper for optional string fields).
func strPtr(s string) *string { return &s }

// ScannerName implements orchestrator.Namer for each scanner, returning the
// canonical scanner ID used in ScanResult.ScannerName. This ensures that
// panic-recovery fallbacks in the orchestrator use stable names rather than
// Go type strings (e.g. "*scanners.AWSScanner").

func (s *AWSScanner) ScannerName() string    { return "aws" }
func (s *AzureScanner) ScannerName() string  { return "azure" }
func (s *GCPScanner) ScannerName() string    { return "gcp" }
func (s *APIKeyScanner) ScannerName() string { return "api_keys" }
func (s *LocalScanner) ScannerName() string  { return "local" }
