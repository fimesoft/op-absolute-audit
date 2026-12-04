package audit

import "net/http"

type Snapshot struct {
	URL     string
	Status  int
	Headers http.Header
}

type Finding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Confidence  string `json:"confidence"`
	Title       string `json:"title"`
	Remediation string `json:"remediation"`
	Path        string `json:"path,omitempty"`
	Line        int    `json:"line,omitempty"`
}

type Rule interface {
	Evaluate(Snapshot) []Finding
}
