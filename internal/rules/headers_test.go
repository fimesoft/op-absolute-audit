package rules

import (
	"net/http"
	"testing"

	"op-absolute-audit/internal/audit"
)

func TestHeadersRespectResponseContext(t *testing.T) {
	tests := []struct {
		name        string
		url         string
		contentType string
		csp         string
		want        int
	}{
		{"HTTPS API", "https://example.test", "application/json", "", 1},
		{"HTML with framing policy", "http://example.test", "text/html; charset=utf-8", "default-src 'self'; frame-ancestors 'none'", 1},
		{"HTML without policy", "http://example.test", "text/html", "", 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			headers := make(http.Header)
			headers.Set("Content-Type", tc.contentType)
			headers.Set("Content-Security-Policy", tc.csp)
			findings := (Headers{}).Evaluate(audit.Snapshot{URL: tc.url, Status: 200, Headers: headers})
			if len(findings) != tc.want {
				t.Fatalf("got %v, want %d findings", findings, tc.want)
			}
		})
	}
}
