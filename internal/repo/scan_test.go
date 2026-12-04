package repo

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanReportsLocationsWithoutCredentialValues(t *testing.T) {
	root := t.TempDir()
	source := "package test\nimport transport \"crypto/tls\"\nvar config = transport.Config{InsecureSkipVerify: true}\n"
	secret := "ghp_" + strings.Repeat("x", 36)
	for name, data := range map[string]string{"main.go": source, ".env": "TOKEN=" + secret} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 2 {
		t.Fatalf("unexpected findings: %v", result.Findings)
	}
	if result.Findings[0].Line != 1 || result.Findings[1].Line != 3 {
		t.Fatalf("unexpected locations: %v", result.Findings)
	}
	for _, finding := range result.Findings {
		if strings.Contains(finding.Title+finding.Remediation, secret) {
			t.Fatal("report disclosed a credential")
		}
	}
}
