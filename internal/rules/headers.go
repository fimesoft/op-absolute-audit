package rules

import (
	"mime"
	"strings"

	"op-absolute-audit/internal/audit"
)

type Headers struct{}

func (Headers) Evaluate(snapshot audit.Snapshot) []audit.Finding {
	var findings []audit.Finding
	if strings.HasPrefix(snapshot.URL, "https://") && snapshot.Headers.Get("Strict-Transport-Security") == "" {
		findings = append(findings, headerFinding("http.hsts-missing", "Falta Strict-Transport-Security", "Configurar HSTS con un max-age apropiado."))
	}
	contentType, _, _ := mime.ParseMediaType(snapshot.Headers.Get("Content-Type"))
	if snapshot.Status >= 200 && snapshot.Status < 300 && (contentType == "text/html" || contentType == "application/xhtml+xml") {
		if !strings.EqualFold(strings.TrimSpace(snapshot.Headers.Get("X-Content-Type-Options")), "nosniff") {
			findings = append(findings, headerFinding("http.nosniff-missing", "Falta X-Content-Type-Options: nosniff", "Enviar X-Content-Type-Options con el valor nosniff."))
		}
		frameOption := strings.ToUpper(strings.TrimSpace(snapshot.Headers.Get("X-Frame-Options")))
		if frameOption != "DENY" && frameOption != "SAMEORIGIN" && !hasFrameAncestors(snapshot) {
			findings = append(findings, headerFinding("http.framing-policy-missing", "Falta una política explícita de framing", "Definir frame-ancestors en Content-Security-Policy según los orígenes permitidos."))
		}
	}
	return findings
}

func hasFrameAncestors(snapshot audit.Snapshot) bool {
	for _, policy := range snapshot.Headers.Values("Content-Security-Policy") {
		for _, directive := range strings.FieldsFunc(policy, func(r rune) bool { return r == ';' || r == ',' }) {
			fields := strings.Fields(directive)
			if len(fields) > 1 && strings.EqualFold(fields[0], "frame-ancestors") {
				return true
			}
		}
	}
	return false
}

func headerFinding(id, title, remediation string) audit.Finding {
	return audit.Finding{RuleID: id, Title: title, Severity: "low", Confidence: "high", Remediation: remediation}
}
