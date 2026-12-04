package report

import (
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"

	"op-absolute-audit/internal/audit"
	"op-absolute-audit/internal/capture"
	"op-absolute-audit/internal/repo"
)

func Write(out io.Writer, format string, result any) error {
	if format == "json" {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(result)
	}
	table := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	switch value := result.(type) {
	case []audit.Endpoint:
		for _, endpoint := range value {
			if endpoint.Error != "" {
				fmt.Fprintf(table, "%s\tError: %s\n", endpoint.URL, endpoint.Error)
				continue
			}
			fmt.Fprintf(table, "%s\tHTTP %d\t%d hallazgo(s)\n", endpoint.URL, endpoint.Status, len(endpoint.Findings))
			for _, finding := range endpoint.Findings {
				printFinding(table, finding)
			}
		}
	case capture.Traffic:
		fmt.Fprintln(table, "MÉTODO\tESTADO\tTIPO\tURL")
		for _, request := range value.Requests {
			status := request.Error
			if request.Status != 0 {
				status = fmt.Sprint(request.Status)
			}
			if status == "" {
				status = "pendiente"
			}
			fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", request.Method, status, request.Type, request.URL)
		}
		if value.Truncated {
			fmt.Fprintln(table, "Se alcanzó el límite de solicitudes registradas.")
		}
	case repo.Result:
		fmt.Fprintf(table, "%d hallazgo(s)\n", len(value.Findings))
		for _, finding := range value.Findings {
			fmt.Fprintf(table, "%q:%d", finding.Path, finding.Line)
			printFinding(table, finding)
		}
		for _, module := range value.GoModules {
			fmt.Fprintf(table, "Módulo Go detectado: %q\n", module)
		}
		for _, path := range value.Skipped {
			fmt.Fprintf(table, "Archivo omitido por tamaño: %q\n", path)
		}
	}
	return table.Flush()
}

func printFinding(out io.Writer, finding audit.Finding) {
	fmt.Fprintf(out, "\t%s\t%s\t%s\n", finding.Severity, finding.Title, finding.Remediation)
}
