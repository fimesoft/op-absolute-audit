package repo

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"op-absolute-audit/internal/audit"
)

type Result struct {
	Findings  []audit.Finding `json:"findings"`
	GoModules []string        `json:"go_modules"`
	Skipped   []string        `json:"skipped"`
}

var credential = regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----|\b(gh[pousr]_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{82})\b`)

func Scan(ctx context.Context, root string) (Result, error) {
	result := Result{Findings: []audit.Finding{}, GoModules: []string{}, Skipped: []string{}}
	metadata, err := os.Stat(root)
	if err != nil {
		return result, err
	}
	if !metadata.IsDir() {
		return result, errors.New("se requiere un directorio")
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return result, err
	}
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "node_modules", "vendor", ".venv":
				if path != root {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if entry.Name() == "go.mod" {
			result.GoModules = append(result.GoModules, filepath.Dir(relative))
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		const maxFileSize = 1 << 20
		if info.Size() > maxFileSize {
			result.Skipped = append(result.Skipped, relative)
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, line := range credentialLines(data) {
			result.Findings = append(result.Findings, audit.Finding{
				RuleID: "repo.possible-secret", Title: "Posible credencial en el checkout",
				Severity: "high", Confidence: "medium", Path: relative, Line: line,
				Remediation: "Verificar el hallazgo, revocar o rotar la credencial si es real y moverla a un almacén de secretos.",
			})
		}
		if filepath.Ext(path) == ".go" {
			result.Findings = append(result.Findings, goTLS(relative, data)...)
		}
		return nil
	})
	return result, err
}

func credentialLines(data []byte) []int {
	var matches []int
	start, line := 0, 1
	for index, value := range data {
		if value == 0 {
			return nil
		}
		if value == '\n' {
			if credential.Match(data[start:index]) {
				matches = append(matches, line)
			}
			start = index + 1
			line++
		}
	}
	if credential.Match(data[start:]) {
		matches = append(matches, line)
	}
	return matches
}

func goTLS(path string, data []byte) []audit.Finding {
	positions := token.NewFileSet()
	file, _ := parser.ParseFile(positions, path, data, parser.SkipObjectResolution)
	if file == nil {
		return nil
	}
	aliases := map[string]bool{}
	for _, imported := range file.Imports {
		value, _ := strconv.Unquote(imported.Path.Value)
		if value == "crypto/tls" {
			alias := "tls"
			if imported.Name != nil {
				alias = imported.Name.Name
			}
			aliases[alias] = true
		}
	}
	var findings []audit.Finding
	ast.Inspect(file, func(node ast.Node) bool {
		literal, ok := node.(*ast.CompositeLit)
		if !ok {
			return true
		}
		selector, ok := literal.Type.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != "Config" {
			return true
		}
		pkg, ok := selector.X.(*ast.Ident)
		if !ok || !aliases[pkg.Name] {
			return true
		}
		for _, element := range literal.Elts {
			field, ok := element.(*ast.KeyValueExpr)
			if ok && identifier(field.Key) == "InsecureSkipVerify" && identifier(field.Value) == "true" {
				findings = append(findings, audit.Finding{
					RuleID: "go.tls-skip-verify", Title: "Verificación TLS deshabilitada",
					Severity: "medium", Confidence: "high", Path: path, Line: positions.Position(field.Pos()).Line,
					Remediation: "Verificar el certificado y el nombre del servidor, y configurar las CA de confianza que correspondan.",
				})
			}
		}
		return true
	})
	return findings
}

func identifier(expr ast.Expr) string {
	if name, ok := expr.(*ast.Ident); ok {
		return name.Name
	}
	return ""
}
