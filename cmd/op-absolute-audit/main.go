package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	"op-absolute-audit/internal/audit"
	"op-absolute-audit/internal/capture"
	"op-absolute-audit/internal/repo"
	"op-absolute-audit/internal/report"
	"op-absolute-audit/internal/rules"
)

const usage = `Uso:
  op-absolute-audit audit [flags] [URL...]
  op-absolute-audit observe [flags] URL
  op-absolute-audit repo [flags] DIRECTORIO

Ejecutá un subcomando con -h para ver sus opciones.`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		if ctx.Err() != nil {
			os.Exit(130)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Println(usage)
		return nil
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	format := flags.String("format", "text", "formato de reporte: text o json")
	var operation func() (any, error)
	switch args[0] {
	case "audit":
		targetsFile := flags.String("targets", "", "archivo con una URL por línea")
		concurrency := flags.Int("concurrency", 4, "máximo de peticiones simultáneas")
		timeout := flags.Duration("timeout", 10*time.Second, "tiempo máximo por petición")
		operation = func() (any, error) {
			if *concurrency < 1 || *timeout <= 0 {
				return nil, errors.New("concurrency y timeout deben ser positivos")
			}
			targets, err := readTargets(flags.Args(), *targetsFile)
			if err != nil {
				return nil, err
			}
			results := audit.Run(ctx, targets, *concurrency, capture.HTTP(*timeout), rules.Headers{})
			for _, result := range results {
				if result.Error != "" {
					return results, errors.New("al menos una captura HTTP falló")
				}
			}
			return results, nil
		}
	case "observe":
		duration := flags.Duration("duration", 10*time.Second, "duración de la observación desde el inicio de la navegación")
		chrome := flags.String("chrome", defaultChrome(), "ruta al binario de Chrome o Chromium")
		operation = func() (any, error) {
			if flags.NArg() != 1 || *duration <= 0 {
				return nil, errors.New("observe requiere una URL y una duración positiva")
			}
			target, err := capture.ParseTarget(flags.Arg(0))
			if err != nil {
				return nil, err
			}
			return capture.Observe(ctx, *chrome, target, *duration)
		}
	case "repo":
		operation = func() (any, error) {
			if flags.NArg() != 1 {
				return nil, errors.New("repo requiere un directorio")
			}
			result, err := repo.Scan(ctx, flags.Arg(0))
			if err != nil {
				return nil, err
			}
			return result, nil
		}
	default:
		return errors.New(usage)
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *format != "text" && *format != "json" {
		return errors.New("format debe ser text o json")
	}
	result, err := operation()
	if result != nil {
		if writeErr := report.Write(os.Stdout, *format, result); writeErr != nil {
			return writeErr
		}
	}
	return err
}

func defaultChrome() string {
	const mac = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	if _, err := os.Stat(mac); err == nil {
		return mac
	}
	return "chromium"
}

func readTargets(args []string, path string) ([]*url.URL, error) {
	var targets []*url.URL
	for index, raw := range args {
		target, err := capture.ParseTarget(raw)
		if err != nil {
			return nil, fmt.Errorf("argumento %d: %w", index+1, err)
		}
		targets = append(targets, target)
	}
	if path != "" {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		scanner := bufio.NewScanner(file)
		for line := 1; scanner.Scan(); line++ {
			raw := strings.TrimSpace(scanner.Text())
			if raw == "" || strings.HasPrefix(raw, "#") {
				continue
			}
			target, err := capture.ParseTarget(raw)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, line, err)
			}
			targets = append(targets, target)
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
	}
	if len(targets) == 0 {
		return nil, errors.New("indicá al menos una URL")
	}
	return targets, nil
}
