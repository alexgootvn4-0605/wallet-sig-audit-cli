package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("wallet-sig-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)

	target := fs.String("path", ".", "Go file or directory tree to scan")
	format := fs.String("format", "text", "Output format: text or json")
	includeTests := fs.Bool("include-tests", false, "Include *_test.go files in scan")
	failOnFinding := fs.Bool("fail-on-finding", true, "Exit with code 1 when one or more findings are detected")
	showVersion := fs.Bool("version", false, "Print version and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "wallet-sig-audit v%s\n", version)
		return 0
	}

	// Support positional path argument if -path was not explicitly overridden.
	scanTarget := *target
	if fs.NArg() > 0 && *target == "." {
		scanTarget = fs.Arg(0)
	}

	res, err := ScanPath(scanTarget, ScanConfig{IncludeTests: *includeTests})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	switch *format {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintf(stderr, "error encoding json: %v\n", err)
			return 2
		}
	case "text":
		printTextReport(stdout, res)
	default:
		fmt.Fprintf(stderr, "error: unsupported format %q (expected text or json)\n", *format)
		return 2
	}

	if *failOnFinding && len(res.Findings) > 0 {
		return 1
	}
	return 0
}

func printTextReport(w io.Writer, res ScanResult) {
	fmt.Fprintf(w, "wallet-sig-audit v%s — scanned %d Go file(s) in %s\n", version, res.FilesScanned, res.Target)
	if len(res.Findings) == 0 {
		fmt.Fprintln(w, "OK: 0 cryptographic verification anti-patterns found.")
		return
	}

	for _, f := range res.Findings {
		fmt.Fprintf(w, "[%s] %s %s:%d:%d", f.Severity, f.RuleID, f.File, f.Line, f.Column)
		if f.Function != "" {
			fmt.Fprintf(w, " (%s)", f.Function)
		}
		fmt.Fprintf(w, "\n  %s\n", f.Message)
		if f.Snippet != "" {
			fmt.Fprintf(w, "  > %s\n", f.Snippet)
		}
	}
	fmt.Fprintf(w, "\nFound %d issue(s).\n", len(res.Findings))
}
