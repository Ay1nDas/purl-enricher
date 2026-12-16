package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Ay1nDas/purl-enricher/enricher"
)

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("purl-enricher", flag.ContinueOnError)
	fs.SetOutput(stderr)
	offline := fs.Bool("offline", false, "force offline mode (no network calls)")
	live := fs.Bool("live", false, "enable live upstream lookups (overridden by --offline)")
	format := fs.String("format", "table", "output format: table or json")
	fixtures := fs.String("fixtures", "", "fixture snapshot dir (defaults to ./fixtures if present; 'none' disables)")
	ttl := fs.Duration("ttl", 15*time.Minute, "success cache TTL")
	negTTL := fs.Duration("neg-ttl", time.Minute, "negative cache TTL")
	rate := fs.Duration("rate", 25*time.Millisecond, "minimum interval between upstream requests")
	retries := fs.Int("retries", 2, "max retries on HTTP 429/5xx or transport errors")
	input := fs.String("input", "", "input file path (PURL lines or JSON SBOM; defaults to arg or stdin)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *format != "table" && *format != "json" {
		fmt.Fprintf(stderr, "invalid --format %q (use table or json)\n", *format)
		return 2
	}
	isOffline, fixDir := !*live || *offline, *fixtures
	if fixDir == "none" {
		fixDir = ""
	} else if fixDir == "" && isOffline {
		if info, err := os.Stat("fixtures"); err == nil && info.IsDir() {
			fixDir = "fixtures"
		}
	} else if fixDir != "" {
		if info, err := os.Stat(fixDir); err != nil || !info.IsDir() {
			fmt.Fprintf(stderr, "invalid --fixtures directory %q\n", fixDir)
			return 1
		}
	}
	r, path := stdin, *input
	if path == "" && fs.NArg() > 0 {
		path = fs.Arg(0)
	}
	if path != "" && path != "-" {
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintf(stderr, "open input %q: %v\n", path, err)
			return 1
		}
		defer f.Close()
		r = f
	}
	purls, err := enricher.ParseInputs(r)
	if err != nil {
		fmt.Fprintf(stderr, "parse input: %v\n", err)
		return 1
	}
	rep := enricher.NewClient(enricher.Config{
		Offline: isOffline, FixtureDir: fixDir, SuccessTTL: *ttl,
		NegativeTTL: *negTTL, MaxRetries: *retries, RateLimit: *rate,
	}).EnrichAll(context.Background(), purls)
	if *format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return 0
	}
	enricher.FormatTable(stdout, rep)
	return 0
}
