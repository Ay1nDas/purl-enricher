package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Ay1nDas/purl-enricher/enricher"
)

func TestCLIOfflineJSONAndNoFixturesTable(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"--offline", "--fixtures", "../../fixtures", "--format", "json", "../../samples/sbom.cdx.json"},
		strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("CLI exited %d: %s", code, errBuf.String())
	}
	var rep enricher.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if rep.Mode != "offline" || rep.TotalPackages != 5 {
		t.Fatalf("unexpected CLI report: mode=%s total=%d", rep.Mode, rep.TotalPackages)
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"--offline", "--fixtures", "none", "--format", "table"},
		strings.NewReader("pkg:npm/next@14.2.3\n"), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "offline_no_snapshot") {
		t.Fatalf("expected offline_no_snapshot table output, code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	code = run([]string{"--format", "xml"}, strings.NewReader(""), &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 for bad format, got %d", code)
	}
}
