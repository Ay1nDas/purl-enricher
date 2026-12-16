package enricher

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCachingSuccessAndNegativeTTL(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/systems/GO/packages/github.com/gin-gonic/gin":
			_, _ = w.Write([]byte(`{"versions":[{"versionKey":{"version":"v1.10.0"},"isDefault":true}]}`))
		case "/systems/NPM/packages/missing":
			w.WriteHeader(http.StatusNotFound)
		case "/systems/PYPI/packages/throttled":
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	c := NewClient(Config{
		SuccessTTL: 10 * time.Minute, NegativeTTL: 1 * time.Minute,
		MaxRetries: 0, RateLimit: -1, DepsDevBaseURL: srv.URL, EOLBaseURL: srv.URL,
		Now: func() time.Time { return now },
	})
	ctx := context.Background()

	p, _ := ParsePURL("pkg:golang/github.com/gin-gonic/gin@v1.9.1")
	v1 := c.fetchVersionSignal(ctx, p)
	if v1.Status != StatusEvaluated || v1.IsStale == nil || !*v1.IsStale || v1.Cached {
		t.Fatalf("unexpected first version signal: %+v", v1)
	}
	v2 := c.fetchVersionSignal(ctx, p)
	if !v2.Cached || hits.Load() != 1 {
		t.Fatalf("expected cache hit with 1 upstream call, got cached=%v hits=%d", v2.Cached, hits.Load())
	}

	now = now.Add(11 * time.Minute)
	v3 := c.fetchVersionSignal(ctx, p)
	if v3.Cached || hits.Load() != 2 {
		t.Fatalf("expected TTL expiry refresh, got cached=%v hits=%d", v3.Cached, hits.Load())
	}

	// 404 is StatusUnknown ("not_found"), negative-cached for NegativeTTL.
	miss, _ := ParsePURL("pkg:npm/missing@1.0.0")
	m1 := c.fetchVersionSignal(ctx, miss)
	m2 := c.fetchVersionSignal(ctx, miss)
	if m1.Status != StatusUnknown || m1.IsStale != nil || m1.Reason != "not_found" || !m2.Cached || hits.Load() != 3 {
		t.Fatalf("negative cache 404 failed: m1=%+v m2=%+v hits=%d", m1, m2, hits.Load())
	}

	// 429 is StatusNotEvaluated ("rate_limited", distinct from unknown/false) and negative-cached.
	rl, _ := ParsePURL("pkg:pypi/throttled@1.0.0")
	r1 := c.fetchVersionSignal(ctx, rl)
	r2 := c.fetchVersionSignal(ctx, rl)
	if r1.Status != StatusNotEvaluated || r1.Reason != "rate_limited" || r1.IsStale != nil || !r2.Cached || hits.Load() != 4 {
		t.Fatalf("negative cache 429 failed: r1=%+v r2=%+v hits=%d", r1, r2, hits.Load())
	}

	now = now.Add(2 * time.Minute)
	_ = c.fetchVersionSignal(ctx, rl)
	if hits.Load() != 5 {
		t.Fatalf("expected negative cache expiry after 2m, hits=%d", hits.Load())
	}
}

func TestRetryBackoffAndRateLimit(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if n == 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"versions":[{"versionKey":{"version":"2.32.3"},"isDefault":true}]}`))
	}))
	defer srv.Close()

	c := NewClient(Config{
		MaxRetries: 2, BaseBackoff: 5 * time.Millisecond, RateLimit: 15 * time.Millisecond,
		DepsDevBaseURL: srv.URL, EOLBaseURL: srv.URL,
	})
	p, _ := ParsePURL("pkg:pypi/requests@2.32.3")
	start := time.Now()
	sig := c.fetchVersionSignal(context.Background(), p)
	elapsed := time.Since(start)
	if sig.Status != StatusEvaluated || sig.IsStale == nil || *sig.IsStale || attempts.Load() != 3 {
		t.Fatalf("expected success on 3rd attempt, got %+v attempts=%d", sig, attempts.Load())
	}
	if elapsed < 25*time.Millisecond {
		t.Fatalf("expected rate gate + backoff delay >=25ms, got %v", elapsed)
	}

	// Exhausted 5xx yields StatusNotEvaluated (source_unreachable).
	srvErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srvErr.Close()
	cErr := NewClient(Config{MaxRetries: 1, BaseBackoff: time.Millisecond, RateLimit: -1, DepsDevBaseURL: srvErr.URL})
	p2, _ := ParsePURL("pkg:npm/next@14.2.3")
	fail := cErr.fetchVersionSignal(context.Background(), p2)
	if fail.Status != StatusNotEvaluated || fail.Reason != "source_unreachable" || fail.IsStale != nil {
		t.Fatalf("expected not_evaluated source_unreachable, got %+v", fail)
	}
}

func TestVersionComparisonAndEOLDateBoundary(t *testing.T) {
	if compareVersions("v1.9.1", "v1.10.0") >= 0 {
		t.Fatal("expected v1.9.1 < v1.10.0")
	}
	if compareVersions("1.0.0-rc.1", "1.0.0") >= 0 {
		t.Fatal("expected 1.0.0-rc.1 < 1.0.0")
	}
	if compareVersions("v2.0.0+meta", "2.0.0") != 0 {
		t.Fatal("expected v2.0.0+meta == 2.0.0")
	}

	beforeEOL := time.Date(2026, 3, 31, 12, 0, 0, 0, time.UTC)
	onEOL := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	fixDir := filepath.Join("..", "fixtures")

	p, _ := ParsePURL("pkg:pypi/Django@4.2.11")
	c1 := NewClient(Config{Offline: true, FixtureDir: fixDir, Now: func() time.Time { return beforeEOL }})
	e1 := c1.Enrich(context.Background(), p)
	if e1.EOLInfo.Status != StatusEvaluated || e1.EOLInfo.IsEOL == nil || *e1.EOLInfo.IsEOL {
		t.Fatalf("expected not EOL on 2026-03-31, got %+v", e1.EOLInfo)
	}
	if e1.VersionInfo.Status != StatusEvaluated || e1.VersionInfo.LatestVersion != "5.1.4" || !*e1.VersionInfo.IsStale {
		t.Fatalf("expected normalized PyPI django stale vs 5.1.4, got %+v", e1.VersionInfo)
	}

	c2 := NewClient(Config{Offline: true, FixtureDir: fixDir, Now: func() time.Time { return onEOL }})
	e2 := c2.Enrich(context.Background(), p)
	if e2.EOLInfo.Status != StatusEvaluated || e2.EOLInfo.IsEOL == nil || !*e2.EOLInfo.IsEOL {
		t.Fatalf("expected EOL on 2026-04-01, got %+v", e2.EOLInfo)
	}
}

func TestOfflineFixturesAndCoverageReport(t *testing.T) {
	// Ensure offline mode never touches network even if URLs point to a failing server.
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("unexpected network call in offline mode: %s", r.URL.Path)
	}))
	defer trap.Close()

	data, err := os.ReadFile(filepath.Join("..", "samples", "purls.txt"))
	if err != nil {
		t.Fatal(err)
	}
	purls, err := ParseInputs(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	c := NewClient(Config{
		Offline: true, FixtureDir: filepath.Join("..", "fixtures"),
		DepsDevBaseURL: trap.URL, EOLBaseURL: trap.URL, Now: func() time.Time { return now },
	})
	rep := c.EnrichAll(context.Background(), purls)
	if rep.Mode != "offline" || rep.TotalPackages != len(purls) {
		t.Fatalf("unexpected report header: mode=%s total=%d", rep.Mode, rep.TotalPackages)
	}
	goStats := rep.Coverage["golang"]
	if goStats.Version.Evaluated != 2 || goStats.Version.NotEvaluated != 3 || goStats.EOL.Evaluated != 1 {
		t.Fatalf("unexpected golang coverage: %+v", goStats)
	}
	if goStats.EOL.Reasons["ambiguous_product"] != 1 || goStats.EOL.Reasons["unmapped_product"] != 3 {
		t.Fatalf("expected ambiguous & unmapped reasons in golang EOL stats: %+v", goStats.EOL.Reasons)
	}
	if rep.Coverage["cargo"].Version.Reasons["unsupported_ecosystem"] != 1 {
		t.Fatalf("expected unsupported_ecosystem for cargo: %+v", rep.Coverage["cargo"])
	}

	var buf bytes.Buffer
	FormatTable(&buf, rep)
	out := buf.String()
	for _, want := range []string{"Mode: offline", "offline_no_snapshot", "ambiguous_product", "unsupported_ecosystem"} {
		if !strings.Contains(out, want) {
			t.Fatalf("table output missing %q:\n%s", want, out)
		}
	}
}
