package enricher

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// Config configures caching, retry, rate limiting, and offline/fixture behavior.
type Config struct {
	Offline        bool
	FixtureDir     string
	SuccessTTL     time.Duration
	NegativeTTL    time.Duration
	MaxRetries     int
	BaseBackoff    time.Duration
	RateLimit      time.Duration
	HTTPClient     *http.Client
	DepsDevBaseURL string
	EOLBaseURL     string
	Now            func() time.Time
}

type cacheEntry struct {
	payload   []byte
	signal    Signal
	expiresAt time.Time
}

// Client is the shared enrichment layer providing TTL/negative caching, retries, and rate gating.
type Client struct {
	cfg    Config
	cache  map[string]cacheEntry
	mu     sync.Mutex
	gateMu sync.Mutex
	nextAt time.Time
}

// NewClient constructs a Client from Config, applying defaults for zero fields.
func NewClient(cfg Config) *Client {
	if cfg.SuccessTTL == 0 {
		cfg.SuccessTTL = 15 * time.Minute
	}
	if cfg.NegativeTTL == 0 {
		cfg.NegativeTTL = time.Minute
	}
	if cfg.BaseBackoff == 0 {
		cfg.BaseBackoff = 100 * time.Millisecond
	}
	if cfg.RateLimit == 0 {
		cfg.RateLimit = 25 * time.Millisecond
	}
	if cfg.DepsDevBaseURL == "" {
		cfg.DepsDevBaseURL = "https://api.deps.dev/v3"
	}
	if cfg.EOLBaseURL == "" {
		cfg.EOLBaseURL = "https://endoflife.date/api"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 8 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Client{cfg: cfg, cache: map[string]cacheEntry{}}
}

// EnrichAll enriches parsed PURLs and aggregates a coverage Report.
func (c *Client) EnrichAll(ctx context.Context, purls []PURL) Report {
	out := make([]EnrichedPackage, 0, len(purls))
	for _, p := range purls {
		out = append(out, c.Enrich(ctx, p))
	}
	mode := "live"
	if c.cfg.Offline {
		mode = "offline"
	}
	return BuildReport(mode, out, c.cfg.Now())
}

// Enrich resolves version staleness and runtime/product EOL signals for one PURL.
func (c *Client) Enrich(ctx context.Context, p PURL) EnrichedPackage {
	return EnrichedPackage{
		PURL: p.Raw, Ecosystem: p.Type, Namespace: p.Namespace, Name: p.Name, Version: p.Version,
		VersionInfo: c.fetchVersionSignal(ctx, p), EOLInfo: c.fetchEOLSignal(ctx, p),
	}
}

func (c *Client) fetchRaw(ctx context.Context, cacheKey, source, fixtureRel, rawURL string) ([]byte, Signal) {
	now := c.cfg.Now()
	c.mu.Lock()
	ent, ok := c.cache[cacheKey]
	if ok && !now.Before(ent.expiresAt) {
		delete(c.cache, cacheKey)
		ok = false
	}
	c.mu.Unlock()
	if ok {
		sig := ent.signal
		sig.Cached = true
		return ent.payload, sig
	}
	if c.cfg.Offline {
		if c.cfg.FixtureDir != "" {
			if data, err := os.ReadFile(filepath.Join(c.cfg.FixtureDir, fixtureRel)); err == nil {
				return c.save(cacheKey, data, Signal{Status: StatusEvaluated, Source: "fixture:" + source, FetchedAt: now}, false, now)
			}
		}
		return nil, failSig(source, now, "offline_no_snapshot", "")
	}

	var last Signal
	for attempt := 0; attempt <= c.cfg.MaxRetries; attempt++ {
		if err := c.waitRate(ctx); err != nil {
			return nil, failSig(source, c.cfg.Now(), "canceled", err.Error())
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, failSig(source, c.cfg.Now(), "invalid_request", err.Error())
		}
		resp, err := c.cfg.HTTPClient.Do(req)
		now = c.cfg.Now()
		var body []byte
		if err == nil {
			body, err = io.ReadAll(io.LimitReader(resp.Body, 2<<20))
			_ = resp.Body.Close()
		}
		if err == nil && resp.StatusCode == http.StatusOK {
			return c.save(cacheKey, body, Signal{Status: StatusEvaluated, Source: source, FetchedAt: now}, false, now)
		}
		if err == nil && resp.StatusCode == http.StatusNotFound {
			return c.save(cacheKey, nil, Signal{Status: StatusUnknown, Source: source, FetchedAt: now, Reason: "not_found"}, true, now)
		}
		if err == nil && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			return c.save(cacheKey, nil, failSig(source, now, "http_error", fmt.Sprintf("HTTP %d", resp.StatusCode)), true, now)
		}
		reason, msg := "source_unreachable", ""
		if err != nil {
			msg = err.Error()
		} else if msg = fmt.Sprintf("HTTP %d", resp.StatusCode); resp.StatusCode == http.StatusTooManyRequests {
			reason = "rate_limited"
		}
		last = failSig(source, now, reason, msg)
		if attempt < c.cfg.MaxRetries {
			wait := c.cfg.BaseBackoff << attempt
			if resp != nil {
				if sec, serr := strconv.Atoi(resp.Header.Get("Retry-After")); serr == nil && time.Duration(sec)*time.Second > wait {
					wait = time.Duration(sec) * time.Second
				}
			}
			if err := ctxSleep(ctx, wait); err != nil {
				return nil, failSig(source, c.cfg.Now(), "canceled", err.Error())
			}
		}
	}
	return c.save(cacheKey, nil, last, true, c.cfg.Now())
}

func (c *Client) save(key string, data []byte, sig Signal, neg bool, now time.Time) ([]byte, Signal) {
	ttl := c.cfg.SuccessTTL
	if neg {
		ttl = c.cfg.NegativeTTL
	}
	if ttl > 0 {
		c.mu.Lock()
		c.cache[key] = cacheEntry{payload: data, signal: sig, expiresAt: now.Add(ttl)}
		c.mu.Unlock()
	}
	return data, sig
}

func (c *Client) waitRate(ctx context.Context) error {
	if c.cfg.RateLimit <= 0 {
		return nil
	}
	c.gateMu.Lock()
	now, wait := c.cfg.Now(), time.Duration(0)
	if !c.nextAt.IsZero() && now.Before(c.nextAt) {
		wait, c.nextAt = c.nextAt.Sub(now), c.nextAt.Add(c.cfg.RateLimit)
	} else {
		c.nextAt = now.Add(c.cfg.RateLimit)
	}
	c.gateMu.Unlock()
	return ctxSleep(ctx, wait)
}

func failSig(src string, ts time.Time, reason, errMsg string) Signal {
	return Signal{Status: StatusNotEvaluated, Source: src, FetchedAt: ts, Reason: reason, Error: errMsg}
}

func ctxSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
