# purl-enricher

A compact, offline-safe Go CLI and library ([`enricher/`](https://github.com/Ay1nDas/purl-enricher/tree/main/enricher)) that enriches Package URLs (`pkg:golang/...`, `pkg:pypi/...`, `pkg:npm/...`, etc.) and SBOM inputs with:

1. **Latest version & staleness** via `deps.dev` v3
2. **Runtime/product end-of-life (EOL)** via `endoflife.date`

Both providers run through a shared enrichment layer ([`enricher/layer.go`](https://github.com/Ay1nDas/purl-enricher/blob/main/enricher/layer.go)) providing TTL caching, negative caching, rate gating, bounded retries with backoff/`Retry-After`, provenance (`source`, `fetched_at`, `cached`), and explicit `not_evaluated` states.

## Quick Start

Install or run locally:

```bash
go install github.com/Ay1nDas/purl-enricher/cmd/purl-enricher@latest
```

Run tests offline (zero network calls):

```bash
go test -v ./...
```

Run the CLI in offline mode against recorded fixtures ([`fixtures/`](https://github.com/Ay1nDas/purl-enricher/tree/main/fixtures)) and sample inputs ([`samples/purls.txt`](https://github.com/Ay1nDas/purl-enricher/blob/main/samples/purls.txt), [`samples/sbom.cdx.json`](https://github.com/Ay1nDas/purl-enricher/blob/main/samples/sbom.cdx.json)):

```bash
go run ./cmd/purl-enricher --offline --format table samples/purls.txt
go run ./cmd/purl-enricher --offline --format json samples/sbom.cdx.json
```

Simulate a pure air-gapped environment with no local snapshot data:

```bash
go run ./cmd/purl-enricher --offline --fixtures none --format table samples/purls.txt
```

Toggle live upstream lookups (respecting rate limit, retries, and TTL cache):

```bash
go run ./cmd/purl-enricher --live --format table samples/purls.txt
```

## Project Files

- [`enricher/types.go`](https://github.com/Ay1nDas/purl-enricher/blob/main/enricher/types.go) — Explicit signal states (`evaluated`, `not_evaluated`, `unknown`), provenance structs, coverage report builder, and table formatter
- [`enricher/purl.go`](https://github.com/Ay1nDas/purl-enricher/blob/main/enricher/purl.go) — PURL parser and plain-text / JSON / CycloneDX / SPDX input loader
- [`enricher/layer.go`](https://github.com/Ay1nDas/purl-enricher/blob/main/enricher/layer.go) — Shared TTL + negative cache, rate gate, bounded retry/backoff, and offline snapshot loader
- [`enricher/providers.go`](https://github.com/Ay1nDas/purl-enricher/blob/main/enricher/providers.go) — `deps.dev` version staleness and `endoflife.date` EOL providers plus PURL-to-product mapping
- [`cmd/purl-enricher/main.go`](https://github.com/Ay1nDas/purl-enricher/blob/main/cmd/purl-enricher/main.go) — CLI entrypoint (`--offline`, `--live`, `--format json|table`, `--fixtures`)

## Trade-offs and Design Notes

Read [`DESIGN_NOTES.md`](https://github.com/Ay1nDas/purl-enricher/blob/main/DESIGN_NOTES.md) for detailed discussions on Trade-offs (`not_evaluated` vs `unknown`/`false`, PURL-to-product ambiguity, ClickHouse/BOMHort fact model mapping)
