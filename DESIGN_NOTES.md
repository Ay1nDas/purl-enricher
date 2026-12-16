# DESIGN_NOTES.md

## 1. Why `not_evaluated` Matters in Air-Gapped & Offline Environments

Security and compliance pipelines frequently turn enrichment booleans into gate conditions (e.g., `fail if is_eol == true` or `allow if is_stale == false`). Collapsing missing telemetry into `false` or `unknown` creates silent false negatives:

- **`false` ("known safe / active")** claims positive evidence that a package is up to date or actively supported. If an air-gapped scanner defaults `is_eol` to `false` when `endoflife.date` cannot be reached, an unmaintained runtime passes policy checks indefinitely.
- **`unknown` ("checked, upstream had no record")** means the enrichment source was queried (or its offline snapshot was consulted) and returned no match—for example HTTP 404 from `deps.dev`, a release cycle missing from `endoflife.date`, or a product with an unpublished EOL date.
- **`not_evaluated` ("source not consulted or unusable")** explicitly records *why* evaluation did not complete (`offline_no_snapshot`, `unsupported_ecosystem`, `unmapped_product`, `ambiguous_product`, `rate_limited`, `source_unreachable`, `missing_version`), while keeping `is_stale` and `is_eol` JSON fields `null`.

In `purl-enricher`, every [`Signal`](https://github.com/Ay1nDas/purl-enricher/blob/main/enricher/types.go#L22-L29) carries `(status, source, fetched_at, cached, reason)` so downstream consumers can compute honest per-ecosystem coverage instead of assuming 100% scan completeness.

---

## 2. Why PURL-to-Product Mapping Gets Ambiguous

Package URLs identify **distribution artifacts** (`pkg:golang/k8s.io/client-go@v0.29.0`, `pkg:npm/@angular/core@17.2.0`, `pkg:deb/debian/openssl@1.1.1w`), whereas EOL catalogs like `endoflife.date` track **products and release trains**:

1. **Client libraries vs. servers/runtimes:** `pkg:golang/github.com/redis/go-redis` or `pkg:pypi/psycopg2` are client libraries whose versions follow independent semver, not Redis or PostgreSQL server cycles. Substring heuristics (`"redis" -> "redis"`) produce bogus EOL verdicts; [`mapPURLToEOLProduct`](https://github.com/Ay1nDas/purl-enricher/blob/main/enricher/providers.go#L126-L135) prefers explicit mappings and marks unmapped libraries as `not_evaluated (unmapped_product)`.
2. **Ecosystem/version skew across coupled artifacts:** `pkg:golang/k8s.io/client-go@v0.29.0` tracks Kubernetes `1.29` under a `v0.x` scheme (`0.29` != `1.29`), while `pkg:npm/vue` spans Vue 2/3 under distinct package aliases. Cases where version-cycle alignment is unsafe are surfaced explicitly as `ambiguous_product`.
3. **OS/distro backports vs. upstream cycles:** `pkg:deb/debian/openssl@1.1.1w-0+deb11u1` may receive Debian LTS security patches past upstream OpenSSL `1.1.1` EOL (`2023-09-11`). Mapping it strictly to upstream `openssl` answers upstream EOL only, which is why recording `source` and `cycle` provenance matters.

---

## 3. Caching, Rate Limiting, and Bounded Retries

[`enricher.Client`](https://github.com/Ay1nDas/purl-enricher/blob/main/enricher/layer.go#L37-L43) places a single shared [`fetchRaw`](https://github.com/Ay1nDas/purl-enricher/blob/main/enricher/layer.go#L95-L163) pipeline in front of both providers:

- **Success & negative TTL cache:** Valid payloads are cached for `SuccessTTL` (default `15m`) while preserving the original `source` and `fetched_at` and setting `cached: true` on hits. Negative outcomes (`404`, `429`, `5xx`, transport errors) are cached briefly (`NegativeTTL`, default `1m`) so large SBOMs sharing a runtime product (e.g., 50 Python packages referencing `python`) or hitting a rate limit do not hammer upstream APIs repeatedly.
- **Rate gating & bounded retries:** Outbound requests pass through a mutex-serialized minimum-interval gate (`waitRate`) and retry only transient failures (`429`, `5xx`, transport errors) up to `MaxRetries` using exponential backoff (`BaseBackoff << attempt`) or server-supplied `Retry-After`.

---

## 4. Mapping the Fact Model into ClickHouse / BOMHort

The `EnrichedPackage` / `Signal` model maps directly to an **append-only fact log** in ClickHouse (e.g., alongside BOMHort SBOM ingestion tables) so historical audits can distinguish what was known at scan time from later refreshes:

```sql
CREATE TABLE purl_enrichment_facts (
    observed_at     DateTime64(3, 'UTC'),
    fetched_at      DateTime64(3, 'UTC'),
    purl            String,
    ecosystem       LowCardinality(String),
    package_name    String,
    package_version String,
    signal_kind     Enum8('version_staleness' = 1, 'product_eol' = 2),
    eval_status     Enum8('evaluated' = 1, 'not_evaluated' = 2, 'unknown' = 3),
    reason          LowCardinality(String),
    source          LowCardinality(String),
    cached          UInt8,
    latest_version  Nullable(String),
    is_stale        Nullable(UInt8),
    eol_product     LowCardinality(Nullable(String)),
    eol_cycle       Nullable(String),
    eol_date        Nullable(Date),
    is_eol          Nullable(UInt8)
)
ENGINE = ReplacingMergeTree(fetched_at)
PARTITION BY toYYYYMM(observed_at)
ORDER BY (ecosystem, package_name, package_version, signal_kind, source);
```

### Why this layout fits ClickHouse / BOMHort

- **SBOM join key:** BOMHort inventories store `(sbom_id, purl, ecosystem, package_name, package_version)`. Storing normalized `purl` + `(ecosystem, package_name, package_version)` lets ClickHouse join SBOM components against the latest fact per `(purl, signal_kind)` using `argMax(..., fetched_at)` or `FINAL`.
- **No silent zeroing:** `is_stale` and `is_eol` remain `Nullable(UInt8)` (`NULL` whenever `eval_status != 'evaluated'`), preventing ClickHouse default `0` values from mimicking `false`.
- **Coverage materialized views:** A `SummingMergeTree` materialized view grouped by `(toDate(observed_at), ecosystem, signal_kind, eval_status, reason)` powers real-time coverage dashboards directly mirroring `EcosystemStats` in `Report`.
