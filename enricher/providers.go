package enricher

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var depsDevSystems = map[string]string{"golang": "GO", "npm": "NPM", "pypi": "PYPI"}

var eolProductMap = map[string]string{
	"golang:stdlib": "go", "generic:go": "go", "generic:golang": "go",
	"pypi:django": "django", "pypi:python": "python", "generic:python": "python", "oci:python": "python",
	"npm:next": "nextjs", "npm:@angular/core": "angular", "npm:react": "react", "npm:vue": "vue",
	"npm:nodejs": "nodejs", "generic:node": "nodejs", "generic:nodejs": "nodejs", "oci:node": "nodejs",
	"deb:debian/openssl": "openssl", "generic:openssl": "openssl",
	"oci:postgres": "postgresql", "oci:postgresql": "postgresql", "oci:redis": "redis", "oci:alpine": "alpine",
	"golang:k8s.io/client-go": ":ambiguous_product", "golang:k8s.io/api": ":ambiguous_product",
}

func (c *Client) fetchVersionSignal(ctx context.Context, p PURL) VersionSignal {
	now := c.cfg.Now()
	sys, ok := depsDevSystems[p.Type]
	if !ok {
		return VersionSignal{Signal: failSig("deps.dev", now, "unsupported_ecosystem", ""), CurrentVersion: p.Version}
	}
	pkgName := p.FullName()
	if p.Type == "pypi" {
		pkgName = strings.NewReplacer("_", "-", ".", "-").Replace(strings.ToLower(pkgName))
	}
	u := fmt.Sprintf("%s/systems/%s/packages/%s", strings.TrimRight(c.cfg.DepsDevBaseURL, "/"), sys, url.PathEscape(pkgName))
	fix := fmt.Sprintf("depsdev/%s_%s.json", sys, sanitizeKey(pkgName))
	body, sig := c.fetchRaw(ctx, "depsdev:"+sys+":"+pkgName, "deps.dev", fix, u)
	out := VersionSignal{Signal: sig, CurrentVersion: p.Version}
	if sig.Status != StatusEvaluated {
		return out
	}
	var doc struct {
		Versions []struct {
			VersionKey struct{ Version string } `json:"versionKey"`
			IsDefault  bool                     `json:"isDefault"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		out.Status, out.Reason, out.Error = StatusNotEvaluated, "decode_error", err.Error()
		return out
	}
	if len(doc.Versions) == 0 {
		out.Status, out.Reason = StatusUnknown, "no_versions"
		return out
	}
	latest := doc.Versions[len(doc.Versions)-1].VersionKey.Version
	for _, v := range doc.Versions {
		if v.IsDefault {
			latest = v.VersionKey.Version
			break
		}
	}
	out.LatestVersion = latest
	if p.Version == "" {
		out.Status, out.Reason = StatusNotEvaluated, "missing_version"
		return out
	}
	stale := compareVersions(p.Version, latest) < 0
	out.IsStale = &stale
	return out
}

func (c *Client) fetchEOLSignal(ctx context.Context, p PURL) EOLSignal {
	now := c.cfg.Now()
	product, reason := mapPURLToEOLProduct(p)
	if product == "" {
		return EOLSignal{Signal: failSig("endoflife.date", now, reason, "")}
	}
	if p.Version == "" {
		return EOLSignal{Signal: failSig("endoflife.date", now, "missing_version", ""), Product: product}
	}
	u := fmt.Sprintf("%s/%s.json", strings.TrimRight(c.cfg.EOLBaseURL, "/"), url.PathEscape(product))
	body, sig := c.fetchRaw(ctx, "eol:"+product, "endoflife.date", "endoflife/"+sanitizeKey(product)+".json", u)
	out := EOLSignal{Signal: sig, Product: product}
	if sig.Status != StatusEvaluated {
		return out
	}
	var cycles []struct {
		Cycle string `json:"cycle"`
		EOL   any    `json:"eol"`
	}
	if err := json.Unmarshal(body, &cycles); err != nil {
		out.Status, out.Reason, out.Error = StatusNotEvaluated, "decode_error", err.Error()
		return out
	}
	ver := strings.TrimPrefix(strings.SplitN(p.Version, "+", 2)[0], "v")
	bestIdx, bestLen := -1, -1
	for i, cy := range cycles {
		if cycleMatches(ver, cy.Cycle) && len(cy.Cycle) > bestLen {
			bestIdx, bestLen = i, len(cy.Cycle)
		}
	}
	if bestIdx < 0 {
		out.Status, out.Reason = StatusUnknown, "cycle_not_found"
		return out
	}
	out.Cycle = cycles[bestIdx].Cycle
	switch v := cycles[bestIdx].EOL.(type) {
	case bool:
		out.IsEOL = &v
	case string:
		out.EOLDate = v
		if d, err := time.Parse("2006-01-02", v); err == nil {
			eol := !now.UTC().Truncate(24 * time.Hour).Before(d)
			out.IsEOL = &eol
		} else {
			out.Status, out.Reason = StatusUnknown, "eol_unparsed"
		}
	default:
		out.Status, out.Reason = StatusUnknown, "eol_unspecified"
	}
	return out
}

func mapPURLToEOLProduct(p PURL) (string, string) {
	val, ok := eolProductMap[p.Type+":"+strings.ToLower(p.FullName())]
	if !ok {
		return "", "unmapped_product"
	}
	if strings.HasPrefix(val, ":") {
		return "", strings.TrimPrefix(val, ":")
	}
	return val, ""
}

func cycleMatches(ver, cycle string) bool {
	if ver == cycle {
		return true
	}
	return strings.HasPrefix(ver, cycle) && len(ver) > len(cycle) && (ver[len(cycle)] < '0' || ver[len(cycle)] > '9')
}

func compareVersions(a, b string) int {
	pa, preA := splitVer(a)
	pb, preB := splitVer(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		va, vb := 0, 0
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if d := cmp.Compare(va, vb); d != 0 {
			return d
		}
	}
	if preA == preB {
		return 0
	}
	if preA == "" {
		return 1
	}
	if preB == "" {
		return -1
	}
	return strings.Compare(preA, preB)
}

func splitVer(v string) ([]int, string) {
	v = strings.TrimPrefix(strings.SplitN(v, "+", 2)[0], "v")
	base, pre, _ := strings.Cut(v, "-")
	var nums []int
	for _, seg := range strings.Split(base, ".") {
		i := 0
		for i < len(seg) && seg[i] >= '0' && seg[i] <= '9' {
			i++
		}
		if i == 0 {
			break
		}
		n, _ := strconv.Atoi(seg[:i])
		nums = append(nums, n)
		if i < len(seg) && pre == "" {
			pre = seg[i:]
		}
	}
	return nums, pre
}

func sanitizeKey(s string) string {
	return strings.NewReplacer("/", "_", "@", "_at_").Replace(s)
}
