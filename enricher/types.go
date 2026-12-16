package enricher

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

// EvalStatus represents the explicit evaluation state of an enrichment signal.
type EvalStatus string

const (
	StatusEvaluated    EvalStatus = "evaluated"
	StatusNotEvaluated EvalStatus = "not_evaluated"
	StatusUnknown      EvalStatus = "unknown"
)

// Signal records provenance, fetch timestamp, and explicit evaluation state.
type Signal struct {
	Status    EvalStatus `json:"status"`
	Source    string     `json:"source"`
	FetchedAt time.Time  `json:"fetched_at"`
	Cached    bool       `json:"cached,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	Error     string     `json:"error,omitempty"`
}

// VersionSignal captures latest-release and staleness enrichment for a package.
type VersionSignal struct {
	Signal
	CurrentVersion string `json:"current_version,omitempty"`
	LatestVersion  string `json:"latest_version,omitempty"`
	IsStale        *bool  `json:"is_stale"`
}

// EOLSignal captures runtime/product end-of-life status for a package.
type EOLSignal struct {
	Signal
	Product string `json:"product,omitempty"`
	Cycle   string `json:"cycle,omitempty"`
	EOLDate string `json:"eol_date,omitempty"`
	IsEOL   *bool  `json:"is_eol"`
}

// EnrichedPackage combines parsed PURL metadata with both enrichment signals.
type EnrichedPackage struct {
	PURL        string        `json:"purl"`
	Ecosystem   string        `json:"ecosystem"`
	Namespace   string        `json:"namespace,omitempty"`
	Name        string        `json:"name"`
	Version     string        `json:"version,omitempty"`
	VersionInfo VersionSignal `json:"version_info"`
	EOLInfo     EOLSignal     `json:"eol_info"`
}

// SignalStats tracks evaluation outcome counts for one signal dimension.
type SignalStats struct {
	Evaluated    int            `json:"evaluated"`
	NotEvaluated int            `json:"not_evaluated"`
	Unknown      int            `json:"unknown"`
	Reasons      map[string]int `json:"reasons,omitempty"`
}

// EcosystemStats summarizes enrichment coverage for one package ecosystem.
type EcosystemStats struct {
	Ecosystem string      `json:"ecosystem"`
	Total     int         `json:"total"`
	Version   SignalStats `json:"version"`
	EOL       SignalStats `json:"eol"`
}

// Report is the top-level CLI and library output including coverage metrics.
type Report struct {
	Mode          string                     `json:"mode"`
	GeneratedAt   time.Time                  `json:"generated_at"`
	TotalPackages int                        `json:"total_packages"`
	Coverage      map[string]*EcosystemStats `json:"coverage"`
	Packages      []EnrichedPackage          `json:"packages"`
}

// BuildReport aggregates per-ecosystem signal coverage across enriched packages.
func BuildReport(mode string, pkgs []EnrichedPackage, now time.Time) Report {
	cov := map[string]*EcosystemStats{}
	tally := func(st *SignalStats, s Signal) {
		switch s.Status {
		case StatusEvaluated:
			st.Evaluated++
		case StatusUnknown:
			st.Unknown++
		default:
			st.NotEvaluated++
			if s.Reason != "" {
				if st.Reasons == nil {
					st.Reasons = map[string]int{}
				}
				st.Reasons[s.Reason]++
			}
		}
	}
	for _, p := range pkgs {
		st := cov[p.Ecosystem]
		if st == nil {
			st = &EcosystemStats{Ecosystem: p.Ecosystem}
			cov[p.Ecosystem] = st
		}
		st.Total++
		tally(&st.Version, p.VersionInfo.Signal)
		tally(&st.EOL, p.EOLInfo.Signal)
	}
	return Report{Mode: mode, GeneratedAt: now.UTC(), TotalPackages: len(pkgs), Coverage: cov, Packages: pkgs}
}

// FormatTable renders enriched packages and per-ecosystem coverage as aligned tables.
func FormatTable(w io.Writer, r Report) {
	str := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	bstr := func(b *bool) string {
		if b == nil {
			return "-"
		}
		return fmt.Sprintf("%t", *b)
	}
	sstr := func(s Signal) string {
		out := string(s.Status)
		if s.Reason != "" {
			out += " (" + s.Reason + ")"
		}
		if s.Cached {
			out += " [cached]"
		}
		return out
	}

	fmt.Fprintf(w, "Mode: %s | Packages: %d | Generated: %s\n\n", r.Mode, r.TotalPackages, r.GeneratedAt.Format(time.RFC3339))
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "PURL\tLATEST\tSTALE\tVER_STATUS\tPRODUCT\tEOL\tEOL_STATUS")
	for _, p := range r.Packages {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.PURL, str(p.VersionInfo.LatestVersion),
			bstr(p.VersionInfo.IsStale), sstr(p.VersionInfo.Signal), str(p.EOLInfo.Product), bstr(p.EOLInfo.IsEOL), sstr(p.EOLInfo.Signal))
	}
	fmt.Fprintln(tw, "\nECOSYSTEM\tTOTAL\tVER(eval/not_eval/unk)\tEOL(eval/not_eval/unk)\tNOT_EVAL_REASONS")
	ecos := make([]string, 0, len(r.Coverage))
	for eco := range r.Coverage {
		ecos = append(ecos, eco)
	}
	sort.Strings(ecos)
	for _, eco := range ecos {
		st := r.Coverage[eco]
		merged := map[string]int{}
		for k, v := range st.Version.Reasons {
			merged[k] += v
		}
		for k, v := range st.EOL.Reasons {
			merged[k] += v
		}
		reasons := "-"
		if len(merged) > 0 {
			parts := make([]string, 0, len(merged))
			for k, v := range merged {
				parts = append(parts, fmt.Sprintf("%s=%d", k, v))
			}
			sort.Strings(parts)
			reasons = strings.Join(parts, ", ")
		}
		fmt.Fprintf(tw, "%s\t%d\t%d/%d/%d\t%d/%d/%d\t%s\n", st.Ecosystem, st.Total,
			st.Version.Evaluated, st.Version.NotEvaluated, st.Version.Unknown,
			st.EOL.Evaluated, st.EOL.NotEvaluated, st.EOL.Unknown, reasons)
	}
	_ = tw.Flush()
}
