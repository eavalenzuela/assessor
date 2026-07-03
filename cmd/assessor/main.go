package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/t3rmit3/assessor/internal/baseline"
	"github.com/t3rmit3/assessor/internal/cve"
	"github.com/t3rmit3/assessor/internal/engine"
	"github.com/t3rmit3/assessor/internal/finding"
	"github.com/t3rmit3/assessor/internal/profiles"
	htmlout "github.com/t3rmit3/assessor/internal/report/html"
	jsonout "github.com/t3rmit3/assessor/internal/report/json"
	"github.com/t3rmit3/assessor/internal/report/pdf"
	"github.com/t3rmit3/assessor/internal/report/tty"
	"github.com/t3rmit3/assessor/internal/sysfacts"

	// Side-effect imports register checks into the engine.
	_ "github.com/t3rmit3/assessor/checks/auth"
	_ "github.com/t3rmit3/assessor/checks/containers"
	_ "github.com/t3rmit3/assessor/checks/cron"
	_ "github.com/t3rmit3/assessor/checks/crypto"
	_ "github.com/t3rmit3/assessor/checks/forensic"
	_ "github.com/t3rmit3/assessor/checks/fs"
	_ "github.com/t3rmit3/assessor/checks/kernel"
	_ "github.com/t3rmit3/assessor/checks/logging"
	_ "github.com/t3rmit3/assessor/checks/mac"
	_ "github.com/t3rmit3/assessor/checks/network"
	pkgChecks "github.com/t3rmit3/assessor/checks/packages"
	_ "github.com/t3rmit3/assessor/checks/services"
	_ "github.com/t3rmit3/assessor/checks/ssh"
	_ "github.com/t3rmit3/assessor/checks/time"
	_ "github.com/t3rmit3/assessor/checks/webdb"
)

const version = "0.1.0-dev"

func main() {
	root := &cobra.Command{
		Use:   "assessor",
		Short: "Comprehensive Linux system assessment",
		Long:  "assessor inspects a running Linux host for security and configuration issues with evidence-first reporting.",
	}
	root.AddCommand(runCmd(), listCmd(), explainCmd(), diffCmd(), cveCmd())
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// signalContext returns a context cancelled on SIGINT/SIGTERM so a run can
// stop dispatching checks and still emit a (partial) report.
func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func runCmd() *cobra.Command {
	var (
		profile    string
		buckets    []string
		ids        []string
		parallel   int
		outJSON    string
		outHTML    string
		outPDF     string
		cveDB      string
		saveSnap   bool
		snapDir    string
		quietTTY   bool
		skipRoot   bool
		profileDir string
		failOn     string
	)
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run all (or filtered) checks and emit a report",
		RunE: func(c *cobra.Command, args []string) error {
			if !skipRoot {
				if err := engine.RequireRoot(); err != nil {
					return err
				}
			}
			if err := validateFailOn(failOn); err != nil {
				return err
			}
			if cveDB != "" {
				db := cve.NewDB()
				if err := db.LoadCache(cveDB); err != nil {
					return fmt.Errorf("loading CVE db %s: %w", cveDB, err)
				}
				pkgChecks.SetDB(db)
			}
			ctx, stop := signalContext()
			defer stop()
			profileDef, err := profiles.Load(profileDir, profile)
			if err != nil {
				return err
			}
			report, err := engine.Run(ctx, engine.Options{
				Profile:     profile,
				ProfileDef:  profileDef,
				Buckets:     buckets,
				IDs:         ids,
				Parallelism: parallel,
				Version:     version,
			})
			if err != nil {
				return err
			}
			if !quietTTY {
				if err := tty.Write(os.Stdout, report); err != nil {
					return err
				}
			}
			// Write every requested artifact and close it before any os.Exit
			// below — os.Exit skips deferred closes.
			if outJSON != "" {
				if err := writeReportFile(outJSON, report, jsonout.Write); err != nil {
					return err
				}
			}
			if outHTML != "" {
				if err := writeReportFile(outHTML, report, htmlout.Write); err != nil {
					return err
				}
			}
			if outPDF != "" {
				if err := pdf.Write(outPDF, report); err != nil {
					return err
				}
			}
			if saveSnap {
				path, err := baseline.Save(snapDir, report)
				if err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "snapshot saved: %s\n", path)
			}
			if shouldExitFail(report, failOn) {
				os.Exit(2)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&profile, "profile", "server", "profile filter (server, workstation, cis-l1, ...)")
	cmd.Flags().StringSliceVar(&buckets, "bucket", nil, "limit to bucket(s)")
	cmd.Flags().StringSliceVar(&ids, "id", nil, "limit to check id(s)")
	cmd.Flags().IntVar(&parallel, "parallel", 8, "max concurrent checks")
	cmd.Flags().StringVar(&outJSON, "json", "", "write JSON report to path")
	cmd.Flags().StringVar(&outHTML, "html", "", "write HTML report to path")
	cmd.Flags().StringVar(&outPDF, "pdf", "", "write PDF report to path")
	cmd.Flags().StringVar(&cveDB, "cve-db", "", "path to cached CVE feed JSON")
	cmd.Flags().BoolVar(&saveSnap, "snapshot", false, "save report as a baseline snapshot")
	cmd.Flags().StringVar(&snapDir, "snapshot-dir", baseline.DefaultDir, "snapshot directory")
	cmd.Flags().BoolVar(&quietTTY, "quiet", false, "suppress TTY output")
	cmd.Flags().BoolVar(&skipRoot, "skip-root-check", false, "permit non-root run (debug only)")
	cmd.Flags().StringVar(&profileDir, "profile-dir", "profiles", "directory containing profile YAML files")
	cmd.Flags().StringVar(&failOn, "fail-on", "any", "exit 2 only for failing checks at/above this severity (any, low, medium, high, critical, never)")
	return cmd
}

// writeReportFile creates path, renders the report into it with write, and
// closes it eagerly — callers may os.Exit afterwards, which would skip defers.
func writeReportFile(path string, r finding.Report, write func(w io.Writer, r finding.Report) error) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := write(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func validateFailOn(failOn string) error {
	switch failOn {
	case "any", "low", "medium", "high", "critical", "never":
		return nil
	}
	return fmt.Errorf("invalid --fail-on %q (want: any, low, medium, high, critical, never)", failOn)
}

// shouldExitFail decides the CI exit gate: with the default "any", any failing
// check trips it; a severity name requires a failing check at/above that
// severity; "never" always exits 0.
func shouldExitFail(r finding.Report, failOn string) bool {
	switch failOn {
	case "never":
		return false
	case "any", "":
		return r.Summary.ByStatus[finding.StatusFail] > 0
	}
	threshold := sevRank(finding.Severity(failOn))
	for _, f := range r.Findings {
		if f.Status == finding.StatusFail && sevRank(f.Meta.Severity) >= threshold {
			return true
		}
	}
	return false
}

func sevRank(s finding.Severity) int {
	switch s {
	case finding.SevCritical:
		return 5
	case finding.SevHigh:
		return 4
	case finding.SevMedium:
		return 3
	case finding.SevLow:
		return 2
	case finding.SevInfo:
		return 1
	}
	return 0
}

func listCmd() *cobra.Command {
	var (
		buckets []string
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List registered checks",
		RunE: func(c *cobra.Command, args []string) error {
			bucketSet := map[string]bool{}
			for _, b := range buckets {
				bucketSet[b] = true
			}
			var metas []finding.Metadata
			for _, ck := range engine.All() {
				m := ck.Meta()
				if len(bucketSet) > 0 && !bucketSet[m.Bucket] {
					continue
				}
				metas = append(metas, m)
			}
			sort.Slice(metas, func(i, j int) bool {
				if metas[i].Bucket != metas[j].Bucket {
					return metas[i].Bucket < metas[j].Bucket
				}
				return metas[i].ID < metas[j].ID
			})
			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(metas)
			}
			for _, m := range metas {
				fmt.Printf("%-40s [%s]  %s — %s  (%s)\n",
					m.ID, m.Severity, m.Bucket, m.Title, strings.Join(m.Profiles, ","))
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&buckets, "bucket", nil, "limit to bucket(s)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "emit machine-readable JSON instead of the table")
	return cmd
}

func explainCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "explain <check-id>",
		Short: "Show a check's full metadata: description, references, profiles",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			id := args[0]
			for _, ck := range engine.All() {
				m := ck.Meta()
				if m.ID != id {
					continue
				}
				fmt.Printf("%s — %s\n", m.ID, m.Title)
				fmt.Printf("  bucket:      %s\n", m.Bucket)
				fmt.Printf("  severity:    %s\n", m.Severity)
				if m.Description != "" {
					fmt.Printf("  description: %s\n", m.Description)
				}
				for _, ref := range m.Refs {
					if ref.URL != "" {
						fmt.Printf("  ref:         %s %s (%s)\n", ref.Source, ref.ID, ref.URL)
					} else {
						fmt.Printf("  ref:         %s %s\n", ref.Source, ref.ID)
					}
				}
				if len(m.Profiles) > 0 {
					fmt.Printf("  profiles:    %s\n", strings.Join(m.Profiles, ", "))
				}
				if len(m.RequiresCmd) > 0 {
					fmt.Printf("  requires:    %s\n", strings.Join(m.RequiresCmd, ", "))
				}
				return nil
			}
			return fmt.Errorf("unknown check id %q (run `assessor list`)", id)
		},
	}
}

func diffCmd() *cobra.Command {
	var (
		prevPath   string
		asJSON     bool
		skipRoot   bool
		profile    string
		profileDir string
	)
	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Run checks now and diff against the latest snapshot",
		RunE: func(c *cobra.Command, args []string) error {
			if !skipRoot {
				if err := engine.RequireRoot(); err != nil {
					return err
				}
			}
			if prevPath == "" {
				p, err := baseline.Latest("")
				if err != nil {
					return err
				}
				prevPath = p
			}
			prev, err := baseline.Load(prevPath)
			if err != nil {
				return err
			}
			// Compare like-for-like: default to the profile the snapshot was
			// taken with, so a scoped baseline isn't diffed against a full run.
			if profile == "" {
				profile = prev.Profile
			}
			profileDef, err := profiles.Load(profileDir, profile)
			if err != nil {
				return err
			}
			ctx, stop := signalContext()
			defer stop()
			cur, err := engine.Run(ctx, engine.Options{
				Profile:    profile,
				ProfileDef: profileDef,
				Version:    version,
			})
			if err != nil {
				return err
			}
			d := baseline.Compare(prev, cur)
			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(d)
			}
			baseline.RenderTTY(os.Stdout, prevPath, prev, cur, d)
			return nil
		},
	}
	cmd.Flags().StringVar(&prevPath, "previous", "", "path to previous snapshot (default: newest in /var/lib/assessor)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "emit machine-readable JSON instead of TTY output")
	cmd.Flags().BoolVar(&skipRoot, "skip-root-check", false, "permit non-root run (debug only)")
	cmd.Flags().StringVar(&profile, "profile", "", "profile filter (default: the snapshot's recorded profile)")
	cmd.Flags().StringVar(&profileDir, "profile-dir", "profiles", "directory containing profile YAML files")
	return cmd
}

func cveCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cve",
		Short: "Manage CVE feed cache",
	}
	cmd.AddCommand(cveSyncCmd(), cveLookupCmd())
	return cmd
}

func cveSyncCmd() *cobra.Command {
	var (
		out        string
		source     string
		ecosystems []string
	)
	sync := &cobra.Command{
		Use:   "sync",
		Short: "Sync a CVE feed into a local cache file",
		Long: "Sync a CVE feed into a local cache file.\n\n" +
			"--source osv (default) pulls OSV's distro ecosystem feeds, whose package\n" +
			"names line up with installed packages, so `run --cve-db` actually matches.\n" +
			"--source nvd pulls the CPE-based NVD feed (set NVD_API_KEY to avoid rate\n" +
			"limits); it is broad but its CPE product names do not map cleanly onto\n" +
			"distro package names, so distro matching is unreliable.",
		RunE: func(c *cobra.Command, args []string) error {
			db := cve.NewDB()
			switch source {
			case "osv":
				if len(ecosystems) == 0 {
					ecosystems = cve.DefaultOSVEcosystems
				}
				d := &cve.OSVDownloader{}
				for _, eco := range ecosystems {
					vs, err := d.FetchEcosystem(eco)
					if err != nil {
						return err
					}
					for _, v := range vs {
						db.Add(v)
					}
					fmt.Fprintf(os.Stderr, "osv %s: %d records\n", eco, len(vs))
				}
			case "nvd":
				n := &cve.NVDDownloader{APIKey: os.Getenv("NVD_API_KEY")}
				start := 0
				for {
					vs, total, err := n.FetchPage(start)
					if err != nil {
						return err
					}
					for _, v := range vs {
						db.Add(v)
					}
					start += len(vs)
					fmt.Fprintf(os.Stderr, "fetched %d / %d\n", start, total)
					if start >= total || len(vs) == 0 {
						break
					}
				}
			default:
				return fmt.Errorf("unknown --source %q (want: osv, nvd)", source)
			}
			return db.SaveCache(out)
		},
	}
	sync.Flags().StringVar(&out, "out", "/var/lib/assessor/cve.json", "cache output path")
	sync.Flags().StringVar(&source, "source", "osv", "feed source: osv or nvd")
	sync.Flags().StringSliceVar(&ecosystems, "ecosystem", nil, "OSV ecosystems to fetch (default: common distros)")
	return sync
}

func cveLookupCmd() *cobra.Command {
	var (
		dbPath    string
		ecosystem string
	)
	lookup := &cobra.Command{
		Use:   "lookup <package> <version>",
		Short: "Query the local CVE cache for advisories affecting one package version",
		Args:  cobra.ExactArgs(2),
		RunE: func(c *cobra.Command, args []string) error {
			name, ver := args[0], args[1]
			db := cve.NewDB()
			if err := db.LoadCache(dbPath); err != nil {
				return fmt.Errorf("loading CVE db %s: %w", dbPath, err)
			}
			eco := ecosystem
			if eco == "" {
				eco = ecosystemForPackageManager(sysfacts.Gather(version).PackageManager)
			}
			if eco == "" {
				return fmt.Errorf("could not detect package ecosystem from the host; pass --ecosystem (deb, rpm, alpine, arch)")
			}
			matches := db.Match([]cve.Package{{Ecosystem: eco, Name: name, Version: ver}})
			if len(matches) == 0 {
				fmt.Printf("no known advisories for %s %s (%s)\n", name, ver, eco)
				return nil
			}
			for _, m := range matches {
				score := ""
				if m.Vuln.CVSS > 0 {
					score = fmt.Sprintf(" cvss %.1f", m.Vuln.CVSS)
				}
				sev := m.Vuln.Severity
				if sev == "" {
					sev = "unknown"
				}
				fmt.Printf("%s  [%s]%s  fixed in %s\n", m.Vuln.ID, sev, score, fixedVersions(m.Vuln, name))
				if m.Vuln.Summary != "" {
					fmt.Printf("  %s\n", truncate(m.Vuln.Summary, 160))
				}
			}
			fmt.Printf("%d advisory match(es) for %s %s (%s)\n", len(matches), name, ver, eco)
			return nil
		},
	}
	lookup.Flags().StringVar(&dbPath, "db", "/var/lib/assessor/cve.json", "path to cached CVE feed JSON")
	lookup.Flags().StringVar(&ecosystem, "ecosystem", "", "package ecosystem (deb, rpm, alpine, arch; default: detect from host)")
	return lookup
}

// ecosystemForPackageManager maps a detected package manager onto the
// ecosystem tag the package listers use, so lookups match cache keys.
func ecosystemForPackageManager(mgr string) string {
	switch mgr {
	case "apt":
		return "deb"
	case "dnf", "yum", "zypper":
		return "rpm"
	case "pacman":
		return "arch"
	case "apk":
		return "alpine"
	}
	return ""
}

// fixedVersions lists the distinct fixed versions recorded for a package in
// an advisory ("?" when none — unfixed or unbounded range).
func fixedVersions(v cve.Vuln, pkg string) string {
	var out []string
	seen := map[string]bool{}
	for _, a := range v.Affected {
		if !strings.EqualFold(a.Package, pkg) || a.Fixed == "" || seen[a.Fixed] {
			continue
		}
		seen[a.Fixed] = true
		out = append(out, a.Fixed)
	}
	if len(out) == 0 {
		return "?"
	}
	return strings.Join(out, ", ")
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
