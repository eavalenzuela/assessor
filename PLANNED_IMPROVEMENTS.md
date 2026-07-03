# Planned improvements & features

## Improvements (existing behavior/quality/robustness)

1. **Fix `baseline.Latest` picking non-snapshot files** — `cve sync` writes `cve.json` into the
   same default `/var/lib/assessor` dir; `diff` picked the newest file by mtime and would try to
   load the CVE cache as a baseline. Only `snapshot-*.json` files are considered now.
2. **Fix OSV multi-range flattening** — `osvRecord.toVuln` collapsed all ranges/events into one
   `(Introduced, Fixed)` pair, dropping earlier fixed branches (false negatives on multi-branch
   advisories). Now emits one `Affected` per introduced/fixed interval, honors `Introduced` on
   open-ended ranges (previously any `Fixed==""` entry matched every version), and dedupes the
   per-package index so `Match` doesn't report duplicates.
3. **Real CVSS v3 scoring** — replaced the two-branch `mapCVSSToSeverity` heuristic with a
   spec-conformant CVSS v3.0/3.1 vector parser + base-score computation (first.org Roundup
   included) and the standard severity bands; `Vuln.CVSS` is now populated for OSV records so
   reports can show scores. The heuristic remains only as a fallback for v2/v4 vectors.
4. **TTY renderer no longer emits raw ANSI when color is off** — evidence lines interpolated
   `dim`/`reset` unconditionally, so piped/`NO_COLOR` output contained escape bytes; also the
   color decision is computed once (`sync.Once`) instead of `Stat`ing stdout per colored
   fragment, in both the TTY and baseline renderers.
5. **Engine preserves dynamically-escalated severity** — checks like `ssh.sshd.hardening` set
   `out.Meta.Severity` to the highest broken rule, but `engine.Run` overwrote the whole `Meta`
   with the static `c.Meta()`; the check-set severity is now kept.
6. **Graceful SIGINT/SIGTERM** — `signal.NotifyContext` is wired into `run`/`diff`, and
   `engine.Run` stops dispatching once the context is cancelled, marking undispatched checks
   skipped instead of blocking until every check finishes.
7. **`diff` compares like-for-like** — it re-ran *all* checks regardless of what the snapshot
   was scoped to; it now defaults to the snapshot's recorded profile and grew
   `--profile`/`--profile-dir` flags.
8. **`list` UX** — output is sorted by bucket then ID (was registration order), with a
   `--bucket` filter and `--json` output for scripting.
9. **Populate `HostInfo.BootID`/`Virt`/`Container`** — the JSON report schema had the fields but
   sysfacts never filled them; now reads `/proc/sys/kernel/random/boot_id`,
   `systemd-detect-virt`, and container markers (`/.dockerenv`, `/run/.containerenv`).
10. **Embed default profiles in the binary** — `--profile-dir` defaults to the relative
    `profiles/`, so the advertised single-static-binary flow silently lost profile YAMLs when
    run from any other cwd; the shipped profiles are `go:embed`ded as a fallback (on-disk files
    still win). README updated to document all of the above.

## New features

1. **`run --fail-on <severity>`** — gates the CI exit code (2) on failing checks at/above a
   severity threshold (`any`/`low`/…/`critical`/`never`); the exit path was also restructured
   so report files are flushed and closed before `os.Exit` (defers were skipped before).
2. **`run --html <path>`** — writes the styled standalone HTML report directly; the renderer
   was extracted from the PDF path into `internal/report/html` and is shared by both.
3. **`assessor explain <check-id>`** — prints a check's full metadata: description, severity,
   bucket, CIS references with URLs, profiles — for triaging findings from reports.
4. **`assessor cve lookup <package> <version>`** — queries the local cache offline for
   advisories affecting one package/version, printing ID, severity, CVSS score, and fixed
   versions (ecosystem auto-detected from the host's package manager, overridable with
   `--ecosystem`).
5. **New check `auth.shadow.hash_algorithm`** — flags accounts in `/etc/shadow` whose stored
   hashes use weak algorithms (DES, MD5, sha256crypt, sha1crypt, NT…) even when
   `ENCRYPT_METHOD` is already correct — old hashes persist until the next password change.
   Pure `scanWeakHashes`/`classifyHash` parsers with tests; evidence names the account and
   algorithm but never carries hash material.
