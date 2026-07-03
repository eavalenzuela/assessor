package auth

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/t3rmit3/assessor/internal/engine"
	"github.com/t3rmit3/assessor/internal/evidence"
	"github.com/t3rmit3/assessor/internal/finding"
	"github.com/t3rmit3/assessor/internal/sysfacts"
)

type shadowHashCheck struct{}

func (shadowHashCheck) Meta() finding.Metadata {
	return finding.Metadata{
		ID:          "auth.shadow.hash_algorithm",
		Title:       "Stored password hashes use a strong algorithm",
		Bucket:      "auth",
		Severity:    finding.SevHigh,
		Description: "Accounts hashed with DES, MD5, SHA-256-crypt etc. stay weak until the next password change even after ENCRYPT_METHOD is fixed",
		Refs: []finding.Reference{
			{Source: "CIS", ID: "5.4"},
		},
		Profiles: []string{"server", "workstation", "cis-l1"},
	}
}

func (shadowHashCheck) Run(ctx context.Context, _ sysfacts.Facts) finding.Finding {
	const path = "/etc/shadow"
	f, err := os.Open(path)
	if err != nil {
		return finding.Finding{Status: finding.StatusError, Err: err.Error()}
	}
	defer f.Close()
	bad, evs := scanWeakHashes(f, path)
	if len(bad) == 0 {
		return finding.Finding{Status: finding.StatusPass, Message: "all password hashes use strong algorithms"}
	}
	return finding.Finding{
		Status:   finding.StatusFail,
		Message:  fmt.Sprintf("weak password hash algorithm on: %s", strings.Join(bad, ", ")),
		Evidence: evs,
		Remediation: finding.Remediation{
			Description: "Set ENCRYPT_METHOD YESCRYPT (or SHA512) in /etc/login.defs, then force a password change so the hash is re-computed.",
			Commands:    []string{"chage -d 0 <user>"},
		},
	}
}

// scanWeakHashes returns accounts in a shadow stream whose password hash uses
// a weak or legacy algorithm. Locked accounts ("!", "*" prefixes) and empty
// fields are skipped — password login is disabled there (empty fields are the
// auth.shadow.empty_password check's job). Evidence carries only the account
// name and algorithm, never the hash itself. `path` only labels the evidence.
func scanWeakHashes(r io.Reader, path string) (bad []string, evs []finding.Evidence) {
	s := bufio.NewScanner(r)
	lineNo := 0
	for s.Scan() {
		lineNo++
		fields := strings.Split(s.Text(), ":")
		if len(fields) < 2 {
			continue
		}
		hash := fields[1]
		if hash == "" || strings.HasPrefix(hash, "!") || strings.HasPrefix(hash, "*") {
			continue
		}
		algo, weak := classifyHash(hash)
		if !weak {
			continue
		}
		bad = append(bad, fmt.Sprintf("%s (%s)", fields[0], algo))
		evs = append(evs, evidence.FileLine(path, lineNo, fmt.Sprintf("%s: %s hash", fields[0], algo)))
	}
	return bad, evs
}

// classifyHash names a crypt(3) hash's algorithm from its prefix and reports
// whether it is weak. Strong: yescrypt, gost-yescrypt, scrypt, sha512crypt,
// bcrypt. Everything else — md5crypt, sha256crypt, sha1crypt, NT, 13-char
// DES, or unrecognized legacy formats — is flagged.
func classifyHash(hash string) (algo string, weak bool) {
	switch {
	case strings.HasPrefix(hash, "$y$"):
		return "yescrypt", false
	case strings.HasPrefix(hash, "$gy$"):
		return "gost-yescrypt", false
	case strings.HasPrefix(hash, "$7$"):
		return "scrypt", false
	case strings.HasPrefix(hash, "$6$"):
		return "sha512crypt", false
	case strings.HasPrefix(hash, "$2a$"), strings.HasPrefix(hash, "$2b$"), strings.HasPrefix(hash, "$2y$"):
		return "bcrypt", false
	case strings.HasPrefix(hash, "$5$"):
		return "sha256crypt", true
	case strings.HasPrefix(hash, "$1$"):
		return "md5crypt", true
	case strings.HasPrefix(hash, "$md5"):
		return "sunmd5", true
	case strings.HasPrefix(hash, "$sha1"):
		return "sha1crypt", true
	case strings.HasPrefix(hash, "$3$"):
		return "nthash", true
	case !strings.HasPrefix(hash, "$") && len(hash) == 13:
		return "descrypt", true
	}
	return "unknown", true
}

func init() {
	engine.Register(shadowHashCheck{})
}
