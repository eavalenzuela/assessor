package profiles

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/t3rmit3/assessor/internal/finding"
)

// The shipped profiles are embedded in the binary; a --profile-dir with no
// matching YAML (the default relative "profiles" run from any other cwd) must
// still resolve server/workstation/cis-l1 instead of silently degrading to
// the legacy name-only filter.
func TestLoadEmbeddedFallback(t *testing.T) {
	p, err := Load(t.TempDir(), "server")
	if err != nil {
		t.Fatal(err)
	}
	if p == nil {
		t.Fatal("Load returned nil profile")
	}
	if len(p.IncludeBuckets) == 0 {
		t.Fatalf("embedded server profile not loaded: %+v", p)
	}
	if !p.Match(finding.Metadata{ID: "kernel.sysctl.hardening", Bucket: "kernel"}) {
		t.Error("kernel bucket should match the server profile")
	}
	if p.Match(finding.Metadata{ID: "fs.suid.inventory", Bucket: "fs"}) {
		t.Error("fs.suid.inventory is excluded by the server profile")
	}
}

func TestLoadDiskOverridesEmbedded(t *testing.T) {
	dir := t.TempDir()
	yaml := "name: server\ninclude_buckets: [ssh]\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := Load(dir, "server")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.IncludeBuckets) != 1 || p.IncludeBuckets[0] != "ssh" {
		t.Errorf("disk profile not preferred over embedded: %+v", p)
	}
}

func TestLoadUnknownNameFallsBackToLegacy(t *testing.T) {
	p, err := Load(t.TempDir(), "my-custom-role")
	if err != nil {
		t.Fatal(err)
	}
	if p == nil || p.Name != "my-custom-role" {
		t.Fatalf("want synthetic name-only profile, got %+v", p)
	}
	if len(p.IncludeBuckets)+len(p.ExcludeBuckets)+len(p.IncludeIDs)+len(p.ExcludeIDs) != 0 {
		t.Errorf("synthetic profile must have no lists: %+v", p)
	}
	// Name-only profile: inline metadata filtering applies.
	if !p.Match(finding.Metadata{ID: "x", Profiles: []string{"my-custom-role"}}) {
		t.Error("inline profile name should match")
	}
	if p.Match(finding.Metadata{ID: "y", Profiles: []string{"other"}}) {
		t.Error("non-matching inline profile should not match")
	}
}

func TestLoadEmptyName(t *testing.T) {
	p, err := Load("profiles", "")
	if err != nil || p != nil {
		t.Errorf("Load with empty name = (%+v, %v), want (nil, nil)", p, err)
	}
}
