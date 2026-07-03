package cve

import "testing"

// Expected scores are the published values for these vectors (NVD / first.org
// calculator), so the test pins the implementation to the spec.
func TestCVSS3BaseScore(t *testing.T) {
	cases := []struct {
		vector string
		want   float64
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0},
		{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5},
		{"CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1}, // classic reflected XSS
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0}, // no impact
	}
	for _, tc := range cases {
		got, ok := CVSS3BaseScore(tc.vector)
		if !ok {
			t.Errorf("CVSS3BaseScore(%q): ok=false, want a score", tc.vector)
			continue
		}
		if got != tc.want {
			t.Errorf("CVSS3BaseScore(%q) = %.1f, want %.1f", tc.vector, got, tc.want)
		}
	}
}

func TestCVSS3BaseScoreRejects(t *testing.T) {
	cases := []string{
		"",
		"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",          // no CVSS:3.x prefix
		"CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",          // v2 vector
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N",            // v4 vector
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",     // missing A
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", // invalid metric value
	}
	for _, vector := range cases {
		if _, ok := CVSS3BaseScore(vector); ok {
			t.Errorf("CVSS3BaseScore(%q): ok=true, want rejection", vector)
		}
	}
}

func TestSeverityFromScore(t *testing.T) {
	cases := []struct {
		score float64
		want  Severity
	}{
		{0, SevNone},
		{0.1, SevLow},
		{3.9, SevLow},
		{4.0, SevMedium},
		{6.9, SevMedium},
		{7.0, SevHigh},
		{8.9, SevHigh},
		{9.0, SevCritical},
		{10.0, SevCritical},
	}
	for _, tc := range cases {
		if got := SeverityFromScore(tc.score); got != tc.want {
			t.Errorf("SeverityFromScore(%.1f) = %s, want %s", tc.score, got, tc.want)
		}
	}
}
