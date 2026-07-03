package cve

import (
	"math"
	"strings"
)

// CVSS3BaseScore parses a CVSS v3.0/v3.1 vector string
// ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") and computes the base
// score per the first.org specification. Returns ok=false for vectors that
// are not v3 or are missing any base metric.
func CVSS3BaseScore(vector string) (float64, bool) {
	parts := strings.Split(vector, "/")
	if len(parts) == 0 || (!strings.HasPrefix(parts[0], "CVSS:3.0") && !strings.HasPrefix(parts[0], "CVSS:3.1")) {
		return 0, false
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if !ok {
			continue
		}
		m[k] = v
	}
	for _, req := range []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"} {
		if m[req] == "" {
			return 0, false
		}
	}
	scopeChanged := m["S"] == "C"

	av, ok := metricWeight(m["AV"], map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	if !ok {
		return 0, false
	}
	ac, ok := metricWeight(m["AC"], map[string]float64{"L": 0.77, "H": 0.44})
	if !ok {
		return 0, false
	}
	prWeights := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if scopeChanged {
		prWeights = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, ok := metricWeight(m["PR"], prWeights)
	if !ok {
		return 0, false
	}
	ui, ok := metricWeight(m["UI"], map[string]float64{"N": 0.85, "R": 0.62})
	if !ok {
		return 0, false
	}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	conf, ok := metricWeight(m["C"], cia)
	if !ok {
		return 0, false
	}
	integ, ok := metricWeight(m["I"], cia)
	if !ok {
		return 0, false
	}
	avail, ok := metricWeight(m["A"], cia)
	if !ok {
		return 0, false
	}

	iss := 1 - (1-conf)*(1-integ)*(1-avail)
	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	exploitability := 8.22 * av * ac * pr * ui
	if impact <= 0 {
		return 0, true
	}
	score := impact + exploitability
	if scopeChanged {
		score *= 1.08
	}
	if score > 10 {
		score = 10
	}
	return roundup(score), true
}

func metricWeight(v string, weights map[string]float64) (float64, bool) {
	w, ok := weights[v]
	return w, ok
}

// roundup implements the CVSS v3.1 Roundup function: the smallest number,
// specified to one decimal place, that is >= its input. The integer detour
// avoids the floating-point wobble the spec's appendix warns about.
func roundup(x float64) float64 {
	i := int(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return (math.Floor(float64(i)/10000) + 1) / 10
}

// SeverityFromScore maps a CVSS base score to the standard qualitative
// severity rating (first.org CVSS v3.1 §5).
func SeverityFromScore(score float64) Severity {
	switch {
	case score >= 9.0:
		return SevCritical
	case score >= 7.0:
		return SevHigh
	case score >= 4.0:
		return SevMedium
	case score > 0:
		return SevLow
	}
	return SevNone
}
