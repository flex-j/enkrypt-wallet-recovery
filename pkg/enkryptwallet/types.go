package enkryptwallet

import "strings"

// Kind classifies a scanned artifact found in a wallet backup.
type Kind string

const (
	KindMnemonic Kind = "mnemonic"
	KindKeystore Kind = "keystore"
	KindRawKey   Kind = "raw-key"
	KindUnknown  Kind = "unknown"
)

// Finding is a single observation recorded while scanning one artifact.
type Finding struct {
	Level   string
	Code    string
	Message string
}

// Candidate is a normalized secret material extracted from an artifact.
type Candidate struct {
	Label    string
	Material string
	Kind     Kind
}

// Artifact is the scan result for one named input entry.
type Artifact struct {
	Name       string
	Kind       Kind
	Valid      bool
	WordCount  int
	Entropy    int
	Findings   []Finding
	Candidates []Candidate
}

// Report aggregates every scanned artifact.
type Report struct {
	Artifacts []Artifact
	Total     int
	Valid     int
	Invalid   int
}

// Options tunes how strictly the engine validates inputs.
type Options struct {
	Strict bool
}

// NormalizeMaterial lowercases and strips whitespace from a candidate.
func NormalizeMaterial(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

// IsHex reports whether s is a non-empty run of hex digits.
func IsHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}

// HasFinding reports whether the artifact recorded a finding with the given code.
func (a Artifact) HasFinding(code string) bool {
	for _, f := range a.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

// ValidCount returns how many artifacts passed validation.
func (r Report) ValidCount() int {
	n := 0
	for _, a := range r.Artifacts {
		if a.Valid {
			n++
		}
	}
	return n
}
