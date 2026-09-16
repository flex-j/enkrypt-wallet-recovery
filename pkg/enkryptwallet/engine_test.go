package enkryptwallet

import (
	"strings"
	"testing"
)

func TestScanMnemonicAndKeystore(t *testing.T) {
	engine := NewEngine(Options{Strict: true})

	mnemonic := "abandon ability able about above absent absorb abstract absurd abuse access accident"
	art := engine.Scan("phrase.txt", mnemonic)
	if art.Kind != KindMnemonic {
		t.Fatalf("expected mnemonic kind, got %s", art.Kind)
	}
	if !art.Valid {
		t.Fatalf("expected valid mnemonic, findings: %v", art.Findings)
	}
	if art.WordCount != 12 || art.Entropy != 128 {
		t.Fatalf("unexpected mnemonic metadata: words=%d entropy=%d", art.WordCount, art.Entropy)
	}
	if len(art.Candidates) != 1 || art.Candidates[0].Kind != KindMnemonic {
		t.Fatalf("expected one mnemonic candidate, got %v", art.Candidates)
	}

	keystore := `{"version":3,"crypto":{"cipher":"aes-128-ctr"},"id":"sample"}`
	ks := engine.Scan("frame-keystore.json", keystore)
	if ks.Kind != KindKeystore || !ks.Valid {
		t.Fatalf("expected valid keystore, got kind=%s valid=%v findings=%v", ks.Kind, ks.Valid, ks.Findings)
	}
	if len(ks.Candidates) != 1 || ks.Candidates[0].Kind != KindKeystore {
		t.Fatalf("expected one keystore candidate, got %v", ks.Candidates)
	}
}

func TestBatchRejectsBadInputs(t *testing.T) {
	engine := NewEngine(Options{})
	goodKey := strings.Repeat("a", 64)
	report := engine.ScanBatch(map[string]string{
		"key.txt":       goodKey,
		"short.txt":     "abc123",
		"empty.txt":     "   ",
		"broken.json":   `{"version":3}`,
		"phrase.txt":    "abandon ability able about above absent absorb abstract absurd abuse access accident",
		"truncated.txt": "abandon ability able",
	})

	if report.Total != 6 {
		t.Fatalf("expected 6 artifacts, got %d", report.Total)
	}
	if report.Valid != 2 {
		t.Fatalf("expected 2 valid artifacts, got %d", report.Valid)
	}
	if report.Invalid != 4 {
		t.Fatalf("expected 4 invalid artifacts, got %d", report.Invalid)
	}

	byName := map[string]Artifact{}
	for _, a := range report.Artifacts {
		byName[a.Name] = a
	}
	if !byName["key.txt"].Valid {
		t.Fatalf("expected valid raw key, got %+v", byName["key.txt"])
	}
	if byName["short.txt"].Valid {
		t.Fatalf("expected short key to be rejected, got %+v", byName["short.txt"])
	}
	if byName["empty.txt"].Valid || !byName["empty.txt"].HasFinding("empty") {
		t.Fatalf("expected empty input finding, got %+v", byName["empty.txt"])
	}
	if byName["broken.json"].Valid || !byName["broken.json"].HasFinding("schema") {
		t.Fatalf("expected keystore schema finding, got %+v", byName["broken.json"])
	}
	if byName["truncated.txt"].Valid || !byName["truncated.txt"].HasFinding("word-count") {
		t.Fatalf("expected mnemonic word-count finding, got %+v", byName["truncated.txt"])
	}
}
