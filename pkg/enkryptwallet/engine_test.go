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
