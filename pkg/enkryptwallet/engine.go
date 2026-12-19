package enkryptwallet

import (
	"encoding/json"
	"fmt"
	"strings"
)

// allowedWordCounts lists the BIP39 mnemonic lengths.
var allowedWordCounts = map[int]bool{12: true, 15: true, 18: true, 21: true, 24: true}

// entropyBits maps a mnemonic word count to its entropy size in bits.
func entropyBits(words int) int {
	return words * 11 * 32 / 33
}

// Engine performs offline validation and batch scanning of wallet backups.
type Engine struct {
	opts Options
}

// NewEngine builds an Engine with the supplied options.
func NewEngine(opts Options) *Engine {
	return &Engine{opts: opts}
}

// Scan evaluates one named input and returns its artifact record.
func (e *Engine) Scan(name, content string) Artifact {
	a := Artifact{Name: name, Kind: KindUnknown}
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		a.Findings = append(a.Findings, Finding{Level: "error", Code: "empty", Message: "input is empty"})
		return a
	}
	if strings.HasPrefix(trimmed, "{") {
		e.scanKeystore(&a, trimmed)
		return a
	}
	if looksLikeMnemonic(trimmed) {
		e.scanMnemonic(&a, trimmed)
		return a
	}
	e.scanRawKey(&a, trimmed)
	return a
}

// ScanBatch scans every entry and aggregates the results.
func (e *Engine) ScanBatch(entries map[string]string) Report {
	rep := Report{}
	for name, content := range entries {
		rep.Artifacts = append(rep.Artifacts, e.Scan(name, content))
	}
	rep.Total = len(rep.Artifacts)
	rep.Valid = rep.ValidCount()
	rep.Invalid = rep.Total - rep.Valid
	return rep
}

func looksLikeMnemonic(s string) bool {
	fields := strings.Fields(s)
	if len(fields) < 2 {
		return false
	}
	for _, f := range fields {
		if !isWord(f) {
			return false
		}
	}
	return true
}

func isWord(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return true
}

func (e *Engine) scanMnemonic(a *Artifact, content string) {
	a.Kind = KindMnemonic
	fields := strings.Fields(strings.ToLower(content))
	a.WordCount = len(fields)
	if !allowedWordCounts[a.WordCount] {
		a.Findings = append(a.Findings, Finding{
			Level:   "error",
			Code:    "word-count",
			Message: fmt.Sprintf("unexpected mnemonic length: %d", a.WordCount),
		})
		return
	}
	a.Entropy = entropyBits(a.WordCount)
	a.Valid = true
	a.Candidates = append(a.Candidates, Candidate{
		Label:    "mnemonic",
		Material: strings.Join(fields, " "),
		Kind:     KindMnemonic,
	})
}

func (e *Engine) scanKeystore(a *Artifact, content string) {
	a.Kind = KindKeystore
	var doc map[string]any
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		a.Findings = append(a.Findings, Finding{Level: "error", Code: "json", Message: "keystore is not valid json"})
		return
	}
	version, hasVersion := doc["version"]
	cryptoField, hasCrypto := doc["crypto"]
	if !hasVersion || !hasCrypto {
		a.Findings = append(a.Findings, Finding{Level: "error", Code: "schema", Message: "keystore requires version and crypto fields"})
		return
	}
	if _, ok := version.(float64); !ok {
		a.Findings = append(a.Findings, Finding{Level: "error", Code: "schema", Message: "keystore version must be numeric"})
		return
	}
	if _, ok := cryptoField.(map[string]any); !ok {
		a.Findings = append(a.Findings, Finding{Level: "error", Code: "schema", Message: "keystore crypto must be an object"})
		return
	}
	a.Valid = true
	a.Candidates = append(a.Candidates, Candidate{
		Label:    "keystore",
		Material: NormalizeMaterial(content),
		Kind:     KindKeystore,
	})
}

func (e *Engine) scanRawKey(a *Artifact, content string) {
	a.Kind = KindRawKey
	body := strings.TrimPrefix(strings.TrimSpace(content), "0x")
	if !IsHex(body) {
		a.Kind = KindUnknown
		a.Findings = append(a.Findings, Finding{Level: "error", Code: "format", Message: "input is neither a mnemonic, keystore nor hex key"})
		return
	}
	if len(body) != 64 {
		a.Findings = append(a.Findings, Finding{
			Level:   "error",
			Code:    "key-length",
			Message: fmt.Sprintf("expected 64 hex characters, got %d", len(body)),
		})
		return
	}
	a.Valid = true
	a.Candidates = append(a.Candidates, Candidate{
		Label:    "raw-key",
		Material: NormalizeMaterial(body),
		Kind:     KindRawKey,
	})
}
