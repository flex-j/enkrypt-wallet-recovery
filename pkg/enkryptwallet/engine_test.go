package enkryptwallet

import (
	"strings"
	"testing"
)

func TestScanMnemonicAndKeystore(t *testing.T) {
	engine := NewEngine(Options{Strict: true})
