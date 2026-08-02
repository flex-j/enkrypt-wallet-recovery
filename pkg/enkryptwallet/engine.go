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

