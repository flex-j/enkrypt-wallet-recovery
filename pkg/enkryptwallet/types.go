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
