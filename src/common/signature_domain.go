package common

import "bytes"

// SPIFOwnershipSignedPrefix identifies bytes reserved for one-time SPIF
// ownership proofs. Transaction and general-purpose signatures must not use
// messages beginning with this prefix.
const SPIFOwnershipSignedPrefix = "SPHINX:SPIF-OWNERSHIP:"

// IsSPIFOwnershipSignedMessage reports whether the signed bytes begin with
// the reserved ownership-proof domain. It intentionally matches every
// version, so adding a future ownership-proof version cannot bypass checks.
func IsSPIFOwnershipSignedMessage(message []byte) bool {
	return bytes.HasPrefix(message, []byte(SPIFOwnershipSignedPrefix))
}
