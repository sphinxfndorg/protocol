// Copyright (c) 2024-present Sphinx Core Dev
// SPDX-License-Identifier: MIT

// Package spifproof implements domain-separated SPIF ownership proofs used to
// link an investor portal account to a locally-held USI key.
package spifproof

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	keys "github.com/sphinxfndorg/protocol/src/usi/core/key"
	"github.com/sphinxfndorg/protocol/src/usi/core/sign"
)

const (
	DomainPrefix        = "SPHINX:SPIF-OWNERSHIP:V1"
	SiteDomain          = "investor.sphinxfnd.org"
	StagingSiteDomain   = "investor-staging.sphinxfnd.org"
	AllowedParamSetID   = "SPHINXHASH-128s-robust"
	ExpectedPubKeyBytes = 32
	ExpectedSigBytes    = 4864
	ChallengeTTL        = 15 * time.Minute
	MaxTextBytes        = 1024
	MaxSigBytes         = ExpectedSigBytes
	MaxPubBytes         = ExpectedPubKeyBytes
)

var (
	addressPattern  = regexp.MustCompile(`^SPIF(?: [0-9A-F]{4}){16}$`)
	identityPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	noncePattern    = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// Challenge is the strictly parsed, canonical portal ownership challenge.
// Text contains the exact UTF-8 bytes signed by USI and verified by the Go
// service. Do not reconstruct the signed bytes from fields after parsing.
type Challenge struct {
	Site       string
	ChainID    uint64
	InvestorID string
	Address    string
	ID         string
	Nonce      string
	ExpiresAt  int64
	Text       string
}

// OwnershipProof is the only output of the USI ownership-signing action. It
// is deliberately not a transaction envelope and contains no transaction
// fields, nonce, authorization bundle, or private key material.
type OwnershipProof struct {
	Purpose     string `json:"purpose"`
	ChallengeID string `json:"challengeId"`
	Signature   string `json:"signature"`
	PublicKey   string `json:"publicKey"`
}

// ParseChallenge accepts only the exact v1 field set, order, and formatting.
// expectedSiteDomain and expectedChainID must come from trusted environment
// configuration. Production and staging domains are intentionally disjoint.
func ParseChallenge(text string, expectedChainID uint64, expectedSiteDomain string, now time.Time) (Challenge, error) {
	if len(text) == 0 || len(text) > MaxTextBytes || strings.ContainsRune(text, '\r') {
		return Challenge{}, fmt.Errorf("challenge size or line endings are invalid")
	}
	lines := strings.Split(text, "\n")
	if len(lines) != 8 || lines[0] != DomainPrefix {
		return Challenge{}, fmt.Errorf("unsupported ownership challenge format")
	}
	fields := [][2]string{
		{"site", ""}, {"chain_id", ""}, {"investor_id", ""}, {"spif_address", ""},
		{"challenge_id", ""}, {"nonce", ""}, {"expires_at", ""},
	}
	for i := range fields {
		prefix := fields[i][0] + "="
		if !strings.HasPrefix(lines[i+1], prefix) || strings.Count(lines[i+1], "=") != 1 {
			return Challenge{}, fmt.Errorf("challenge fields are missing, duplicated, reordered, or malformed")
		}
		fields[i][1] = strings.TrimPrefix(lines[i+1], prefix)
		if fields[i][1] == "" {
			return Challenge{}, fmt.Errorf("challenge field %s is empty", fields[i][0])
		}
	}
	if !IsAllowedSiteDomain(expectedSiteDomain) || fields[0][1] != expectedSiteDomain {
		return Challenge{}, fmt.Errorf("challenge site is not trusted")
	}
	chainID, err := strconv.ParseUint(fields[1][1], 10, 64)
	if err != nil || strconv.FormatUint(chainID, 10) != fields[1][1] || chainID == 0 || chainID != expectedChainID {
		return Challenge{}, fmt.Errorf("challenge chain ID is not trusted")
	}
	if !identityPattern.MatchString(fields[2][1]) || !identityPattern.MatchString(fields[4][1]) {
		return Challenge{}, fmt.Errorf("challenge identity fields are malformed")
	}
	if !addressPattern.MatchString(fields[3][1]) {
		return Challenge{}, fmt.Errorf("challenge SPIF address is not canonical")
	}
	if !noncePattern.MatchString(fields[5][1]) {
		return Challenge{}, fmt.Errorf("challenge nonce is malformed")
	}
	nonce, err := base64.RawURLEncoding.DecodeString(fields[5][1])
	if err != nil || len(nonce) != 32 {
		return Challenge{}, fmt.Errorf("challenge nonce is malformed")
	}
	expiresAt, err := strconv.ParseInt(fields[6][1], 10, 64)
	if err != nil || expiresAt <= now.Unix() || strconv.FormatInt(expiresAt, 10) != fields[6][1] {
		return Challenge{}, fmt.Errorf("challenge is expired or has an invalid expiry")
	}
	if expiresAt > now.Add(ChallengeTTL).Unix()+2 {
		return Challenge{}, fmt.Errorf("challenge expiry exceeds the allowed lifetime")
	}
	return Challenge{
		Site: fields[0][1], ChainID: chainID, InvestorID: fields[2][1], Address: fields[3][1],
		ID: fields[4][1], Nonce: fields[5][1], ExpiresAt: expiresAt, Text: text,
	}, nil
}

// IsAllowedSiteDomain prevents a verifier or USI configuration from trusting
// arbitrary challenge sites.
func IsAllowedSiteDomain(domain string) bool {
	return domain == SiteDomain || domain == StagingSiteDomain
}

// SiteDomainForEnvironment maps trusted deployment names to their single
// allowed SPIF challenge domain.
func SiteDomainForEnvironment(environment string) (string, error) {
	switch environment {
	case "production":
		return SiteDomain, nil
	case "staging":
		return StagingSiteDomain, nil
	default:
		return "", fmt.Errorf("unsupported SPIF verifier environment %q", environment)
	}
}

// SignOwnershipChallenge signs the exact challenge bytes using the existing
// USI signer. The local key must derive to the challenged SPIF address.
func SignOwnershipChallenge(text, passphrase string, expectedChainID uint64, expectedSiteDomain string, now time.Time) (OwnershipProof, Challenge, error) {
	challenge, err := ParseChallenge(text, expectedChainID, expectedSiteDomain, now)
	if err != nil {
		return OwnershipProof{}, Challenge{}, err
	}
	if strings.TrimSpace(passphrase) == "" {
		return OwnershipProof{}, Challenge{}, fmt.Errorf("unlock the USI key before signing")
	}
	sig, err := sign.Sign([]byte(text), passphrase)
	if err != nil {
		return OwnershipProof{}, Challenge{}, fmt.Errorf("sign ownership challenge: %w", err)
	}
	if len(sig.Signature) != ExpectedSigBytes || len(sig.PublicKey) != ExpectedPubKeyBytes {
		return OwnershipProof{}, Challenge{}, fmt.Errorf("USI returned an invalid signature or public key size")
	}
	derived := keys.GetPublicKeyFingerprintFromBytes(sig.PublicKey, keys.OrgSPIF)
	if derived != challenge.Address {
		return OwnershipProof{}, Challenge{}, fmt.Errorf("unlocked USI key does not match the challenged SPIF address")
	}
	return OwnershipProof{
		Purpose: DomainPrefix, ChallengeID: challenge.ID,
		Signature: base64.StdEncoding.EncodeToString(sig.Signature),
		PublicKey: base64.StdEncoding.EncodeToString(sig.PublicKey),
	}, challenge, nil
}
