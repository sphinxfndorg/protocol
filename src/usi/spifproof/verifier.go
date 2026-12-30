// Copyright (c) 2024-present Sphinx Core Dev
// SPDX-License-Identifier: MIT

package spifproof

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	keys "github.com/sphinxfndorg/protocol/src/usi/core/key"
	"github.com/sphinxfndorg/protocol/src/usi/core/sign"
	"github.com/syndtr/goleveldb/leveldb"
)

const MaxRequestBytes = 256 * 1024

// ReplayStore atomically consumes a challenge ID until its expiry. Production
// deployments must use one persistent store shared by the verifier instance.
type ReplayStore interface {
	Consume(id string, fingerprint [32]byte, address string, expiresAt, now int64) (fresh bool, sameProof bool, err error)
}

// LevelDBReplayStore persists consumed challenge IDs across process restarts.
// Run one verifier instance against each DB directory; LevelDB is not a
// distributed multi-writer store.
type LevelDBReplayStore struct {
	db *leveldb.DB
	mu sync.Mutex
}

func OpenLevelDBReplayStore(path string) (*LevelDBReplayStore, error) {
	db, err := leveldb.OpenFile(path, nil)
	if err != nil {
		return nil, fmt.Errorf("open SPIF replay database: %w", err)
	}
	return &LevelDBReplayStore{db: db}, nil
}

func (s *LevelDBReplayStore) Close() error { return s.db.Close() }

type replayRecord struct {
	ExpiresAt   int64    `json:"expiresAt"`
	Fingerprint [32]byte `json:"fingerprint"`
	Address     string   `json:"address"`
}

func (s *LevelDBReplayStore) Consume(id string, fingerprint [32]byte, address string, expiresAt, now int64) (bool, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := []byte("spif-ownership-v1:" + id)
	previous, err := s.db.Get(key, nil)
	if err == nil {
		// Preserve replay protection for records written by the earlier v1
		// format, which stored only the expiry epoch.
		if len(previous) == 8 {
			if int64(binary.BigEndian.Uint64(previous)) > now {
				return false, false, nil
			}
		} else {
			var record replayRecord
			if err := json.Unmarshal(previous, &record); err != nil || record.ExpiresAt == 0 || record.Address == "" {
				return false, false, fmt.Errorf("invalid replay-store record")
			}
			if record.ExpiresAt > now {
				return false, record.Address == address && subtle.ConstantTimeCompare(record.Fingerprint[:], fingerprint[:]) == 1, nil
			}
		}
	} else if !errors.Is(err, leveldb.ErrNotFound) {
		return false, false, err
	}
	value, err := json.Marshal(replayRecord{ExpiresAt: expiresAt, Fingerprint: fingerprint, Address: address})
	if err != nil {
		return false, false, err
	}
	if err := s.db.Put(key, value, nil); err != nil {
		return false, false, err
	}
	return true, false, nil
}

// PruneExpired removes expired challenge IDs from the persistent replay store.
func (s *LevelDBReplayStore) PruneExpired(now int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	iterator := s.db.NewIterator(nil, nil)
	defer iterator.Release()
	batch := new(leveldb.Batch)
	for iterator.Next() {
		if value := iterator.Value(); len(value) == 8 && int64(binary.BigEndian.Uint64(value)) <= now {
			batch.Delete(bytes.Clone(iterator.Key()))
			continue
		}
		var record replayRecord
		if json.Unmarshal(iterator.Value(), &record) == nil && record.ExpiresAt <= now {
			batch.Delete(bytes.Clone(iterator.Key()))
		}
	}
	if err := iterator.Error(); err != nil {
		return err
	}
	return s.db.Write(batch, nil)
}

type verifyRequest struct {
	Challenge       string `json:"challenge"`
	Signature       string `json:"signature"`
	PublicKey       string `json:"publicKey"`
	ExpectedAddress string `json:"expectedAddress"`
}

// VerifyResponse is returned by the verifier's HTTP endpoint.
type VerifyResponse struct {
	Valid          bool   `json:"valid"`
	Address        string `json:"address,omitempty"`
	SignatureBytes int    `json:"signatureBytes,omitempty"`
	VerificationMS int64  `json:"verificationMs,omitempty"`
	Error          string `json:"error,omitempty"`
}

// Verifier implements the authenticated, stateless-crypto plus persistent-
// replay-check HTTP endpoint used by the portal Worker.
type Verifier struct {
	token      []byte
	chainID    uint64
	siteDomain string
	replay     ReplayStore
	now        func() time.Time
}

func NewVerifier(token string, chainID uint64, siteDomain string, replay ReplayStore) (*Verifier, error) {
	if len(token) < 32 {
		return nil, fmt.Errorf("SPIF verifier bearer token must be at least 32 bytes")
	}
	if chainID == 0 || replay == nil || !IsAllowedSiteDomain(siteDomain) {
		return nil, fmt.Errorf("SPIF verifier chain ID, allowed site domain, and replay store are required")
	}
	return &Verifier{token: []byte(token), chainID: chainID, siteDomain: siteDomain, replay: replay, now: time.Now}, nil
}

func (v *Verifier) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/verify-ownership" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, VerifyResponse{Error: "method not allowed"})
		return
	}
	if !v.authenticated(r) {
		writeJSON(w, http.StatusUnauthorized, VerifyResponse{Error: "unauthorized"})
		return
	}
	if r.ContentLength > MaxRequestBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, VerifyResponse{Error: "request too large"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input verifyRequest
	if err := decoder.Decode(&input); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, VerifyResponse{Error: "request too large"})
			return
		}
		writeJSON(w, http.StatusBadRequest, VerifyResponse{Error: "malformed proof request"})
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, VerifyResponse{Error: "request too large"})
			return
		}
		writeJSON(w, http.StatusBadRequest, VerifyResponse{Error: "malformed proof request"})
		return
	}
	response, status := v.verify(input)
	writeJSON(w, status, response)
}

func (v *Verifier) authenticated(r *http.Request) bool {
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	candidate := []byte(strings.TrimPrefix(header, prefix))
	return len(candidate) == len(v.token) && subtle.ConstantTimeCompare(candidate, v.token) == 1
}

func (v *Verifier) verify(input verifyRequest) (VerifyResponse, int) {
	if len(input.Challenge) == 0 || len(input.Challenge) > MaxTextBytes ||
		len(input.Signature) == 0 || len(input.Signature) > base64.StdEncoding.EncodedLen(MaxSigBytes) ||
		len(input.PublicKey) == 0 || len(input.PublicKey) > base64.StdEncoding.EncodedLen(MaxPubBytes) ||
		len(input.ExpectedAddress) == 0 || len(input.ExpectedAddress) > 96 {
		return VerifyResponse{Error: "proof fields exceed limits"}, http.StatusBadRequest
	}

	now := v.now()
	challenge, err := ParseChallenge(input.Challenge, v.chainID, v.siteDomain, now)
	if err != nil || challenge.Address != input.ExpectedAddress {
		return VerifyResponse{Error: "ownership proof is invalid"}, http.StatusBadRequest
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(input.Signature)
	if err != nil || len(signature) != ExpectedSigBytes || base64.StdEncoding.EncodeToString(signature) != input.Signature {
		return VerifyResponse{Error: "ownership proof is invalid"}, http.StatusBadRequest
	}
	publicKey, err := base64.StdEncoding.Strict().DecodeString(input.PublicKey)
	if err != nil || len(publicKey) != ExpectedPubKeyBytes || base64.StdEncoding.EncodeToString(publicKey) != input.PublicKey {
		return VerifyResponse{Error: "ownership proof is invalid"}, http.StatusBadRequest
	}
	started := time.Now()
	derivedAddress := keys.GetPublicKeyFingerprintFromBytes(publicKey, keys.OrgSPIF)
	if derivedAddress != challenge.Address {
		return VerifyResponse{Error: "ownership proof is invalid"}, http.StatusBadRequest
	}
	valid, err := sign.VerifyOwnershipProofMessage([]byte(challenge.Text), &sign.Signature{Signature: signature}, publicKey)
	if err != nil || !valid {
		return VerifyResponse{Error: "ownership proof is invalid"}, http.StatusBadRequest
	}
	fingerprint := proofFingerprint(input, signature, publicKey)
	fresh, sameProof, err := v.replay.Consume(challenge.ID, fingerprint, derivedAddress, challenge.ExpiresAt, now.Unix())
	if err != nil {
		return VerifyResponse{Error: "verifier storage unavailable"}, http.StatusServiceUnavailable
	}
	if !fresh && !sameProof {
		return VerifyResponse{Error: "challenge already used"}, http.StatusConflict
	}
	return VerifyResponse{
		Valid: true, Address: derivedAddress, SignatureBytes: len(signature),
		VerificationMS: time.Since(started).Milliseconds(),
	}, http.StatusOK
}

// proofFingerprint makes a successful verification idempotent across a lost
// HTTP response. It is replay metadata only; SPHINCS+ verification remains
// the authority for accepting the proof.
func proofFingerprint(input verifyRequest, signature, publicKey []byte) [32]byte {
	h := sha256.New()
	for _, part := range [][]byte{[]byte(input.Challenge), signature, publicKey, []byte(input.ExpectedAddress)} {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		_, _ = h.Write(size[:])
		_, _ = h.Write(part)
	}
	var fingerprint [32]byte
	copy(fingerprint[:], h.Sum(nil))
	return fingerprint
}

func writeJSON(w http.ResponseWriter, status int, value VerifyResponse) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
