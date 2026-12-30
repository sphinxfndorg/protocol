// Copyright (c) 2024-present Sphinx Core Dev
// SPDX-License-Identifier: MIT

package spifproof_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sphinxfndorg/protocol/src/common"
	"github.com/sphinxfndorg/protocol/src/core/hashtree"
	params "github.com/sphinxfndorg/protocol/src/core/sthincs/config"
	corekey "github.com/sphinxfndorg/protocol/src/core/sthincs/key/backend"
	chainauth "github.com/sphinxfndorg/protocol/src/core/sthincs/sign/backend"
	"github.com/sphinxfndorg/protocol/src/crypto/STHINCS/sthincs"
	keys "github.com/sphinxfndorg/protocol/src/usi/core/key"
	"github.com/sphinxfndorg/protocol/src/usi/core/sign"
	"github.com/sphinxfndorg/protocol/src/usi/spifproof"
	"github.com/syndtr/goleveldb/leveldb"
)

const (
	testPassphraseOne = "integration-test-passphrase-one"
	testPassphraseTwo = "integration-test-passphrase-two"
	testVerifierToken = "test-only-verifier-bearer-token-32-bytes-min"
	childOutputEnv    = "SPIF_OWNERSHIP_TEST_OUTPUT"
)

type generatedFixture struct {
	Address          string                   `json:"address"`
	Challenge        string                   `json:"challenge"`
	Proof            spifproof.OwnershipProof `json:"proof"`
	StagingChallenge string                   `json:"stagingChallenge"`
	StagingProof     spifproof.OwnershipProof `json:"stagingProof"`
	Transaction      transactionFixture       `json:"transaction"`
	WrongSig         string                   `json:"wrongSignature"`
	WrongPubKey      string                   `json:"wrongPublicKey"`
}

func TestOwnershipChallengeSplitIntoTransactionPrefixIsRejected(t *testing.T) {
	fixture := runRealUSISigner(t)
	challenge := []byte(fixture.Challenge)
	if len(challenge) <= 24 {
		t.Fatal("ownership challenge unexpectedly short")
	}
	timestamp, nonce, message := challenge[:8], challenge[8:24], challenge[24:]
	assembled := append(append(append([]byte{}, timestamp...), nonce...), message...)
	if string(assembled) != fixture.Challenge {
		t.Fatal("split did not preserve exact signed challenge bytes")
	}

	sp, err := params.NewSTHINCSParameters()
	if err != nil {
		t.Fatal(err)
	}
	sigBytes := mustDecode(t, fixture.Proof.Signature)
	pkBytes := mustDecode(t, fixture.Proof.PublicKey)
	sig, err := sthincs.DeserializeSignature(sp.Params, sigBytes)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := sthincs.DeserializePK(sp.Params, pkBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !sthincs.Spx_verify(sp.Params, assembled, sig, pk) {
		t.Fatal("real USI ownership signature failed low-level verification")
	}
	if ok, err := sign.Verify(assembled, &sign.Signature{Signature: sigBytes, PublicKey: pkBytes}, pkBytes); ok || err == nil {
		t.Fatalf("general-purpose verifier accepted ownership bytes: ok=%v err=%v", ok, err)
	}

	commitment := chainauth.SigCommitment(sigBytes, pkBytes, timestamp, nonce, message)
	chunkSize := len(sigBytes) / 4
	parts := make([][]byte, 5)
	for i := 0; i < 4; i++ {
		start := i * chunkSize
		end := start + chunkSize
		if i == 3 {
			end = len(sigBytes)
		}
		parts[i] = append([]byte(nil), sigBytes[start:end]...)
	}
	parts[0] = append(append([]byte(nil), commitment...), parts[0]...)
	parts[4] = chainauth.CommitmentLeaf(commitment)
	tree := hashtree.NewHashTree(parts)
	if err := tree.Build(); err != nil {
		t.Fatal(err)
	}
	root := hashtree.HashToBytes32(tree.Root.Hash)
	proof, err := chainauth.GenerateReceiptProof(message, timestamp, nonce, root, commitment, pkBytes)
	if err != nil {
		t.Fatal(err)
	}
	manager := newChainAuthManager(t)
	err = manager.VerifyTransactionAuth(message, timestamp, nonce, sigBytes, pkBytes, common.SpxHash(sigBytes), root, commitment, proof, false)
	if err == nil || !strings.Contains(err.Error(), "reserved SPIF ownership-proof domain") {
		t.Fatalf("reconstructed transaction bundle was not rejected at explicit domain guard: %v", err)
	}
}

type transactionFixture struct {
	Message       string `json:"message"`
	Signature     string `json:"signature"`
	SignatureHash string `json:"signatureHash"`
	Timestamp     string `json:"timestamp"`
	Nonce         string `json:"nonce"`
	MerkleRoot    string `json:"merkleRoot"`
	Commitment    string `json:"commitment"`
	Proof         string `json:"proof"`
	PublicKey     string `json:"publicKey"`
}

type decodedTransaction struct {
	message, signature, signatureHash, timestamp, nonce, merkleRoot, commitment, proof, publicKey []byte
}

// The child process starts package initialization after HOME points at a
// temporary directory, so the real USI key-generation and signing path uses an
// isolated on-disk keystore rather than the developer's wallet.
func TestGenerateRealUSIProofFixture(t *testing.T) {
	output := os.Getenv(childOutputEnv)
	if output == "" {
		return
	}
	now := time.Now().UTC().Truncate(time.Second)
	first, err := keys.GenerateKeyPairWithOrg(testPassphraseOne, keys.OrgSPIF)
	if err != nil {
		t.Fatalf("generate USI SPIF key: %v", err)
	}
	address := keys.GetPublicKeyFingerprint(first)
	challenge := makeChallenge(address, spifproof.SiteDomain, now.Add(spifproof.ChallengeTTL-time.Second).Unix())
	if !strings.HasPrefix(challenge, spifproof.DomainPrefix+"\n") {
		t.Fatal("the exact ownership bytes must begin with the signed ownership domain prefix")
	}
	proof, _, err := spifproof.SignOwnershipChallenge(challenge, testPassphraseOne, 7331, spifproof.SiteDomain, now)
	if err != nil {
		t.Fatalf("sign challenge with USI action: %v", err)
	}
	if proof.Purpose != spifproof.DomainPrefix || proof.ChallengeID == "" {
		t.Fatal("USI action did not return domain-separated proof metadata")
	}
	stagingChallenge := makeChallenge(address, spifproof.StagingSiteDomain, now.Add(spifproof.ChallengeTTL-time.Second).Unix())
	stagingProof, _, err := spifproof.SignOwnershipChallenge(stagingChallenge, testPassphraseOne, 7331, spifproof.StagingSiteDomain, now)
	if err != nil {
		t.Fatalf("sign staging challenge with USI action: %v", err)
	}
	transaction, err := generateChainTransactionFixture(t, testPassphraseOne)
	if err != nil {
		t.Fatalf("generate chain transaction fixture: %v", err)
	}

	_, err = keys.GenerateKeyPairWithOrg(testPassphraseTwo, keys.OrgSPIF)
	if err != nil {
		t.Fatalf("generate second USI SPIF key: %v", err)
	}
	wrongSignature, err := sign.Sign([]byte(challenge), testPassphraseTwo)
	if err != nil {
		t.Fatalf("sign challenge with different USI key: %v", err)
	}
	fixture := generatedFixture{
		Address: address, Challenge: challenge, Proof: proof,
		StagingChallenge: stagingChallenge, StagingProof: stagingProof,
		Transaction: transaction,
		WrongSig:    base64.StdEncoding.EncodeToString(wrongSignature.Signature),
		WrongPubKey: base64.StdEncoding.EncodeToString(wrongSignature.PublicKey),
	}
	encoded, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(output, encoded, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestOwnershipVerifierEndToEndWithRealUSIKey(t *testing.T) {
	fixture := runRealUSISigner(t)
	replay, err := spifproof.OpenLevelDBReplayStore(filepath.Join(t.TempDir(), "replay"))
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	verifier, err := spifproof.NewVerifier(testVerifierToken, 7331, spifproof.SiteDomain, replay)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(verifier)
	defer server.Close()

	// A valid, real-USI staging signature is rejected by the production
	// verifier before signature acceptance. The staging verifier accepts it.
	_, stagingOnProductionStatus := postProof(t, server.URL, testVerifierToken, fixture.StagingChallenge,
		fixture.Address, fixture.StagingProof.Signature, fixture.StagingProof.PublicKey)
	if stagingOnProductionStatus != http.StatusBadRequest {
		t.Fatalf("production verifier accepted staging proof, status=%d", stagingOnProductionStatus)
	}
	stagingReplay, err := spifproof.OpenLevelDBReplayStore(filepath.Join(t.TempDir(), "staging-replay"))
	if err != nil {
		t.Fatal(err)
	}
	defer stagingReplay.Close()
	stagingVerifier, err := spifproof.NewVerifier(testVerifierToken, 7331, spifproof.StagingSiteDomain, stagingReplay)
	if err != nil {
		t.Fatal(err)
	}
	stagingServer := httptest.NewServer(stagingVerifier)
	defer stagingServer.Close()
	stagingVerdict, stagingStatus := postProof(t, stagingServer.URL, testVerifierToken, fixture.StagingChallenge,
		fixture.Address, fixture.StagingProof.Signature, fixture.StagingProof.PublicKey)
	if stagingStatus != http.StatusOK || !stagingVerdict.Valid {
		t.Fatalf("staging verifier rejected its valid environment proof: status=%d response=%+v", stagingStatus, stagingVerdict)
	}

	started := time.Now()
	response, status := postProof(t, server.URL, testVerifierToken, fixture.Challenge, fixture.Address, fixture.Proof.Signature, fixture.Proof.PublicKey)
	wall := time.Since(started)
	if status != http.StatusOK || !response.Valid || response.Address != fixture.Address {
		t.Fatalf("real USI proof rejected: status=%d response=%+v", status, response)
	}
	t.Logf("real USI SPHINCS+ signature: %d bytes; verifier-reported crypto time: %d ms; endpoint wall time: %s",
		response.SignatureBytes, response.VerificationMS, wall)
	if response.SignatureBytes == 0 || response.VerificationMS <= 0 {
		t.Fatalf("verification metrics missing: %+v", response)
	}

	// A retry after a lost success response is idempotent for the identical
	// proof, but still rejects changed challenge contents.
	retry, status := postProof(t, server.URL, testVerifierToken, fixture.Challenge, fixture.Address, fixture.Proof.Signature, fixture.Proof.PublicKey)
	if status != http.StatusOK || !retry.Valid {
		t.Fatalf("identical retry status=%d response=%+v, want idempotent success", status, retry)
	}
	tampered := strings.Replace(fixture.Challenge, "investor_id=123e4567-e89b-42d3-a456-426614174000", "investor_id=123e4567-e89b-42d3-a456-426614174002", 1)
	_, status = postProof(t, server.URL, testVerifierToken, tampered, fixture.Address, fixture.Proof.Signature, fixture.Proof.PublicKey)
	if status != http.StatusBadRequest {
		t.Fatalf("tampered challenge status=%d, want 400", status)
	}
	wrongDomain := strings.Replace(fixture.Challenge, "site="+spifproof.SiteDomain, "site=attacker.example", 1)
	_, status = postProof(t, server.URL, testVerifierToken, wrongDomain, fixture.Address, fixture.Proof.Signature, fixture.Proof.PublicKey)
	if status != http.StatusBadRequest {
		t.Fatalf("wrong challenge domain status=%d, want 400", status)
	}
	wrongChain := strings.Replace(fixture.Challenge, "chain_id=7331", "chain_id=7332", 1)
	_, status = postProof(t, server.URL, testVerifierToken, wrongChain, fixture.Address, fixture.Proof.Signature, fixture.Proof.PublicKey)
	if status != http.StatusBadRequest {
		t.Fatalf("wrong chain ID status=%d, want 400", status)
	}

	// Attack attempt: splice the real ownership signature into a complete,
	// otherwise valid transaction authorization bundle and recompute the public
	// signature hash. The chain's real verifier must reject the transaction.
	transactionManager := newChainAuthManager(t)
	validBundle := decodeTransactionFixture(t, fixture.Transaction)
	if base64.StdEncoding.EncodeToString(validBundle.publicKey) != fixture.Proof.PublicKey {
		t.Fatal("transaction and ownership fixtures must use the same SPHINCS+ public key")
	}
	if err := transactionManager.VerifyTransactionAuth(validBundle.message, validBundle.timestamp, validBundle.nonce,
		validBundle.signature, validBundle.publicKey, validBundle.signatureHash, validBundle.merkleRoot,
		validBundle.commitment, validBundle.proof, false); err != nil {
		t.Fatalf("baseline chain transaction fixture rejected: %v", err)
	}
	attackBundle := validBundle
	attackBundle.signature = mustDecode(t, fixture.Proof.Signature)
	attackBundle.signatureHash = transactionManager.ComputeSignatureHash(attackBundle.signature)
	attackErr := transactionManager.VerifyTransactionAuth(attackBundle.message, attackBundle.timestamp, attackBundle.nonce,
		attackBundle.signature, attackBundle.publicKey, attackBundle.signatureHash, attackBundle.merkleRoot,
		attackBundle.commitment, attackBundle.proof, false)
	if attackErr == nil {
		t.Fatal("chain transaction verifier accepted ownership proof as transaction authorization")
	}

	// Reverse direction: a genuine transaction signature does not verify over
	// the exact bytes displayed and signed by the USI ownership action.
	txOnOwnership, err := sign.Verify([]byte(fixture.Challenge), &sign.Signature{Signature: validBundle.signature}, mustDecode(t, fixture.Proof.PublicKey))
	if err == nil || txOnOwnership {
		t.Fatalf("transaction signature accepted for ownership bytes: valid=%v err=%v", txOnOwnership, err)
	}

	_, status = postProof(t, server.URL, testVerifierToken, fixture.Challenge, fixture.Address, fixture.Proof.Signature, fixture.WrongPubKey)
	if status != http.StatusBadRequest {
		t.Fatalf("wrong public key status=%d, want 400", status)
	}
	_, status = postProof(t, server.URL, testVerifierToken, fixture.Challenge, fixture.Address, fixture.WrongSig, fixture.WrongPubKey)
	if status != http.StatusBadRequest {
		t.Fatalf("valid signature from wrong SPIF key status=%d, want 400", status)
	}
	wrongAddress := strings.Replace(fixture.Challenge, fixture.Address, "SPIF "+strings.Repeat("EEEE ", 15)+"EEEE", 1)
	_, status = postProof(t, server.URL, testVerifierToken, wrongAddress, fixture.Address, fixture.Proof.Signature, fixture.Proof.PublicKey)
	if status != http.StatusBadRequest {
		t.Fatalf("wrong challenge address status=%d, want 400", status)
	}
	// Missing bearer token must fail closed (401).
	_, status = postProof(t, server.URL, "", fixture.Challenge, fixture.Address, fixture.Proof.Signature, fixture.Proof.PublicKey)
	if status != http.StatusUnauthorized {
		t.Fatalf("missing bearer token status=%d, want 401", status)
	}
	// Tampered signature (exact 4864-byte length, flipped bit) must fail (400).
	tamperedSig := mustDecode(t, fixture.Proof.Signature)
	tamperedSig[0] ^= 0x01
	_, status = postProof(t, server.URL, testVerifierToken, fixture.Challenge, fixture.Address, base64.StdEncoding.EncodeToString(tamperedSig), fixture.Proof.PublicKey)
	if status != http.StatusBadRequest {
		t.Fatalf("tampered signature status=%d, want 400", status)
	}
	// Exact length enforcement: reject wrong public key and signature lengths.
	for _, badPKLen := range []int{spifproof.ExpectedPubKeyBytes - 1, spifproof.ExpectedPubKeyBytes + 1} {
		badPK := base64.StdEncoding.EncodeToString(make([]byte, badPKLen))
		_, status = postProof(t, server.URL, testVerifierToken, fixture.Challenge, fixture.Address, fixture.Proof.Signature, badPK)
		if status != http.StatusBadRequest {
			t.Fatalf("wrong public key length %d status=%d, want 400", badPKLen, status)
		}
	}
	for _, badSigLen := range []int{spifproof.ExpectedSigBytes - 1, spifproof.ExpectedSigBytes + 1} {
		badSig := base64.StdEncoding.EncodeToString(make([]byte, badSigLen))
		_, status = postProof(t, server.URL, testVerifierToken, fixture.Challenge, fixture.Address, badSig, fixture.Proof.PublicKey)
		if status != http.StatusBadRequest {
			t.Fatalf("wrong signature length %d status=%d, want 400", badSigLen, status)
		}
	}
	lines := strings.Split(fixture.Challenge, "\n")
	lines[len(lines)-1] = fmt.Sprintf("expires_at=%d", time.Now().Add(-time.Second).Unix())
	expired := strings.Join(lines, "\n")
	_, status = postProof(t, server.URL, testVerifierToken, expired, fixture.Address, fixture.Proof.Signature, fixture.Proof.PublicKey)
	if status != http.StatusBadRequest {
		t.Fatalf("expired challenge status=%d, want 400", status)
	}
}

func TestVerifierRejectsUnauthenticatedAndOversizedRequests(t *testing.T) {
	replay, err := spifproof.OpenLevelDBReplayStore(filepath.Join(t.TempDir(), "replay"))
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	verifier, err := spifproof.NewVerifier(testVerifierToken, 7331, spifproof.SiteDomain, replay)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(verifier)
	defer server.Close()

	request, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/verify-ownership", strings.NewReader(strings.Repeat("x", 20)))
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d", response.StatusCode)
	}

	request, _ = http.NewRequest(http.MethodPost, server.URL+"/v1/verify-ownership", strings.NewReader("{}"))
	request.Header.Set("Authorization", "Bearer wrong-token")
	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid bearer token status=%d", response.StatusCode)
	}

	request, _ = http.NewRequest(http.MethodPost, server.URL+"/v1/verify-ownership", strings.NewReader(strings.Repeat("x", spifproof.MaxRequestBytes+1)))
	request.Header.Set("Authorization", "Bearer "+testVerifierToken)
	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status=%d", response.StatusCode)
	}
}

func runRealUSISigner(t *testing.T) generatedFixture {
	t.Helper()
	home := t.TempDir()
	output := filepath.Join(t.TempDir(), "proof.json")
	command := exec.Command(os.Args[0], "-test.run=^TestGenerateRealUSIProofFixture$")
	command.Env = append(os.Environ(), "HOME="+home, childOutputEnv+"="+output)
	if result, err := command.CombinedOutput(); err != nil {
		t.Fatalf("USI signing helper failed: %v\n%s", err, result)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var fixture generatedFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func generateChainTransactionFixture(t *testing.T, passphrase string) (transactionFixture, error) {
	t.Helper()
	kp, secret, err := keys.LoadKeyFromDisk(passphrase)
	if err != nil {
		return transactionFixture{}, err
	}
	defer func() {
		for i := range secret {
			secret[i] = 0
		}
	}()
	keyManager := keys.GetKeyManager()
	privateKey, publicKey, err := keyManager.DeserializeKeyPair(secret, kp.PublicKey)
	if err != nil {
		return transactionFixture{}, err
	}
	db, err := leveldb.OpenFile(filepath.Join(t.TempDir(), "transaction-evidence"), nil)
	if err != nil {
		return transactionFixture{}, err
	}
	defer db.Close()
	manager := chainauth.NewSTHINCSManager(db, keyManager, keyManager.GetSPHINCSParameters())
	message := []byte("SPX-TRANSFER:ownership-domain-integration-fixture")
	bundle, err := manager.SignTransactionAuth(message, privateKey, publicKey)
	if err != nil {
		return transactionFixture{}, err
	}
	encode := func(value []byte) string { return base64.StdEncoding.EncodeToString(value) }
	return transactionFixture{
		Message: string(message), Signature: encode(bundle.Signature), SignatureHash: encode(bundle.SignatureHash),
		Timestamp: encode(bundle.Timestamp), Nonce: encode(bundle.Nonce), MerkleRoot: encode(bundle.MerkleRootHash),
		Commitment: encode(bundle.Commitment), Proof: encode(bundle.Proof), PublicKey: encode(bundle.PublicKey),
	}, nil
}

func newChainAuthManager(t *testing.T) *chainauth.STHINCSManager {
	t.Helper()
	keyManager, err := corekey.NewKeyManager()
	if err != nil {
		t.Fatalf("initialize chain key manager: %v", err)
	}
	db, err := leveldb.OpenFile(filepath.Join(t.TempDir(), "chain-verify-evidence"), nil)
	if err != nil {
		t.Fatalf("open chain verifier database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return chainauth.NewSTHINCSManager(db, keyManager, keyManager.GetSPHINCSParameters())
}

func decodeTransactionFixture(t *testing.T, fixture transactionFixture) decodedTransaction {
	t.Helper()
	decode := func(value string) []byte { return mustDecode(t, value) }
	return decodedTransaction{
		message: []byte(fixture.Message), signature: decode(fixture.Signature), signatureHash: decode(fixture.SignatureHash),
		timestamp: decode(fixture.Timestamp), nonce: decode(fixture.Nonce), merkleRoot: decode(fixture.MerkleRoot),
		commitment: decode(fixture.Commitment), proof: decode(fixture.Proof), publicKey: decode(fixture.PublicKey),
	}
}

func makeChallenge(address, siteDomain string, expiry int64) string {
	return strings.Join([]string{
		spifproof.DomainPrefix,
		"site=" + siteDomain,
		"chain_id=7331",
		"investor_id=123e4567-e89b-42d3-a456-426614174000",
		"spif_address=" + address,
		"challenge_id=123e4567-e89b-42d3-a456-426614174001",
		"nonce=" + base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")),
		fmt.Sprintf("expires_at=%d", expiry),
	}, "\n")
}

func postProof(t *testing.T, serverURL, token, challenge, address, signature, publicKey string) (spifproof.VerifyResponse, int) {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"challenge": challenge, "signature": signature, "publicKey": publicKey, "expectedAddress": address,
	})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, serverURL+"/v1/verify-ownership", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var value spifproof.VerifyResponse
	if err := json.NewDecoder(response.Body).Decode(&value); err != nil {
		t.Fatal(err)
	}
	return value, response.StatusCode
}

func mustDecode(t *testing.T, encoded string) []byte {
	t.Helper()
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}
