// Copyright (c) 2024-present Sphinx Core Dev
// MIT License https://opensource.org/license/mit

// go/src/consensus/signing.go
package consensus

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/holiman/uint256"
	common "github.com/sphinxfndorg/protocol/src/common"
	logger "github.com/sphinxfndorg/protocol/src/console"
	svm "github.com/sphinxfndorg/protocol/src/core/kernel/opcodes"
	vmachine "github.com/sphinxfndorg/protocol/src/core/kernel/vm"
	params "github.com/sphinxfndorg/protocol/src/core/sthincs/config"
	key "github.com/sphinxfndorg/protocol/src/core/sthincs/key/backend"
	sign "github.com/sphinxfndorg/protocol/src/core/sthincs/sign/backend"
	types "github.com/sphinxfndorg/protocol/src/core/transaction"
	"github.com/sphinxfndorg/protocol/src/crypto/STHINCS/sthincs"
)

// SigningService handles all signing and verification operations for consensus messages.
// It uses SVM for signature verification to ensure security and consistency across nodes.
// The service maintains a registry of public keys for other nodes to enable cross-node verification.
//
// The signing flow is as follows:
// SignProposal() → SignMessage() → SphincsManager.SignMessage() → Sphincs.Sign()
// VerifyProposal() → VerifySignature() → verifyWithVM() → VM execution with OP_CHECK_SPHINCS
//
// The same flow applies to votes and timeouts, with the respective signing and verification methods.
//
// Verification call chain:
// VerifyProposal()
//    ↓
//   calls → VerifySignature()
//                ↓
//                calls → verifyWithVM()
//                            ↓
//                            creates VM with OP_CHECK_SPHINCS
//                            ↓
//                            VM executes and returns result
//                            ↓
//                returns result to VerifySignature
//    ↓
//    returns result to Consensus

// RegisterPublicKey registers a public key for another node.
// This enables cross-node signature verification by maintaining a registry of public keys.
// The registry is protected by a mutex for thread-safe concurrent access.
func (s *SigningService) RegisterPublicKey(nodeID string, publicKey *sthincs.SPHINCS_PK) {
	// Lock the mutex to prevent concurrent writes to the registry
	s.registryMutex.Lock()
	defer s.registryMutex.Unlock()

	// Initialize the registry map if it doesn't exist yet
	if s.publicKeyRegistry == nil {
		s.publicKeyRegistry = make(map[string]*sthincs.SPHINCS_PK)
	}
	// Store the public key associated with the node ID
	s.publicKeyRegistry[nodeID] = publicKey
	fmt.Printf("Registered public key for node %s\n", nodeID)
}

// GetRegisteredPublicKey returns the public key already bound to nodeID, if
// any. Peer admission (src/bind) uses this to enforce node_id ↔ key binding:
// the first handshaked key for an identity pins it, and any later handshake
// claiming the same node_id with a different key is rejected before
// RegisterPublicKey can overwrite the binding.
func (s *SigningService) GetRegisteredPublicKey(nodeID string) (*sthincs.SPHINCS_PK, bool) {
	s.registryMutex.RLock()
	defer s.registryMutex.RUnlock()

	if s.publicKeyRegistry == nil {
		return nil, false
	}
	pk, ok := s.publicKeyRegistry[nodeID]
	if !ok || pk == nil {
		return nil, false
	}
	return pk, true
}

// BytesToUint256 converts a byte slice to uint256.Int.
// This utility function is used for converting between different numeric representations
// when working with the SVM or transaction values.
func BytesToUint256(data []byte) *uint256.Int {
	// Create a new uint256 integer and set its value from the byte slice
	// NewInt(0) creates a zero value, then SetBytes populates it
	return uint256.NewInt(0).SetBytes(data)
}

// NewSigningService creates a new signing service from the node's PERSISTED
// identity keypair (the serialized sk/pk bytes loaded by the caller, e.g.
// network.LoadIdentityKeys / network.NodeIdentityKeys).
//
// This constructor NEVER generates key material: identitySK/identityPK must be
// a valid, internally consistent SPHINCS+ keypair, and anything else is a
// hard error so a node refuses to start instead of silently adopting a fresh
// identity (which would break peers' node_id<->key pinning and re-sign blocks
// under an unknown key).
func NewSigningService(sphincsManager *sign.STHINCSManager, keyManager *key.KeyManager, nodeID string, identitySK, identityPK []byte) (*SigningService, error) {
	// Create the service struct with provided dependencies
	service := &SigningService{
		sphincsManager:    sphincsManager,
		keyManager:        keyManager,
		nodeID:            nodeID,
		publicKeyRegistry: make(map[string]*sthincs.SPHINCS_PK), // FIXED: initialize map
	}
	// Load (never generate) the persisted identity keypair for this node.
	if err := service.setIdentityKey(identitySK, identityPK); err != nil {
		return nil, fmt.Errorf("signing service identity for %s: %w", nodeID, err)
	}
	return service, nil
}

// setIdentityKey deserializes the caller-provided identity keypair into the
// service. It is a pure load: empty or malformed key material is an error and
// no keygen fallback exists — fail closed, never regenerate.
//
// The bytes are the same serialization network.GetOrCreateKeys persists to
// Node-<address>/keys (SerializeKeyPair: sk = SKseed||SKprf||PKseed||PKroot,
// pk = PKseed||PKroot), so the key used for handshakes, PBFT verification and
// the genesis header signature is exactly the persisted node identity.
func (s *SigningService) setIdentityKey(identitySK, identityPK []byte) error {
	if s.keyManager == nil {
		return fmt.Errorf("key manager is not initialized")
	}
	if len(identitySK) == 0 || len(identityPK) == 0 {
		return fmt.Errorf("missing identity key material (sk=%d bytes, pk=%d bytes): refusing to generate a new identity",
			len(identitySK), len(identityPK))
	}
	// Structural pair-consistency check: catches a private key file paired
	// with a DIFFERENT public key file (mismatched restore) before we ever
	// sign or advertise anything.
	ok, err := s.keyManager.VerifyPubKey(identitySK, identityPK)
	if err != nil {
		return fmt.Errorf("identity keypair validation failed: %w", err)
	}
	if !ok {
		return fmt.Errorf("identity keypair mismatch: private key does not match public key")
	}
	sk, pk, err := s.keyManager.DeserializeKeyPair(identitySK, identityPK)
	if err != nil {
		return fmt.Errorf("cannot deserialize identity keypair: %w", err)
	}
	s.privateKey = sk
	s.publicKey = pk
	return nil
}

// SignMessage signs a consensus message.
// This is the core signing function that all other signing methods call.
// It handles the complete signing process including:
// - Generating the SPHINCS+ signature
// - Creating the signature hash for verification
// - Packaging everything into a SignedMessage structure
func (s *SigningService) SignMessage(data []byte) ([]byte, error) {
	// Validate that all required components are initialized
	if s.sphincsManager == nil || s.privateKey == nil || s.publicKey == nil {
		return nil, errors.New("not initialized")
	}

	// Sign the message using the SPHINCS+ manager
	// Returns: signature object, merkle root, timestamp, nonce, commitment, and error
	// FIXED: use sphincsManager (not sthincssManager)
	sig, merkleRoot, timestamp, nonce, commitment, err := s.sphincsManager.SignMessage(data, s.privateKey, s.publicKey)
	if err != nil {
		return nil, err
	}

	// Debug output for tracking signature components
	fmt.Printf("DEBUG: Generated nonce size: %d bytes\n", len(nonce))
	fmt.Printf("DEBUG: Generated timestamp size: %d bytes\n", len(timestamp))
	fmt.Printf("DEBUG: Generated commitment size: %d bytes\n", len(commitment))

	// Serialize the signature object to raw bytes
	// FIXED: SerializeSignature is a method on the signature object, not the manager
	sigBytes, err := sig.SerializeSignature()
	if err != nil {
		return nil, err
	}

	// Compute signature hash using the sphincsManager method
	// This hash is used for replay protection and quick verification
	signatureHash := s.sphincsManager.ComputeSignatureHash(sigBytes)

	// Create the signed message structure containing all components
	signedMsg := &SignedMessage{
		Signature:     sigBytes,      // The actual SPHINCS+ signature
		SignatureHash: signatureHash, // Hash of the signature for replay protection
		Timestamp:     timestamp,     // Timestamp when signature was created
		Nonce:         nonce,         // One-time nonce for this signature
		MerkleRoot:    merkleRoot,    // Merkle tree root for verification
		Commitment:    commitment,    // Commitment value from signing process
		Data:          data,          // Original message data that was signed
	}

	// Serialize the entire signed message to bytes for transmission
	return signedMsg.Serialize()
}

// uint32ToBytes converts a uint32 to big-endian 4-byte representation.
// This is used for pushing 32-bit values as operands to SVM instructions.
func uint32ToBytes(n uint32) []byte {
	return []byte{
		byte(n >> 24), // Most significant byte
		byte(n >> 16),
		byte(n >> 8),
		byte(n), // Least significant byte
	}
}

// verifyWithVM uses SVM to verify SPHINCS+ signature.
// This is the core verification function that executes the signature check
// inside the Secure Virtual Machine for security and consistency.
// The VM executes OP_CHECK_SPHINCS opcode which performs the cryptographic verification.
func (s *SigningService) verifyWithVM(signature, signatureHash, publicKey, message []byte) bool {
	// First, verify the signature hash matches the signature
	// This prevents replay attacks by ensuring the signature hasn't been tampered with
	computedHash := s.sphincsManager.ComputeSignatureHash(signature)
	if len(signatureHash) != 32 {
		logger.Warn("Invalid signature hash length: %d", len(signatureHash))
		return false
	}
	// Compare each byte of the computed hash with the provided hash
	for i := range computedHash {
		if computedHash[i] != signatureHash[i] {
			logger.Warn("Signature hash mismatch — possible tampering")
			return false
		}
	}

	// Validate public key length
	// SPHINCS+ public keys must be exactly 32 bytes
	expectedPKLen := 32
	if len(publicKey) != expectedPKLen {
		logger.Warn("Invalid public key length: expected %d, got %d", expectedPKLen, len(publicKey))
		return false
	}

	// Calculate lengths for memory layout
	sigLen := len(signature)
	pkLen := len(publicKey)
	msgLen := len(message)

	logger.Debug("VM verification: sigLen=%d, pkLen=%d, msgLen=%d", sigLen, pkLen, msgLen)

	// Calculate memory pointers (offsets) for each component in the VM memory
	sigPtr := uint32(0)              // Signature starts at offset 0
	pkPtr := uint32(sigLen)          // Public key starts right after signature
	msgPtr := uint32(sigLen + pkLen) // Message starts after public key

	// Build VM bytecode for OP_CHECK_SPHINCS
	// IMPORTANT: Push in REVERSE order so that when OP_CHECK_SPHINCS pops,
	// it gets: sig_ptr, sig_len, pk_ptr, pk_len, msg_ptr, msg_len
	// But OP_CHECK_SPHINCS actually expects: msg_len, msg_ptr, pk_len, pk_ptr, sig_len, sig_ptr
	// So we need to push in this order (bottom to top):
	//   sig_ptr, sig_len, pk_ptr, pk_len, msg_ptr, msg_len

	vmBytecode := []byte{}

	// Push signature pointer (will be popped first by the VM)
	vmBytecode = append(vmBytecode, byte(svm.PUSH4))
	vmBytecode = append(vmBytecode, uint32ToBytes(sigPtr)...)

	// Push signature length
	vmBytecode = append(vmBytecode, byte(svm.PUSH4))
	vmBytecode = append(vmBytecode, uint32ToBytes(uint32(sigLen))...)

	// Push public key pointer
	vmBytecode = append(vmBytecode, byte(svm.PUSH4))
	vmBytecode = append(vmBytecode, uint32ToBytes(pkPtr)...)

	// Push public key length
	vmBytecode = append(vmBytecode, byte(svm.PUSH4))
	vmBytecode = append(vmBytecode, uint32ToBytes(uint32(pkLen))...)

	// Push message pointer
	vmBytecode = append(vmBytecode, byte(svm.PUSH4))
	vmBytecode = append(vmBytecode, uint32ToBytes(msgPtr)...)

	// Push message length (will be popped last by the VM)
	vmBytecode = append(vmBytecode, byte(svm.PUSH4))
	vmBytecode = append(vmBytecode, uint32ToBytes(uint32(msgLen))...)

	// Add CHECK opcode - this performs the actual SPHINCS+ verification
	vmBytecode = append(vmBytecode, byte(svm.OP_CHECK_SPHINCS))

	// Prepare memory layout: contiguous memory block containing signature, public key, and message
	memoryLayout := make([]byte, sigLen+pkLen+msgLen)
	copy(memoryLayout[0:], signature)          // Copy signature to start
	copy(memoryLayout[sigLen:], publicKey)     // Copy public key after signature
	copy(memoryLayout[sigLen+pkLen:], message) // Copy message after public key

	// Create a new VM instance with the verification bytecode
	vm := vmachine.NewVM(vmBytecode)

	// Set the memory layout in the VM
	if err := vm.SetMemoryBytes(0, memoryLayout); err != nil {
		logger.Warn("VM memory setup failed: %v", err)
		return false
	}

	// Execute the VM program
	if err := vm.Run(); err != nil {
		logger.Warn("VM execution failed: %v", err)
		return false
	}

	// Get the verification result (1 for success, 0 for failure)
	result, err := vm.GetResult()
	if err != nil {
		logger.Warn("VM result error: %v", err)
		return false
	}

	// Return true only if the VM returned 1 (success)
	return result == 1
}

// VerifySignature verifies a signature for a message using VM ONLY.
// This is the main verification function called by all consensus verification methods.
// It deserializes the signed message, retrieves the appropriate public key,
// and performs the cryptographic verification inside the SVM.
func (s *SigningService) VerifySignature(signedData []byte, nodeID string) (bool, error) {
	// Deserialize the signed message from bytes back into a structured format
	signedMsg, err := DeserializeSignedMessage(signedData)
	if err != nil {
		return false, err
	}

	// Retrieve the public key for the specified node from the registry
	pk, err := s.getPublicKeyForNode(nodeID)
	if err != nil {
		return false, err
	}

	// Serialize public key to bytes for VM consumption
	pkBytes, err := pk.SerializePK()
	if err != nil {
		return false, err
	}

	// CRITICAL DEBUG: Log verification details for troubleshooting
	logger.Info("Verifying signature for node %s:", nodeID)
	logger.Info("   Public key length: %d bytes", len(pkBytes))
	logger.Info("   Public key (first 8): %x", pkBytes[:min(8, len(pkBytes))])
	logger.Info("   Signature length: %d bytes", len(signedMsg.Signature))
	logger.Info("   Signature hash length: %d bytes", len(signedMsg.SignatureHash))
	logger.Info("   Message length: %d bytes", len(signedMsg.Data))

	// Validate public key length before proceeding
	// Incorrect length will cause VM verification to fail
	if len(pkBytes) != 32 {
		logger.Error("Invalid public key length for node %s: expected 32, got %d",
			nodeID, len(pkBytes))
		return false, fmt.Errorf("invalid public key length: %d", len(pkBytes))
	}

	// Build the full message that was signed
	// Format: timestamp + nonce + original data
	// This ensures uniqueness and prevents replay attacks
	fullMsg := make([]byte, 0, len(signedMsg.Timestamp)+len(signedMsg.Nonce)+len(signedMsg.Data))
	fullMsg = append(fullMsg, signedMsg.Timestamp...)
	fullMsg = append(fullMsg, signedMsg.Nonce...)
	fullMsg = append(fullMsg, signedMsg.Data...)

	// DIRECT VM VERIFICATION with signature hash check
	// Execute the verification inside the Secure Virtual Machine
	result := s.verifyWithVM(signedMsg.Signature, signedMsg.SignatureHash, pkBytes, fullMsg)

	// Log the verification result
	if result {
		sigHashHex := hex.EncodeToString(signedMsg.SignatureHash)
		logger.Info("VM verification passed for node %s (signature hash: %s...)",
			nodeID, sigHashHex[:min(16, len(sigHashHex))])
	} else {
		logger.Warn("VM verification failed for node %s", nodeID)
	}

	return result, nil
}

// getPublicKeyForNode retrieves the registered public key for a given node ID.
// It first checks the registry for other nodes' keys, then falls back to its own key.
// This method is thread-safe due to the read lock on the registry mutex.
func (s *SigningService) getPublicKeyForNode(nodeID string) (*sthincs.SPHINCS_PK, error) {
	// Acquire read lock (allows concurrent reads, blocks writes)
	s.registryMutex.RLock()
	defer s.registryMutex.RUnlock()

	// Check if we have this node's public key in the registry
	if publicKey, exists := s.publicKeyRegistry[nodeID]; exists {
		// Validate the public key serialization to ensure it's usable
		pkBytes, err := publicKey.SerializePK()
		if err != nil {
			return nil, fmt.Errorf("failed to serialize public key for %s: %w", nodeID, err)
		}

		// Check if the serialized key has the expected length
		expectedLen := 32 // SPHINCS+ public keys are 32 bytes
		if len(pkBytes) != expectedLen {
			logger.Warn("Public key for %s has incorrect length: expected %d, got %d",
				nodeID, expectedLen, len(pkBytes))
			return nil, fmt.Errorf("invalid public key length for node %s", nodeID)
		}

		return publicKey, nil
	}

	// If the requested node is this node itself, return our own public key
	if nodeID == s.nodeID && s.publicKey != nil {
		pkBytes, err := s.publicKey.SerializePK()
		if err == nil {
			logger.Debug("Using self public key for %s (len=%d)", nodeID, len(pkBytes))
		}
		return s.publicKey, nil
	}

	// Public key not found in registry and not our own node
	return nil, fmt.Errorf("public key not available for node %s", nodeID)
}

// GetExpectedPublicKeyLength returns the expected SPHINCS+ public key length
// SPHINCS+-128s (SPHINXHASH128s) uses 32-byte public keys
// This is confirmed by test output: "Serialized public key (32 bytes)"
func (s *SigningService) GetExpectedPublicKeyLength() int {
	return 32
}

// GenerateMessageHash generates a SHA-256 hash for consensus messages.
// This is used for creating unique identifiers for messages and for
// certain verification scenarios where a hash of the message is needed.
func (s *SigningService) GenerateMessageHash(messageType string, data []byte) []byte {
	// Create a new SHA-256 hasher
	hasher := crypto.SHA256.New()
	// Write the message type as a discriminator (prevents cross-type hash collisions)
	hasher.Write([]byte(messageType))
	// Write the message data
	hasher.Write(data)
	// Return the final hash
	return hasher.Sum(nil)
}

// SignProposal signs a block proposal.
// This creates a cryptographic signature for the proposal that can be verified
// by other nodes in the consensus protocol.
// SignProposal signs a block proposal.
// SignProposal signs a block proposal using VM for hashing
// SignProposal signs a block proposal using VM for hashing
func (s *SigningService) SignProposal(proposal *Proposal) error {
	// Get the hash using VM execution - use BlockData for signing
	dataHash, err := s.serializeProposalForSigning(proposal)
	if err != nil {
		return fmt.Errorf("failed to hash proposal: %w", err)
	}

	logger.Info("SIGNING PROPOSAL for node %s - Hash: %x", s.nodeID, dataHash)

	// Sign the hash
	signedData, err := s.SignMessage(dataHash)
	if err != nil {
		return err
	}
	proposal.Signature = signedData

	signatureHex := hex.EncodeToString(signedData)
	logger.Info("CREATED PROPOSAL SIGNATURE for node %s: %s... (length: %d chars)",
		s.nodeID,
		signatureHex[:min(64, len(signatureHex))],
		len(signatureHex))

	return nil
}

// VerifyProposal verifies a proposal signature using VM.
// This validates that the proposal was signed by the claimed proposer
// and that the signature covers the canonical block representation.
func (s *SigningService) VerifyProposal(proposal *Proposal) (bool, error) {
	if len(proposal.Signature) == 0 {
		return false, fmt.Errorf("empty signature")
	}

	signedMsg, err := DeserializeSignedMessage(proposal.Signature)
	if err != nil {
		return false, fmt.Errorf("failed to deserialize signature: %w", err)
	}

	// Recompute hash using VM (same as signing)
	expectedHash, err := s.serializeProposalForSigning(proposal)
	if err != nil {
		return false, fmt.Errorf("failed to hash proposal: %w", err)
	}

	// Verify that the signed data matches the proposal content
	if string(signedMsg.Data) != string(expectedHash) {
		logger.Error("PROPOSAL HASH MISMATCH:")
		logger.Error("   Signed data: %s", string(signedMsg.Data))
		logger.Error("   Expected:    %s", string(expectedHash))
		return false, fmt.Errorf("signed data does not match proposal content")
	}

	// Verify the cryptographic signature using the proposer's public key
	valid, err := s.VerifySignature(proposal.Signature, proposal.ProposerID)
	if err != nil {
		return false, err
	}

	if valid {
		sigHashHex := hex.EncodeToString(signedMsg.SignatureHash)
		logger.Info("Valid signature for proposal from %s (signature hash: %s...)",
			proposal.ProposerID, sigHashHex[:min(16, len(sigHashHex))])
	}

	return valid, nil
}

// SignVote signs a vote (prepare or commit).
// Votes are used in the consensus protocol to indicate agreement on a block.
// SignVote signs a vote (prepare or commit).
// SignVote signs a vote using VM for hashing
func (s *SigningService) SignVote(vote *Vote) error {
	// Get the hash using VM execution
	dataHash, err := s.serializeVoteForSigning(vote)
	if err != nil {
		return fmt.Errorf("failed to hash vote: %w", err)
	}

	logger.Info("SIGNING VOTE for node %s - Hash: %x", s.nodeID, dataHash)

	signature, err := s.SignMessage(dataHash)
	if err != nil {
		return err
	}
	vote.Signature = signature

	signatureHex := hex.EncodeToString(signature)
	logger.Info("CREATED VOTE SIGNATURE for node %s: %s... (length: %d chars)",
		s.nodeID,
		signatureHex[:min(64, len(signatureHex))],
		len(signatureHex))

	return nil
}

// VerifyVote verifies a vote signature using VM.
// This ensures that a vote was actually signed by the claimed voter, AND that
// the signature is bound to this exact vote (view + block hash + voter id).
//
// Content binding matters: the raw SPHINCS+ signature only proves "the holder
// of voterID's key signed SignedMessage.Data". Without recomputing that Data
// from the vote's own fields, a signature captured for one (view, block) could
// be replayed verbatim as a vote for any other block at any height.
func (s *SigningService) VerifyVote(vote *Vote) (bool, error) {
	signedMsg, err := DeserializeSignedMessage(vote.Signature)
	if err != nil {
		return false, fmt.Errorf("failed to deserialize vote signature: %w", err)
	}

	expectedDigest, err := s.serializeVoteForSigning(vote)
	if err != nil {
		return false, fmt.Errorf("failed to hash vote: %w", err)
	}
	if !bytes.Equal(signedMsg.Data, expectedDigest) {
		logger.Warn("Vote signature data mismatch — rejecting replay for voter %s (view=%d, block=%s)",
			vote.VoterID, vote.View, vote.BlockHash)
		return false, fmt.Errorf("vote signature does not bind to vote content")
	}

	// Verify the cryptographic signature using the voter's public key
	valid, err := s.VerifySignature(vote.Signature, vote.VoterID)
	if err != nil {
		return false, err
	}

	// Log success with signature hash for traceability
	if valid {
		// Deserialize to get signature hash for logging
		if len(signedMsg.SignatureHash) > 0 {
			sigHashHex := hex.EncodeToString(signedMsg.SignatureHash)
			logger.Info("Valid vote signature from %s (signature hash: %s...)",
				vote.VoterID, sigHashHex[:min(16, len(sigHashHex))])
		} else {
			logger.Info("Valid vote signature from %s", vote.VoterID)
		}
	}

	return valid, nil
}

// VerifyAttestationSignature verifies one consensus vote/attestation signature
// against a KNOWN public key, using the single shared vote preimage.
//
// ★ THIS IS THE SINGLE SOURCE OF TRUTH for "did this validator sign this
// vote". consensusVoteMessage builds the preimage; the live certificate path,
// double-sign evidence verification, and core.VerifyBlockAttestations all
// reach it through this function. Two copies of the preimage would drift, and
// that drift would be invisible until a late joiner rejected a valid chain —
// so there is exactly one builder and this is the only exported verifier.
//
// ★ NO FRESHNESS CHECKS, DELIBERATELY. This verifies structure, preimage
// binding and the signature, and nothing else. It does NOT expire on
// timestamp, and it keeps no nonce-replay memory. Both would be wrong here:
// sync replays old blocks long after they were signed, and the sync path may
// re-verify a vote the live path already accepted. A freshness policy belongs
// in the mempool, where a vote is fresh, not here, where it is history.
//
// signature is the FULL serialized SignedMessage blob. The extracted
// signedMsg.Signature bytes alone are NOT sufficient: the timestamp and nonce
// are part of what was signed.
func VerifyAttestationSignature(publicKey []byte, chainID uint64, phase string, height, view uint64, blockHash, validatorID string, signature []byte) error {
	if len(publicKey) == 0 {
		return fmt.Errorf("attestation signature verification: no public key for %s", validatorID)
	}
	message, err := consensusVoteMessage(chainID, phase, height, view, blockHash, validatorID)
	if err != nil {
		return fmt.Errorf("attestation signature verification: %w", err)
	}
	return verifyStandaloneSignedMessage(publicKey, signature, message)
}

// VerifyStakeIdentityProof verifies a deterministic, chain-bound proof that
// the operator controlling validatorID owns the public key committed by a
// Stake transaction.
func VerifyStakeIdentityProof(publicKey, signature, message []byte) error {
	return verifyStandaloneSignedMessage(publicKey, signature, message)
}

// VerifyDoubleSignEvidence verifies two conflicting signatures using the
// validator key stored in chain state.
func VerifyDoubleSignEvidence(first, second *Vote, publicKey []byte) error {
	if first == nil || second == nil || first.Height == 0 ||
		first.ChainID == 0 || first.ChainID != second.ChainID ||
		first.Height != second.Height || first.View != second.View ||
		first.VoterID == "" || first.VoterID != second.VoterID ||
		first.BlockHash == "" || second.BlockHash == "" || first.BlockHash == second.BlockHash ||
		!validVotePhase(first.Phase) || !validVotePhase(second.Phase) {
		return fmt.Errorf("votes do not prove a same-height, same-view double sign")
	}
	for _, vote := range []*Vote{first, second} {
		// Routed through the shared verifier so evidence checking and
		// attestation checking cannot drift apart on the preimage.
		if err := VerifyAttestationSignature(publicKey, vote.ChainID, vote.Phase,
			vote.Height, vote.View, vote.BlockHash, vote.VoterID, vote.Signature); err != nil {
			return fmt.Errorf("verify vote for block %s: %w", vote.BlockHash, err)
		}
	}
	return nil
}

func verifyStandaloneSignedMessage(publicKey, serialized, expectedData []byte) error {
	if len(publicKey) == 0 || len(serialized) == 0 {
		return fmt.Errorf("public key and signature are required")
	}
	signed, err := DeserializeSignedMessage(serialized)
	if err != nil {
		return fmt.Errorf("decode signed proof: %w", err)
	}
	if !bytes.Equal(signed.Data, expectedData) {
		return fmt.Errorf("signed proof does not bind to the expected message")
	}
	if len(signed.Timestamp) != 8 || len(signed.Nonce) != 16 {
		return fmt.Errorf("signed proof has invalid timestamp or nonce length")
	}
	if !bytes.Equal(signed.SignatureHash, common.SpxHash(signed.Signature)) {
		return fmt.Errorf("signed proof signature hash mismatch")
	}
	parameters, err := params.NewSTHINCSParameters()
	if err != nil {
		return fmt.Errorf("initialize SPHINCS+ parameters: %w", err)
	}
	pk, err := sthincs.DeserializePK(parameters.Params, publicKey)
	if err != nil {
		return fmt.Errorf("decode validator public key: %w", err)
	}
	sig, err := sthincs.DeserializeSignature(parameters.Params, signed.Signature)
	if err != nil {
		return fmt.Errorf("decode SPHINCS+ proof signature: %w", err)
	}
	message := make([]byte, 0, len(signed.Timestamp)+len(signed.Nonce)+len(signed.Data))
	message = append(message, signed.Timestamp...)
	message = append(message, signed.Nonce...)
	message = append(message, signed.Data...)
	if common.IsSPIFOwnershipSignedMessage(message) {
		return fmt.Errorf("ownership-proof domain is not valid for consensus signatures")
	}
	if !sthincs.Spx_verify(parameters.Params, message, sig, pk) {
		return fmt.Errorf("SPHINCS+ proof signature is invalid")
	}
	return nil
}

// SignTimeout signs a timeout message.
// Timeout messages are used in consensus to signal that a round has timed out.
// SignTimeout signs a timeout using VM for hashing
func (s *SigningService) SignTimeout(timeout *TimeoutMsg) error {
	// Get the hash using VM execution
	dataHash, err := s.serializeTimeoutForSigning(timeout)
	if err != nil {
		return fmt.Errorf("failed to hash timeout: %w", err)
	}

	logger.Info("SIGNING TIMEOUT for node %s - Hash: %x", s.nodeID, dataHash)

	signature, err := s.SignMessage(dataHash)
	if err != nil {
		return err
	}
	timeout.Signature = signature

	return nil
}

// VerifyTimeout verifies a timeout signature using VM.
// This ensures that a timeout message was actually signed by the claimed voter,
// and that the signature is bound to this exact timeout (view + voter + time).
func (s *SigningService) VerifyTimeout(timeout *TimeoutMsg) (bool, error) {
	signedMsg, err := DeserializeSignedMessage(timeout.Signature)
	if err != nil {
		return false, fmt.Errorf("failed to deserialize timeout signature: %w", err)
	}

	expectedDigest, err := s.serializeTimeoutForSigning(timeout)
	if err != nil {
		return false, fmt.Errorf("failed to hash timeout: %w", err)
	}
	if !bytes.Equal(signedMsg.Data, expectedDigest) {
		logger.Warn("Timeout signature data mismatch — rejecting replay for voter %s (view=%d)",
			timeout.VoterID, timeout.View)
		return false, fmt.Errorf("timeout signature does not bind to timeout content")
	}

	// Verify the cryptographic signature using the voter's public key
	valid, err := s.VerifySignature(timeout.Signature, timeout.VoterID)
	if err != nil {
		return false, err
	}

	// Log success with signature hash for traceability
	if valid {
		if len(signedMsg.SignatureHash) > 0 {
			sigHashHex := hex.EncodeToString(signedMsg.SignatureHash)
			logger.Info("Valid timeout signature from %s (signature hash: %s...)",
				timeout.VoterID, sigHashHex[:min(16, len(sigHashHex))])
		} else {
			logger.Info("Valid timeout signature from %s", timeout.VoterID)
		}
	}

	return valid, nil
}

// sphinxHashConsensusMessage computes the full 256-bit SphinxHash digest of
// the exact bytes a consensus signature must commit to.
//
// It deliberately does NOT go through the VM's SphinxHash opcode. That opcode
// surfaces only the first 64 bits of the hash as a uint64 on the VM stack
// (see executeSphinxHashOp), which is not collision-resistant enough to bind a
// signature to its (view, block, phase) context: an attacker who finds a
// 64-bit collision could replay one consensus signature as another. Signing and
// verification both call this helper, so the signed digest is the full 32-byte
// hash of the message bytes, domain-separated by message type.
func sphinxHashConsensusMessage(messageType string, message []byte) ([]byte, error) {
	// Length-prefix the domain separator so the concatenation can never be
	// ambiguous: type "VOTE" + payload "X" must not collide with
	// type "VOTEX" + payload "".
	payload := make([]byte, 0, 1+len(messageType)+len(message))
	payload = append(payload, byte(len(messageType)&0xFF))
	payload = append(payload, messageType...)
	payload = append(payload, message...)

	digest := common.SpxHash(payload)
	if len(digest) == 0 {
		return nil, fmt.Errorf("sphinx hash returned an empty digest")
	}
	out := make([]byte, len(digest))
	copy(out, digest)
	return out, nil
}

// serializeProposalForSigning creates a deterministic byte string from a proposal.
// Uses canonical block serialization to ensure signing and commit use identical data.
func (s *SigningService) serializeProposalForSigning(proposal *Proposal) ([]byte, error) {
	// Extract the underlying block for canonical serialization
	var tb *types.Block
	if getter, ok := proposal.Block.(interface{ GetUnderlyingBlock() interface{} }); ok {
		if underlying, ok := getter.GetUnderlyingBlock().(*types.Block); ok {
			tb = underlying
		}
	} else if direct, ok := proposal.Block.(*types.Block); ok {
		tb = direct
	}

	if tb == nil {
		return nil, fmt.Errorf("cannot extract underlying block for proposal serialization")
	}

	// Create canonical block representation for signing
	// This MUST match exactly what is used at commit time
	canonicalBlock := struct {
		Height       uint64   `json:"height"`
		ParentHash   string   `json:"parent_hash"`
		Timestamp    int64    `json:"timestamp"`
		ProposerID   string   `json:"proposer_id"`
		Transactions []string `json:"transactions"` // Transaction hashes only
		TxsRoot      string   `json:"txs_root"`
		Nonce        string   `json:"nonce"`
		Difficulty   string   `json:"difficulty"` // String representation of big.Int
	}{
		Height:     tb.Header.Height,
		ParentHash: hex.EncodeToString(tb.Header.ParentHash),
		Timestamp:  tb.Header.Timestamp,
		ProposerID: proposal.ProposerID,
		TxsRoot:    hex.EncodeToString(tb.Header.TxsRoot),
		Nonce:      tb.Header.Nonce,
		Difficulty: tb.Header.Difficulty.String(),
	}

	// Add transaction hashes (not full transactions) for deterministic serialization
	if len(tb.Body.TxsList) > 0 {
		canonicalBlock.Transactions = make([]string, len(tb.Body.TxsList))
		for i, tx := range tb.Body.TxsList {
			canonicalBlock.Transactions[i] = tx.ID
		}
	}

	// Serialize to JSON with deterministic formatting
	blockData, err := json.Marshal(canonicalBlock)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal canonical block: %w", err)
	}

	// Create the final proposal signing message with version specifier
	// Format: SPEC_VERSION || VIEW || BLOCK_DATA
	signingMsg := fmt.Sprintf("SPHINX_PROPOSAL_V1:%d:%s", proposal.View, string(blockData))

	logger.Info("PROPOSAL SIGNING MESSAGE (view=%d, height=%d): %s",
		proposal.View, tb.Header.Height, signingMsg)

	// Hash the canonical message with a domain separator so a proposal
	// signature can never be replayed as a vote (or vice versa).
	return sphinxHashConsensusMessage("proposal", []byte(signingMsg))
}

// serializeVoteForSigning creates a deterministic byte string from a vote.
// The vote binds to its view, the block hash of the block being voted for, and
// the voter ID, all hashed into a full SphinxHash digest.
func (s *SigningService) serializeVoteForSigning(vote *Vote) ([]byte, error) {
	if vote == nil || vote.ChainID == 0 || !validVotePhase(vote.Phase) ||
		vote.Height == 0 || vote.VoterID == "" || vote.BlockHash == "" {
		return nil, fmt.Errorf("vote signing requires chain ID, phase, height, block hash, and voter ID")
	}
	return consensusVoteMessage(vote.ChainID, vote.Phase, vote.Height, vote.View, vote.BlockHash, vote.VoterID)
}

// serializeTimeoutForSigning creates a deterministic byte string from a timeout.
// Timeout signatures share the v2 consensus-vote domain and bind chain, height,
// view, hash, phase, and voter identity. Timestamp is deliberately excluded.
func (s *SigningService) serializeTimeoutForSigning(timeout *TimeoutMsg) ([]byte, error) {
	if timeout == nil || timeout.ChainID == 0 || timeout.Height == 0 || timeout.VoterID == "" {
		return nil, fmt.Errorf("timeout signing requires chain ID, height, and voter ID")
	}
	return consensusVoteMessage(timeout.ChainID, VotePhaseTimeout, timeout.Height,
		timeout.View, timeout.BlockHash, timeout.VoterID)
}

func validVotePhase(phase string) bool {
	return phase == VotePhasePrepare || phase == VotePhaseCommit || phase == VotePhaseTimeout
}

func consensusVoteMessage(chainID uint64, phase string, height, view uint64, blockHash, voterID string) ([]byte, error) {
	if chainID == 0 || !validVotePhase(phase) || height == 0 || voterID == "" {
		return nil, fmt.Errorf("invalid consensus vote domain")
	}
	preimage := fmt.Sprintf("SPHINX_CONSENSUS_V2:%d:%s:%d:%d:%s:%s",
		chainID, phase, height, view, blockHash, voterID)
	return sphinxHashConsensusMessage("consensus-vote-v2", []byte(preimage))
}

// GetPublicKey returns the public key for this node as bytes.
// This is used for exchanging public keys between nodes during initialization.
func (s *SigningService) GetPublicKey() ([]byte, error) {
	if s.publicKey == nil {
		return nil, fmt.Errorf("public key not available")
	}
	// Serialize the public key object to raw bytes
	return s.publicKey.SerializePK()
}

// GetPublicKeyObject returns the public key object for this node.
// This provides direct access to the SPHINCS_PK object for operations
// that need the structured key rather than raw bytes.
func (s *SigningService) GetPublicKeyObject() *sthincs.SPHINCS_PK {
	return s.publicKey
}

// SignBlock signs a freshly finalized block-header signing hash.
func (s *SigningService) SignBlock(block Block) error {
	// Try to get the underlying types.Block
	var tb *types.Block

	// Check if it's a BlockHelper by looking for GetUnderlyingBlock method
	type underlyingGetter interface {
		GetUnderlyingBlock() interface{}
	}

	if getter, ok := block.(underlyingGetter); ok {
		if underlying, ok := getter.GetUnderlyingBlock().(*types.Block); ok {
			tb = underlying
		}
	} else if direct, ok := block.(*types.Block); ok {
		tb = direct
	}

	if tb == nil {
		return fmt.Errorf("SignBlock: cannot get *types.Block from %T", block)
	}
	if tb.Header == nil {
		return fmt.Errorf("SignBlock: block header is nil")
	}

	// The proposer id is part of the signed block identity even if the current
	// header hash format does not include it yet. Set it before finalizing and
	// clear signature state so stale proposal data cannot leak into this block.
	tb.Header.ProposerID = s.nodeID
	tb.Header.ProposerSignature = nil
	tb.Header.SigValid = false
	tb.FinalizeHash()

	rawHash := append([]byte(nil), tb.Header.SigDataHash...)
	if len(rawHash) == 0 {
		return fmt.Errorf("block hash not finalized")
	}

	logger.Info("Signing block height=%d hash=%s sig_data_hash=%x proposer=%s",
		tb.Header.Height, tb.GetHash(), rawHash, s.nodeID)

	signedData, err := s.SignMessage(rawHash)
	if err != nil {
		return fmt.Errorf("failed to sign block: %w", err)
	}

	tb.Header.ProposerSignature = signedData
	return nil
}

// VerifyBlockSignature verifies the proposer's signature on a block using VM.
// This validates that the block was actually proposed and signed by the claimed proposer.
// VerifyBlockSignature verifies the proposer's signature on a block using VM.
// VerifyBlockSignature verifies the proposer's signature on a block using VM.
func (s *SigningService) VerifyBlockSignature(block Block) (bool, error) {
	// Try to get the underlying types.Block
	var tb *types.Block

	// Check if it's a BlockHelper by looking for GetUnderlyingBlock method
	type underlyingGetter interface {
		GetUnderlyingBlock() interface{}
	}

	if getter, ok := block.(underlyingGetter); ok {
		if underlying, ok := getter.GetUnderlyingBlock().(*types.Block); ok {
			tb = underlying
		}
	} else if direct, ok := block.(*types.Block); ok {
		tb = direct
	}

	if tb == nil {
		return false, fmt.Errorf("VerifyBlockSignature: cannot get *types.Block from %T", block)
	}

	if tb.Header == nil {
		return false, fmt.Errorf("block header is nil")
	}
	if len(tb.Header.ProposerSignature) == 0 {
		return false, fmt.Errorf("block has no proposer signature")
	}
	if tb.Header.ProposerID == "" {
		return false, fmt.Errorf("block has no proposer ID")
	}

	// Deserialize the signature from the block header
	signedMsg, err := DeserializeSignedMessage(tb.Header.ProposerSignature)
	if err != nil {
		return false, fmt.Errorf("failed to deserialize block signature: %w", err)
	}

	// FIX: Compute rawHash WITHOUT modifying the block header
	// The old code temporarily set ProposerSignature=nil which could cause race conditions
	// if another goroutine reads the header during verification.
	// Instead, we compute SigDataHash from a copy of the header.
	rawHash, err := s.computeBlockSigDataHash(tb)
	if err != nil {
		return false, fmt.Errorf("failed to compute block sig data hash: %w", err)
	}

	if len(rawHash) == 0 {
		return false, fmt.Errorf("block has no raw hash (SigDataHash)")
	}

	// Verify that the signed data matches the raw block hash
	if !bytes.Equal(signedMsg.Data, rawHash) {
		logger.Warn("Signature data mismatch: signed=%x, expected=%x",
			signedMsg.Data, rawHash)
		return false, fmt.Errorf("signature data does not match block hash")
	}

	// Verify the cryptographic signature using the proposer's public key
	valid, err := s.VerifySignature(tb.Header.ProposerSignature, tb.Header.ProposerID)
	if err != nil {
		return false, err
	}

	if valid {
		sigHashHex := hex.EncodeToString(signedMsg.SignatureHash)
		logger.Info("Valid block signature from %s (signature hash: %s...)",
			tb.Header.ProposerID, sigHashHex[:min(16, len(sigHashHex))])
	}

	return valid, nil
}

// computeBlockSigDataHash computes the SigDataHash for a block WITHOUT modifying the header
// This is a race-safe alternative to the old approach of temporarily setting ProposerSignature=nil
// VerifyBlockProposerSignature verifies a block's proposer signature against an
// EXPLICITLY SUPPLIED SPHINCS+ public key.
//
// ★ WHY THIS EXISTS ALONGSIDE SigningService.VerifyBlockSignature. That method
// resolves the key from the signing service's in-memory peer registry, so it can
// only check blocks from nodes this process has handshook with. A late joiner
// replaying blocks from validators it has never met gets "no key registered"
// and cannot verify anything. This function takes the key as a parameter, so the
// caller resolves it from REPLAYED CHAIN STATE and the verification is
// cryptographic rather than relational — the same reason
// NewChainStateKeyResolver exists for attestations.
//
// It shares verifyStandaloneSignedMessage, the same primitive
// VerifyAttestationSignature uses, so the block and vote signature paths cannot
// drift apart in how they check a proof.
func VerifyBlockProposerSignature(tb *types.Block, publicKey []byte) error {
	if tb == nil || tb.Header == nil {
		return fmt.Errorf("block or header is nil")
	}
	if len(publicKey) == 0 {
		return fmt.Errorf("no proposer public key supplied")
	}
	if len(tb.Header.ProposerSignature) == 0 {
		return fmt.Errorf("block %d has no proposer signature", tb.GetHeight())
	}
	if tb.Header.ProposerID == "" {
		return fmt.Errorf("block %d has no proposer ID", tb.GetHeight())
	}

	rawHash, err := blockSigDataHash(tb)
	if err != nil {
		return fmt.Errorf("compute block sig data hash: %w", err)
	}
	if len(rawHash) == 0 {
		return fmt.Errorf("block %d has no finalized sig data hash", tb.GetHeight())
	}
	if err := verifyStandaloneSignedMessage(publicKey, tb.Header.ProposerSignature, rawHash); err != nil {
		return fmt.Errorf("block %d proposer signature from %s is invalid: %w",
			tb.GetHeight(), tb.Header.ProposerID, err)
	}
	return nil
}

// blockSigDataHash is the signing preimage: the block header with every
// signature field cleared, finalized. It is a package function rather than a
// method so both the registry-backed and the chain-state-backed verifier compute
// byte-identical preimages.
func blockSigDataHash(tb *types.Block) ([]byte, error) {
	if tb == nil || tb.Header == nil {
		return nil, fmt.Errorf("block or header is nil")
	}
	headerCopy := *tb.Header
	headerCopy.ProposerSignature = nil
	headerCopy.SigValid = false
	tempBlock := *tb
	tempBlock.Header = &headerCopy
	tempBlock.FinalizeHash()
	return append([]byte(nil), tempBlock.Header.SigDataHash...), nil
}

func (s *SigningService) computeBlockSigDataHash(tb *types.Block) ([]byte, error) {
	return blockSigDataHash(tb)
}

// GetSigningService returns the signing service instance from the Consensus object.
// This provides a thread-safe way to access the signing service.
func (c *Consensus) GetSigningService() *SigningService {
	c.mu.RLock() // Acquire read lock for thread safety
	defer c.mu.RUnlock()
	return c.signingService
}
