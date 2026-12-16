// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Action State Group, Inc.

// Command scitt-cose-go-verify is an INDEPENDENT, non-Python second opinion on
// GENERIC SCITT/COSE artifacts: a COSE_Sign1 Signed Statement and an RFC 9162
// COSE Receipt. It is deliberately PROFILE-OPAQUE — it knows nothing about any
// application profile (no agent-action-profile awareness). It verifies the
// COSE/SCITT envelope and the receipt's cryptographic claims, and treats the
// statement payload as opaque bytes.
//
// It uses veraison/go-cose (the established Go COSE library) to verify
// signatures, reads a receipt's items itself after the receipt encoding rule
// (encoding.go), and reads the CWT_Claims (RFC 9597, protected header label 15)
// directly from the protected bstr with fxamacker/cbor. The Merkle inclusion
// proof is reconstructed clean-room (RFC 6962 / RFC 9162 §2.1.1) so the receipt
// is verified WITHOUT trusting the log operator.
//
// The point is cross-language conformance: if our bytes verify under a clean Go
// COSE/Merkle implementation, we are guarded against the "self-consistent but
// wrong" class of bug (e.g. a CWT_Claims label mis-enum on the Python side —
// the python-cwt CWT_CLAIMS == 13 bug, where the conformant label is 15).
//
// Standards status: the receipt structure follows RFC 9942 (COSE Receipts,
// formerly draft-ietf-cose-merkle-tree-proofs) and RFC 9943 (SCITT
// Architecture), both published June 2026.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math"
	"math/big"
	"os"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

// COSE protected-header labels (IANA COSE Header Parameters registry).
const (
	hdrAlg         = 1  // RFC 9052 §3.1
	hdrCrit        = 2  // RFC 9052 §3.1
	hdrContentType = 3  // RFC 9052 §3.1
	hdrKID         = 4  // RFC 9052 §3.1
	hdrCWTClaims   = 15 // RFC 9597 "CWT Claims" (NOT 13 / kcwt)
)

// COSE algorithm code points (RFC 9053).
const (
	algEdDSA = -8
	// algEd25519 is the fully-specified Ed25519 (RFC 9864): the same key type
	// and raw signature as EdDSA, so a receipt carrying it takes the same
	// strict check. Only receipts read it; --alg and statements stay at -8.
	algEd25519 = -19
	algES256   = -7
	algES384   = -35
)

// CWT claim labels (RFC 8392 / IANA CWT Claims registry).
const (
	cwtISS = 1 // issuer
	cwtSUB = 2 // subject
)

// Receipt (draft-ietf-cose-merkle-tree-proofs) labels.
const (
	hdrVDS             = 395 // verifiable-data-structure (protected)
	hdrVDP             = 396 // verifiable-data-proofs (unprotected)
	vdsRFC9162SHA256   = 1   // RFC 9162 SHA-256 Merkle tree
	vdsCCFLedgerSHA256 = 2   // CCF ccf.v1 Merkle receipt
	vdpInclusionProof  = -1  // inclusion-proofs array key
)

// receiptOut is the receipt sub-result.
type receiptOut struct {
	Ok        bool   `json:"ok"`
	Root      string `json:"root,omitempty"`
	TreeSize  int64  `json:"tree_size"`
	LeafIndex int64  `json:"leaf_index"`
	Error     string `json:"error,omitempty"`
	// FailedAt names the step a failed verify stopped at, as the Python and
	// Rust verifiers do (scitt-cose#93): failedAtSignature when a proof
	// rebuilt a root and the signature step failed, failedAtStructure on any
	// earlier failure, failedAtTreeHead when a trusted tree head was supplied
	// and no verifying proof matches it, and omitted when Ok.
	FailedAt string `json:"failed_at,omitempty"`
	// PositionAuthenticated is true only when a trusted tree head was
	// supplied (--tree-head-root and --tree-head-size) and the proof used
	// has exactly that size and rebuilds exactly that root (scitt-cose#110).
	// Ok authenticates inclusion under the signed root only: RFC 9942 carries
	// tree_size and leaf_index outside the signed bytes, so they are
	// unauthenticated unless this is true.
	PositionAuthenticated bool `json:"position_authenticated"`
}

// treeHead is a trusted (root, tree_size) pair the caller authenticated for
// the RFC 9162 tree a receipt belongs to.
type treeHead struct {
	root []byte
	size int64
}

// Values of receiptOut.FailedAt.
const (
	failedAtStructure = "structure"
	failedAtSignature = "signature"
	failedAtTreeHead  = "tree_head"
)

// result is the JSON shape printed to stdout. It is PROFILE-OPAQUE: only generic
// SCITT/COSE/CWT fields are surfaced. Any application-profile claims are exposed
// verbatim in StringClaims with no interpretation.
type result struct {
	Valid       bool   `json:"valid"`
	Alg         string `json:"alg"`
	ContentType string `json:"content_type"`
	Kid         string `json:"kid,omitempty"`
	Iss         string `json:"iss"`
	Sub         string `json:"sub"`
	// StringClaims surfaces every string-keyed CWT claim with a string value,
	// verbatim. This keeps the verifier profile-opaque while letting callers
	// read whatever private/profile claims a statement carries.
	StringClaims map[string]string `json:"string_claims,omitempty"`
	Receipt      *receiptOut       `json:"receipt,omitempty"`
	Error        string            `json:"error,omitempty"`
}

func emit(r result) {
	b, _ := json.Marshal(r)
	fmt.Println(string(b))
}

// fail prints an invalid result and exits non-zero.
func fail(format string, args ...any) {
	emit(result{Valid: false, Error: fmt.Sprintf(format, args...)})
	os.Exit(1)
}

func main() {
	statementPath := flag.String("statement", "", "path to COSE_Sign1 SCITT Signed Statement (CBOR bytes)")
	pubkeyPath := flag.String("pubkey", "", "path to PEM SubjectPublicKeyInfo public key for the statement")
	akpPath := flag.String("akp-key", "", "path to an AKP public COSE_Key (CBOR) for the statement, instead of --pubkey (ML-DSA only)")
	algName := flag.String("alg", "EdDSA", "signature algorithm: EdDSA | ES256 | ES384 | ML-DSA-65 | ML-DSA-87")
	receiptPath := flag.String("receipt", "", "path to a COSE Receipt (CBOR bytes); optional")
	logPubkeyPath := flag.String("log-pubkey", "", "path to PEM public key of the transparency log (with --receipt)")
	logAkpPath := flag.String("log-akp-key", "", "path to an AKP public COSE_Key (CBOR) of the log, instead of --log-pubkey (ML-DSA only)")
	leafEntryHex := flag.String("leaf-entry-hex", "", "hex of the leaf entry the receipt proves (with --receipt)")
	headRoot := flag.String("tree-head-root", "", "hex of a trusted RFC 9162 tree head root (with --tree-head-size)")
	headSize := flag.Int64("tree-head-size", 0, "tree size of the trusted tree head (with --tree-head-root)")
	flag.Parse()

	if *statementPath == "" && *receiptPath == "" {
		fail("usage: scitt-cose-go-verify --statement <file> --pubkey <pem> [--alg EdDSA|ES256|ES384|ML-DSA-65|ML-DSA-87] " +
			"[--receipt <file> --log-pubkey <pem> --leaf-entry-hex <hex>]")
	}

	out := result{Valid: true, Alg: *algName}

	// --- Statement verification (optional). ---
	if *statementPath != "" {
		if (*pubkeyPath == "") == (*akpPath == "") {
			fail("--statement requires exactly one of --pubkey and --akp-key")
		}
		verifyStatement(&out, *statementPath, readKeyFile(*pubkeyPath, *akpPath), *algName)
	}

	// --- Receipt verification (optional). ---
	if *receiptPath != "" {
		if (*logPubkeyPath == "") == (*logAkpPath == "") || *leafEntryHex == "" {
			fail("--receipt requires exactly one of --log-pubkey and --log-akp-key, and --leaf-entry-hex")
		}
		var head *treeHead
		if *headRoot != "" || *headSize != 0 {
			rootBytes, err := hex.DecodeString(*headRoot)
			if err != nil || len(rootBytes) != 32 || *headSize <= 0 {
				fail("--tree-head-root (32-byte hex) and --tree-head-size (positive) must be given together")
			}
			head = &treeHead{rootBytes, *headSize}
		}
		out.Receipt = verifyReceiptWithKey(*receiptPath, readKeyFile(*logPubkeyPath, *logAkpPath), *leafEntryHex, head)
		if !out.Receipt.Ok {
			out.Valid = false
		}
	}

	emit(out)
	if !out.Valid {
		os.Exit(1)
	}
}

// claimsWithheld is the finding added when a statement's signature does not
// verify under the pinned key. It mirrors the receipt finding in the Python
// (_CLAIMS_WITHHELD) and Rust (CLAIMS_WITHHELD) verifiers, with the claim list
// adapted to the fields this statement path surfaces.
const claimsWithheld = "protected header claims withheld " +
	"(content_type/kid/iss/sub/string_claims): statement signature did not verify"

// verifyStatement verifies a COSE_Sign1 Signed Statement signature and, ONLY
// when it verifies, extracts the generic (profile-opaque) header + CWT claim
// fields. On a failed signature ContentType/Kid/Iss/Sub/StringClaims stay empty.
func verifyStatement(out *result, statementPath string, key keyFile, algName string) {
	data, err := os.ReadFile(statementPath)
	if err != nil {
		fail("read statement: %v", err)
	}

	if err := checkStatementEncoding(data); err != nil {
		fail("decode COSE_Sign1: %v", err)
	}

	var msg cose.Sign1Message
	if err := msg.UnmarshalCBOR(data); err != nil {
		fail("decode COSE_Sign1: %v", err)
	}
	for _, header := range []map[any]any{rawProtectedMap(msg.Headers.RawProtected), msg.Headers.Unprotected} {
		if err := checkClaimKeys(header); err != nil {
			fail("decode COSE_Sign1: %v", err)
		}
	}

	verifier, err := newKeyVerifier(algName, key)
	if err != nil {
		fail("%v", err)
	}
	if verr := msg.Verify(nil, verifier); verr != nil {
		// Nothing in an unverified protected header may be surfaced: the
		// header-derived fields stay empty and the withholding is stated.
		out.Valid = false
		out.Error = fmt.Sprintf("signature verification failed: %v; %s", verr, claimsWithheld)
		return
	}
	out.Valid = true

	prot := rawProtectedMap(msg.Headers.RawProtected)
	if ct, ok := stringAt(prot, hdrContentType); ok {
		out.ContentType = ct
	}
	if kid, ok := mapGet(prot, hdrKID); ok {
		if b, ok := kid.([]byte); ok {
			out.Kid = hex.EncodeToString(b)
		}
	}
	if claims := claimsMap(prot); claims != nil {
		out.Iss = stringClaim(claims, cwtISS)
		out.Sub = stringClaim(claims, cwtSUB)
		out.StringClaims = stringKeyedClaims(claims)
	}
}

// verifyReceipt verifies an RFC 9162 COSE Receipt WITHOUT trusting the log:
// it reconstructs the Merkle root from the leaf + inclusion proof (clean-room),
// then checks the log's COSE_Sign1 over that reconstructed root.
func verifyReceipt(receiptPath, logPubkeyPath, leafEntryHex string) *receiptOut {
	return verifyReceiptWithHead(receiptPath, logPubkeyPath, leafEntryHex, nil)
}

// verifyReceiptWithHead is verifyReceipt with an optional trusted tree head:
// the proof used must have exactly its size and rebuild exactly its root, else
// the receipt fails at failedAtTreeHead. A head for a later, larger tree does
// not authenticate an earlier receipt (that needs a consistency proof).
func verifyReceiptWithHead(receiptPath, logPubkeyPath, leafEntryHex string, head *treeHead) *receiptOut {
	return verifyReceiptWithKey(receiptPath, readKeyFile(logPubkeyPath, ""), leafEntryHex, head)
}

// verifyReceiptWithKey is verifyReceiptWithHead with the log key already read
// (a PEM key, or an AKP COSE_Key for ML-DSA).
func verifyReceiptWithKey(receiptPath string, logKey keyFile, leafEntryHex string, head *treeHead) *receiptOut {
	r := &receiptOut{}
	// Failures in the signature step set failedAtSignature where they occur;
	// every other failure stopped earlier.
	defer func() {
		if !r.Ok && r.FailedAt == "" {
			r.FailedAt = failedAtStructure
		}
	}()
	data, err := os.ReadFile(receiptPath)
	if err != nil {
		r.Error = fmt.Sprintf("read receipt: %v", err)
		return r
	}
	if len(data) == 0 || len(data) > maxReceiptOctets {
		r.Error = fmt.Sprintf("receipt size is not 1 to %d octets", maxReceiptOctets)
		return r
	}
	// The receipt is read item by item rather than through go-cose's
	// Sign1Message, which refuses header labels this verifier does not read
	// (an integer kid, a content type of "abc"); those are ignored whatever
	// their value, as the receipt encoding rule's other verifiers do.
	var outer cbor.RawTag
	var items []cbor.RawMessage
	if err := receiptDec.Unmarshal(data, &outer); err != nil || outer.Number != 18 ||
		receiptDec.Unmarshal(outer.Content, &items) != nil || len(items) != 4 {
		r.Error = "decode receipt COSE_Sign1: not a tag-18 array of four items"
		return r
	}

	// The signature must cover the root rebuilt from the leaf. A Receipt's
	// payload is detached; an attached one is refused rather than silently
	// replaced. Only null (0xf6) is detached (scitt-cose#104).
	if !bytes.Equal(items[2], []byte{0xf6}) {
		r.Error = "receipt payload is attached; a receipt's payload must be detached"
		return r
	}

	// The receipt encoding rule then decides the octets, so this verifier
	// accepts exactly what every verifier that applies the rule accepts. It
	// runs before any header or proof is read; the checks above only name the
	// more specific failure for a receipt it also refuses.
	if err := checkEncoding(data, "the receipt", true); err != nil {
		r.Error = "receipt rejected: " + err.Error()
		return r
	}
	var protBytes, signature []byte
	if items[0][0]>>5 != 2 || receiptDec.Unmarshal(items[0], &protBytes) != nil {
		r.Error = "receipt protected header is not a byte string"
		return r
	}
	if items[3][0]>>5 != 2 || receiptDec.Unmarshal(items[3], &signature) != nil {
		r.Error = "receipt signature is not a byte string"
		return r
	}
	if items[1][0]>>5 != 5 {
		r.Error = "receipt unprotected header is not a map"
		return r
	}
	var prot map[any]any
	if len(protBytes) > 0 {
		if err := checkEncoding(protBytes, "the protected header", false); err != nil {
			r.Error = "receipt rejected: " + err.Error()
			return r
		}
		if prot = receiptMap(protBytes); prot == nil {
			r.Error = "receipt protected header is not a map"
			return r
		}
	}

	// vds MUST come from the protected (integrity-protected) header.
	vds, ok := intAt(prot, hdrVDS)
	if !ok {
		r.Error = "receipt protected header missing vds (label 395)"
		return r
	}
	algCode, ok := intAt(prot, hdrAlg)
	if !ok {
		r.Error = "receipt protected header missing alg (label 1)"
		return r
	}
	if err := checkCrit(prot, vds); err != nil {
		r.Error = err.Error()
		return r
	}
	// An alg this verifier cannot use fails the signature step, which for
	// vds=1 runs after the proofs are read (see below).
	algName, algErr := algNameFromCode(algCode)

	// Decode the proof blob from the unprotected vdp map (shared by both vds paths).
	unprot := receiptMap(items[1])
	vdpAny, ok := mapGet(unprot, hdrVDP)
	if !ok {
		r.Error = "unprotected vdp (label 396) missing"
		return r
	}
	vdp, ok := vdpAny.(map[any]any)
	if !ok {
		r.Error = "unprotected vdp (label 396) is not a map"
		return r
	}
	proofsAny, ok := mapGet(vdp, vdpInclusionProof)
	if !ok {
		r.Error = "vdp has no inclusion proofs (key -1)"
		return r
	}
	proofs, ok := proofsAny.([]any)
	if !ok || len(proofs) == 0 {
		r.Error = "vdp inclusion proofs is not a non-empty array"
		return r
	}
	// Every blob meets the encoding rule, whichever structure reads it.
	for _, entry := range proofs {
		blob, ok := entry.([]byte)
		if !ok {
			r.Error = "inclusion proof entry is not a bstr"
			return r
		}
		if err := checkEncoding(blob, "an inclusion proof", false); err != nil {
			r.Error = "receipt rejected: " + err.Error()
			return r
		}
	}
	proofBlob := proofs[0].([]byte)

	leafBytes, err := hex.DecodeString(leafEntryHex)
	if err != nil {
		r.Error = fmt.Sprintf("leaf-entry-hex is not hex: %v", err)
		return r
	}

	var root []byte

	switch vds {
	case vdsRFC9162SHA256:
		if len(proofs) > 16 {
			r.Error = "too many inclusion proofs (maximum 16)"
			return r
		}
		// Parse the full unauthenticated proof array before selecting a root.
		type candidate struct {
			size, index int64
			path        [][]byte
		}
		candidates := make([]candidate, 0, len(proofs))
		for _, entry := range proofs {
			blob, ok := entry.([]byte)
			if !ok {
				r.Error = "inclusion proof entry is not a bstr"
				return r
			}
			size, index, path, err := decodeInclusionProof(blob)
			if err != nil {
				r.Error = err.Error()
				return r
			}
			candidates = append(candidates, candidate{size, index, path})
		}
		// When the signature step fails for every proof (an unusable alg or
		// key, or a signature that does not verify), the first proof that
		// rebuilds a root stays as an unauthenticated diagnostic with Ok
		// false, as in the Python and Rust verifiers.
		var verifier cose.Verifier
		verifierErr := algErr
		if verifierErr == nil {
			verifier, verifierErr = newKeyVerifier(algName, logKey)
		}
		headMismatch := false
		for _, proof := range candidates {
			computed, ok := rootFromInclusionProof(leafBytes, proof.index, proof.size, proof.path)
			if !ok {
				continue
			}
			if r.Root == "" {
				r.TreeSize, r.LeafIndex = proof.size, proof.index
				r.Root = hex.EncodeToString(computed)
			}
			if verifierErr != nil {
				continue
			}
			if err := verifier.Verify(sigStructure(protBytes, computed), signature); err != nil {
				continue
			}
			if head != nil && (head.size != proof.size || !bytes.Equal(head.root, computed)) {
				headMismatch = true
				continue
			}
			r.TreeSize, r.LeafIndex = proof.size, proof.index
			r.Root = hex.EncodeToString(computed)
			r.PositionAuthenticated = head != nil
			r.Ok = true
			return r
		}
		if r.Root != "" {
			r.FailedAt = failedAtSignature
		}
		if headMismatch {
			r.FailedAt = failedAtTreeHead
			r.Error = "no inclusion proof matches the trusted tree head (tree_size and root must both match)"
			return r
		}
		if verifierErr != nil {
			r.Error = verifierErr.Error()
			return r
		}
		r.Error = "receipt signature did not verify over any reconstructed root"
		return r

	case vdsCCFLedgerSHA256:
		// --- vds=2: CCF ccf.v1 Merkle receipt ---
		if head != nil {
			r.FailedAt = failedAtTreeHead
			r.Error = "tree head binding is not supported for ccf.v1"
			return r
		}
		var ccfErr error
		root, ccfErr = verifyCCFV1Proof(proofBlob, leafBytes)
		if ccfErr != nil {
			r.Error = ccfErr.Error()
			return r
		}

	default:
		r.Error = fmt.Sprintf("unsupported vds %d (supported: %d RFC9162_SHA256, %d CCF_LEDGER_SHA256)",
			vds, vdsRFC9162SHA256, vdsCCFLedgerSHA256)
		return r
	}

	r.Root = hex.EncodeToString(root)
	// Any failure from here on is in the signature step; success clears it.
	r.FailedAt = failedAtSignature

	// An unusable alg fails the signature step, after the root is rebuilt.
	if algErr != nil {
		r.Error = algErr.Error()
		return r
	}

	// Verify the log's COSE_Sign1 over the reconstructed (detached) root.
	verifier, err := newKeyVerifier(algName, logKey)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	if err := verifier.Verify(sigStructure(protBytes, root), signature); err != nil {
		r.Error = fmt.Sprintf("receipt signature did not verify over reconstructed root: %v", err)
		return r
	}

	r.Ok = true
	r.FailedAt = ""
	return r
}

// sigStructure is the Signature1 Sig_structure over a detached payload with an
// empty external AAD (RFC 9052 §4.4), the content go-cose's Verifier checks.
func sigStructure(protected, payload []byte) []byte {
	out, err := cbor.Marshal([]any{"Signature1", protected, []byte{}, payload})
	if err != nil {
		panic(err) // a fixed shape of strings and byte strings always encodes
	}
	return out
}

// checkCrit applies RFC 9052 §3.1: a protected crit (2) is a non-empty array
// of integer or text labels, each present in the protected header and one
// this verifier processes: alg (1), crit (2), CWT_Claims (15) and vds (395),
// plus kid (4) and "ccf.v1" for a CCF receipt, as in the Python verifier.
func checkCrit(prot map[any]any, vds int64) error {
	critAny, ok := mapGet(prot, hdrCrit)
	if !ok {
		return nil
	}
	labels, ok := critAny.([]any)
	if !ok || len(labels) == 0 {
		return errors.New("crit (label 2) must be a non-empty array (RFC 9052 §3.1)")
	}
	understood := map[any]bool{int64(hdrAlg): true, int64(hdrCrit): true, int64(hdrCWTClaims): true, int64(hdrVDS): true}
	if vds == vdsCCFLedgerSHA256 {
		understood[int64(hdrKID)] = true
		understood["ccf.v1"] = true
	}
	for _, label := range labels {
		var key any
		var present bool
		switch l := label.(type) {
		case int64:
			key = l
			_, present = mapGet(prot, l)
		case uint64:
			key = l
			_, present = prot[l]
		case string:
			key = l
			_, present = prot[l]
		default:
			return errors.New("crit lists a label that is not an integer or a text string")
		}
		if !present {
			return errors.New("crit lists a header absent from the protected header")
		}
		if n, isUint := key.(uint64); isUint {
			key = int64(-1) // above every understood label
			if n <= 1<<63-1 {
				key = int64(n)
			}
		}
		if !understood[key] {
			return errors.New("crit marks a header this verifier does not understand (RFC 9052 §3.1)")
		}
	}
	return nil
}

// --- Merkle (clean-room RFC 6962 §2.1.1) ------------------------------------

func leafHash(entry []byte) []byte {
	h := sha256.Sum256(append([]byte{0x00}, entry...))
	return h[:]
}

func nodeHash(left, right []byte) []byte {
	in := append([]byte{0x01}, left...)
	in = append(in, right...)
	h := sha256.Sum256(in)
	return h[:]
}

// maxTreeSize bounds an attacker-supplied tree_size. 2^62 is the largest power
// of two representable as a positive int64, so it is the EXACT same ceiling the
// Python verifier uses (MAX_TREE_SIZE) — the two agree on accept/reject for
// every tree_size, with no band one accepts and the other cannot represent. It
// also keeps every interim value (k, k*2) within int64. A proof claiming more is
// rejected before the Merkle fold runs.
const maxTreeSize int64 = 1 << 62

func largestPow2Below(n int64) int64 {
	// Overflow-safe for any int64: the loop guard `k <= (n-1)/2` is equivalent to
	// `k*2 < n` but never overflows (k stays <= 2^62 so the multiply below is in
	// range). Callers also bound tree_size to maxTreeSize, but this primitive is
	// self-protecting so no caller can spin it into the old int64-overflow hang.
	if n <= 1 {
		return 1
	}
	k := int64(1)
	for k <= (n-1)/2 {
		k *= 2
	}
	return k
}

// expectedInclusionPathLen is the exact number of audit-path siblings for index
// in an RFC 6962 tree of treeSize entries (the leaf's depth under the split).
func expectedInclusionPathLen(treeSize, index int64) int64 {
	var n int64
	size, m := treeSize, index
	for size > 1 {
		k := largestPow2Below(size)
		if m < k {
			size = k
		} else {
			size, m = size-k, m-k
		}
		n++
	}
	return n
}

// rootFromInclusionProof folds a leaf up its audit path to the root (RFC 6962
// §2.1.1). The audit path is consumed outermost-first, mirroring the Python
// reference (siblings.pop()).
func rootFromInclusionProof(leafEntry []byte, index, treeSize int64, auditPath [][]byte) ([]byte, bool) {
	// Bound tree_size and require the path to be exactly the expected length
	// BEFORE any hashing: a hostile tree_size near 2^63 otherwise overflows
	// largestPow2Below into an infinite loop, and an over-long path drives
	// unbounded recursion. Same checks (and ceiling) as the Python verifier.
	if index < 0 || index >= treeSize || treeSize > maxTreeSize {
		return nil, false
	}
	if int64(len(auditPath)) != expectedInclusionPathLen(treeSize, index) {
		return nil, false
	}
	target := leafHash(leafEntry)
	siblings := make([][]byte, len(auditPath))
	copy(siblings, auditPath)

	var fold func(size, m int64) ([]byte, bool)
	fold = func(size, m int64) ([]byte, bool) {
		if size == 1 {
			return target, true
		}
		if len(siblings) == 0 {
			return nil, false
		}
		k := largestPow2Below(size)
		sibling := siblings[len(siblings)-1] // outermost sibling at this level
		siblings = siblings[:len(siblings)-1]
		if m < k {
			child, ok := fold(k, m)
			if !ok {
				return nil, false
			}
			return nodeHash(child, sibling), true
		}
		child, ok := fold(size-k, m-k)
		if !ok {
			return nil, false
		}
		return nodeHash(sibling, child), true
	}

	computed, ok := fold(treeSize, index)
	if !ok || len(siblings) != 0 {
		return nil, false
	}
	return computed, true
}

// decodeInclusionProof decodes cbor([tree_size, leaf_index, [audit_path bstrs]]).
func decodeInclusionProof(blob []byte) (int64, int64, [][]byte, error) {
	var arr []cbor.RawMessage
	if err := receiptDec.Unmarshal(blob, &arr); err != nil || len(arr) != 3 {
		return 0, 0, nil, fmt.Errorf("inclusion proof must be [tree_size, leaf_index, [path]]")
	}
	// fxamacker reads CBOR null or undefined into an int64 or a slice as its
	// zero value, so each item's major type is checked first: unsigned
	// integers, then an array.
	if len(arr[0]) == 0 || arr[0][0]>>5 != 0 || len(arr[1]) == 0 || arr[1][0]>>5 != 0 {
		return 0, 0, nil, fmt.Errorf("inclusion proof tree_size and leaf_index must be unsigned integers")
	}
	if len(arr[2]) == 0 || arr[2][0]>>5 != 4 {
		return 0, 0, nil, fmt.Errorf("inclusion proof path must be an array")
	}
	var treeSize, leafIndex int64
	if err := receiptDec.Unmarshal(arr[0], &treeSize); err != nil {
		return 0, 0, nil, fmt.Errorf("inclusion proof tree_size not an int: %v", err)
	}
	if err := receiptDec.Unmarshal(arr[1], &leafIndex); err != nil {
		return 0, 0, nil, fmt.Errorf("inclusion proof leaf_index not an int: %v", err)
	}
	var path [][]byte
	if err := receiptDec.Unmarshal(arr[2], &path); err != nil {
		return 0, 0, nil, fmt.Errorf("inclusion proof path not an array of bstr: %v", err)
	}
	if treeSize <= 0 || leafIndex < 0 || leafIndex >= treeSize || treeSize > maxTreeSize {
		return 0, 0, nil, fmt.Errorf("invalid tree size or leaf index")
	}
	if int64(len(path)) != expectedInclusionPathLen(treeSize, leafIndex) {
		return 0, 0, nil, fmt.Errorf("invalid inclusion proof path length")
	}
	for _, node := range path {
		if len(node) != sha256.Size {
			return 0, 0, nil, fmt.Errorf("inclusion proof path node must be 32 bytes")
		}
	}
	return treeSize, leafIndex, path, nil
}

// verifyCCFV1Proof decodes a CCF ccf.v1 inclusion proof and returns the
// reconstructed Merkle root. The proof blob is a CBOR map:
//
//	{1: [write_set_digest, ce_string, claim_digest], 2: [[left, sibling], ...]}
//
// Algorithm (from ccf.cose.verify_receipt):
//
//	leaf_hash = SHA-256(write_set_digest || SHA-256(ce_string.encode()) || claim_digest)
//	for each [left, sibling] in path:
//	    if left: acc = SHA-256(sibling || acc)
//	    else:    acc = SHA-256(acc    || sibling)
func verifyCCFV1Proof(proofBlob []byte, claimDigest []byte) ([]byte, error) {
	var proof map[any]any
	if err := receiptDec.Unmarshal(proofBlob, &proof); err != nil {
		return nil, fmt.Errorf("CCF proof is not valid CBOR: %v", err)
	}
	leafAny, ok := mapGet(proof, 1)
	if !ok {
		return nil, fmt.Errorf("CCF proof missing leaf elements (key 1)")
	}
	leaf, ok := leafAny.([]any)
	if !ok || len(leaf) != 3 {
		return nil, fmt.Errorf("CCF proof leaf (key 1) must be a 3-element array")
	}
	writeSetDigest, ok := leaf[0].([]byte)
	if !ok || len(writeSetDigest) != 32 {
		return nil, fmt.Errorf("CCF proof write_set_digest must be 32 bytes")
	}
	ceString, ok := leaf[1].(string)
	if !ok {
		return nil, fmt.Errorf("CCF proof ce_string must be a text string")
	}
	proofClaimDigest, ok := leaf[2].([]byte)
	if !ok || len(proofClaimDigest) != 32 {
		return nil, fmt.Errorf("CCF proof claim_digest must be 32 bytes")
	}
	if !bytes.Equal(proofClaimDigest, claimDigest) {
		return nil, fmt.Errorf("CCF proof claim_digest does not match leaf_entry_hex")
	}

	// leaf_hash = SHA-256(write_set_digest || SHA-256(ce_string) || claim_digest)
	ceHash := sha256.Sum256([]byte(ceString))
	leafInput := make([]byte, 0, 96)
	leafInput = append(leafInput, writeSetDigest...)
	leafInput = append(leafInput, ceHash[:]...)
	leafInput = append(leafInput, claimDigest...)
	accArr := sha256.Sum256(leafInput)
	acc := accArr[:]

	// Walk the sibling path.
	pathAny, haspath := mapGet(proof, 2)
	if haspath {
		path, ok := pathAny.([]any)
		if !ok {
			return nil, fmt.Errorf("CCF proof path (key 2) must be an array")
		}
		for _, stepAny := range path {
			step, ok := stepAny.([]any)
			if !ok || len(step) != 2 {
				return nil, fmt.Errorf("CCF proof path step must be [left: bool, hash: bstr]")
			}
			left, ok := step[0].(bool)
			if !ok {
				return nil, fmt.Errorf("CCF proof path step[0] must be bool")
			}
			sibling, ok := step[1].([]byte)
			if !ok || len(sibling) != 32 {
				return nil, fmt.Errorf("CCF proof path sibling must be 32 bytes")
			}
			var h [32]byte
			if left {
				in := make([]byte, 0, 64)
				in = append(in, sibling...)
				in = append(in, acc...)
				h = sha256.Sum256(in)
			} else {
				in := make([]byte, 0, 64)
				in = append(in, acc...)
				in = append(in, sibling...)
				h = sha256.Sum256(in)
			}
			acc = h[:]
		}
	}
	return acc, nil
}

// --- Keys, verifiers, header decoding ---------------------------------------

func loadPublicKey(path string) any {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		fail("read pubkey %s: %v", path, err)
	}
	return parsePublicKey(path, pemBytes)
}

// parsePublicKey parses a PEM SubjectPublicKeyInfo read from path.
func parsePublicKey(path string, pemBytes []byte) any {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		fail("pubkey %s: no PEM block found", path)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		fail("parse public key %s: %v", path, err)
	}
	return pub
}

func newVerifier(algName string, pub any) (cose.Verifier, error) {
	switch algName {
	case "EdDSA":
		key, ok := pub.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("alg EdDSA requires an ed25519 public key, got %T", pub)
		}
		return strictEd25519Verifier{publicKey: key}, nil
	case "ES256", "ES384":
		// RFC 9053 §2.1 fixes the curve with the algorithm. go-cose checks
		// only that the key is ECDSA, so the curve is checked here.
		coseAlg, curve, code := cose.AlgorithmES256, elliptic.P256(), algES256
		if algName == "ES384" {
			coseAlg, curve, code = cose.AlgorithmES384, elliptic.P384(), algES384
		}
		key, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("alg %s requires an *ecdsa.PublicKey, got %T", algName, pub)
		}
		if key.Curve != curve {
			return nil, fmt.Errorf("alg %s (%d) requires a %s public key, got %s",
				algName, code, curve.Params().Name, key.Curve.Params().Name)
		}
		return newCoseVerifier(coseAlg, pub)
	default:
		return nil, fmt.Errorf("unknown alg %q (want EdDSA, ES256, or ES384)", algName)
	}
}

func newCoseVerifier(alg cose.Algorithm, pub any) (cose.Verifier, error) {
	verifier, err := cose.NewVerifier(alg, pub)
	if err != nil {
		return nil, fmt.Errorf("new verifier: %w", err)
	}
	return verifier, nil
}

func algNameFromCode(code int64) (string, error) {
	switch code {
	case algEdDSA, algEd25519:
		return "EdDSA", nil
	case algES256:
		return "ES256", nil
	case algES384:
		return "ES384", nil
	case algMLDSA65:
		return "ML-DSA-65", nil
	case algMLDSA87:
		return "ML-DSA-87", nil
	default:
		return "", fmt.Errorf("unsupported alg code point %d (want -8 EdDSA, -19 Ed25519, -7 ES256, -35 ES384, -49 ML-DSA-65, or -50 ML-DSA-87)", code)
	}
}

// rawProtectedMap decodes go-cose's RawProtected (a bstr wrapping the encoded
// protected map) into a generic CBOR map.
func rawProtectedMap(rawProtected cbor.RawMessage) map[any]any {
	if len(rawProtected) == 0 {
		return nil
	}
	var inner []byte
	if err := cbor.Unmarshal(rawProtected, &inner); err != nil {
		// Fallback: maybe it's already the bare map (older/edge encodings).
		return rawAnyMap(rawProtected)
	}
	return rawAnyMap(inner)
}

// maxReceiptOctets is the receipt encoding rule's octet limit, the same as the
// Python package's MAX_MESSAGE_BYTES.
const maxReceiptOctets = 10 * 1024 * 1024

// receiptDec decodes receipt items. The receipt encoding rule limits no array
// or map other than by the octet limit, so fxamacker's default caps of 131,072
// elements or pairs, which would refuse a receipt the rule accepts, are lifted
// to the largest values fxamacker allows.
var receiptDec = func() cbor.DecMode {
	dm, err := cbor.DecOptions{MaxArrayElements: 2147483647, MaxMapPairs: 2147483647}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}()

// receiptMap decodes a CBOR map in a receipt into map[any]any, or nil.
func receiptMap(raw []byte) map[any]any {
	var m map[any]any
	if len(raw) == 0 || receiptDec.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

// rawAnyMap decodes a CBOR map (not bstr-wrapped) into map[any]any.
func rawAnyMap(raw cbor.RawMessage) map[any]any {
	if len(raw) == 0 {
		return nil
	}
	var m map[any]any
	if err := cbor.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return m
}

// mapGet looks up a label that may have been decoded as int64/uint64/int.
func mapGet(m map[any]any, label int64) (any, bool) {
	if m == nil {
		return nil, false
	}
	for _, k := range []any{label, uint64(label), int(label)} {
		if v, ok := m[k]; ok {
			return v, true
		}
	}
	return nil, false
}

func stringAt(m map[any]any, label int64) (string, bool) {
	if v, ok := mapGet(m, label); ok {
		if s, ok := v.(string); ok {
			return s, true
		}
	}
	return "", false
}

func intAt(m map[any]any, label int64) (int64, bool) {
	v, ok := mapGet(m, label)
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int64:
		return n, true
	case uint64:
		// Above int64, a conversion would wrap (2^64-8 would read as -8,
		// EdDSA), so such a value is no integer label value here.
		if n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case int:
		return int64(n), true
	}
	return 0, false
}

func claimsMap(prot map[any]any) map[any]any {
	v, ok := mapGet(prot, hdrCWTClaims)
	if !ok {
		return nil
	}
	claims, ok := v.(map[any]any)
	if !ok {
		return nil
	}
	return claims
}

// checkClaimKeys refuses a header whose CWT claims map has a key that is not
// an integer or a text string (RFC 8392 §3). go-cose checks header labels but
// not these.
func checkClaimKeys(header map[any]any) error {
	for key := range claimsMap(header) {
		switch key.(type) {
		case int, int64, uint64, string, big.Int, *big.Int:
		default:
			return fmt.Errorf("a CWT claim key that is not an integer or a text string (%T)", key)
		}
	}
	return nil
}

// stringClaim reads a string CWT claim by integer label.
func stringClaim(claims map[any]any, label int64) string {
	if v, ok := mapGet(claims, label); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// stringKeyedClaims returns every string-keyed claim with a string value,
// verbatim. This is the profile-opaque escape hatch: a consumer can read any
// private/profile claim without this verifier interpreting it.
func stringKeyedClaims(claims map[any]any) map[string]string {
	out := map[string]string{}
	for k, v := range claims {
		ks, ok := k.(string)
		if !ok {
			continue
		}
		if vs, ok := v.(string); ok {
			out[ks] = vs
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
