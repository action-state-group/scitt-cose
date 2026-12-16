// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// alg19Receipt writes a one-leaf receipt whose protected header carries alg
// and vds, and returns its path, its log key path and the leaf entry hex to
// verify it with. sign gets the signed bytes and returns the signature. vds 1
// is RFC 9162 with a one-leaf proof; vds 2 is CCF with an empty path.
func alg19Receipt(t *testing.T, alg, vds int, pub ed25519.PublicKey, sign func(msg []byte) []byte) (receiptPath, keyPath, leafHex string) {
	t.Helper()
	protBytes, err := cbor.Marshal(map[any]any{1: alg, 395: vds})
	if err != nil {
		t.Fatal(err)
	}
	var proof, root, leaf []byte
	switch vds {
	case 1:
		leaf = []byte{0xaa}
		root = leafHash(leaf)
		proof, _ = cbor.Marshal([]any{1, 0, []any{}})
	case 2:
		claim := sha256.Sum256([]byte("claim"))
		leaf = claim[:]
		ws := make([]byte, 32)
		ceHash := sha256.Sum256([]byte("ce"))
		in := append(append(append([]byte{}, ws...), ceHash[:]...), claim[:]...)
		r := sha256.Sum256(in)
		root = r[:]
		proof, _ = cbor.Marshal(map[any]any{1: []any{ws, "ce", claim[:]}})
	default:
		t.Fatalf("vds %d", vds)
	}
	receipt, err := cbor.Marshal(cbor.Tag{Number: 18, Content: []any{
		protBytes, map[any]any{396: map[any]any{-1: []any{proof}}}, nil, sign(sigStructure(protBytes, root)),
	}})
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	dir := t.TempDir()
	receiptPath, keyPath = filepath.Join(dir, "receipt.cose"), filepath.Join(dir, "log-key.pub")
	if err := os.WriteFile(receiptPath, receipt, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return receiptPath, keyPath, hex.EncodeToString(leaf)
}

// A receipt with alg -19 verifies beside one with -8 on both receipt paths
// (RFC 9162 and CCF), and a malformed signature is refused under both algs.
func TestAlg19ReceiptsBesideAlg8(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	good := func(msg []byte) []byte { return ed25519.Sign(priv, msg) }
	short := func([]byte) []byte { return make([]byte, 63) }
	wrong := func(msg []byte) []byte {
		sig := ed25519.Sign(priv, msg)
		sig[0] ^= 1
		return sig
	}
	for _, vds := range []int{1, 2} {
		for _, alg := range []int{-8, -19} {
			path, key, leaf := alg19Receipt(t, alg, vds, pub, good)
			if r := verifyReceipt(path, key, leaf); !r.Ok {
				t.Errorf("vds %d alg %d: valid receipt refused: %+v", vds, alg, r)
			}
			for name, sign := range map[string]func([]byte) []byte{"short": short, "wrong": wrong} {
				path, key, leaf := alg19Receipt(t, alg, vds, pub, sign)
				if r := verifyReceipt(path, key, leaf); r.Ok || r.FailedAt != failedAtSignature {
					t.Errorf("vds %d alg %d %s signature: %+v", vds, alg, name, r)
				}
			}
		}
	}
}

// A signature by the identity key is one anyone can forge, and Go's plain
// Verify accepts it; only the strict check refuses it, so this fails if -19
// skipped that check.
func TestAlg19RunsTheStrictCheck(t *testing.T) {
	identity := make(ed25519.PublicKey, 32)
	identity[0] = 1
	forged := make([]byte, 64)
	forged[0] = 1
	if !ed25519.Verify(identity, []byte("any message"), forged) {
		t.Fatal("premise: plain Verify must accept this forgery")
	}
	for _, vds := range []int{1, 2} {
		for _, alg := range []int{-8, -19} {
			path, key, leaf := alg19Receipt(t, alg, vds, identity, func([]byte) []byte { return forged })
			if r := verifyReceipt(path, key, leaf); r.Ok {
				t.Errorf("vds %d alg %d: small-order forgery accepted: %+v", vds, alg, r)
			}
		}
	}
}

// Only receipts take -19: the statement path keeps -8 (Producer Envelopes),
// so a -19 statement is refused under --alg EdDSA.
func TestAlg19StatementStaysRefused(t *testing.T) {
	var cases struct {
		HonestKey  string `json:"honest_key"`
		Statements []struct {
			Alg    string `json:"alg"`
			Honest string `json:"honest_hex"`
		} `json:"statements"`
	}
	readJSON(t, "../tests/fixtures/ed25519/entry-cases.json", &cases)
	seen := false
	for _, s := range cases.Statements {
		if s.Alg != "Ed25519" {
			continue
		}
		seen = true
		dir := t.TempDir()
		statement, key := filepath.Join(dir, "s.cose"), filepath.Join(dir, "k.pem")
		if err := os.WriteFile(statement, unhex(t, s.Honest), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(key, []byte(cases.HonestKey), 0o600); err != nil {
			t.Fatal(err)
		}
		if r := runBinary(t, "--statement", statement, "--pubkey", key, "--alg", "EdDSA"); r.Valid {
			t.Errorf("-19 statement verified under --alg EdDSA: %+v", r)
		}
	}
	if !seen {
		t.Fatal("no Ed25519 (-19) statement in entry-cases.json")
	}
}
