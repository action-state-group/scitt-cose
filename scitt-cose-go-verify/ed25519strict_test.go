// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func readJSON(t *testing.T, path string, into any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatal(err)
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEd25519SharedVectors(t *testing.T) {
	var vectors struct {
		Cases []struct {
			Name      string `json:"name"`
			PublicKey string `json:"public_key_hex"`
			Message   string `json:"message_hex"`
			Signature string `json:"signature_hex"`
			Valid     bool   `json:"valid"`
		} `json:"ed25519_cases"`
	}
	readJSON(t, "../tests/fixtures/ed25519/ed25519-vectors.json", &vectors)
	if len(vectors.Cases) != 54 {
		t.Fatalf("got %d cases, want 54", len(vectors.Cases))
	}
	for _, c := range vectors.Cases {
		got := verifyEd25519Strict(unhex(t, c.PublicKey), unhex(t, c.Message), unhex(t, c.Signature))
		if got != c.Valid {
			t.Errorf("%s: verified=%v, want %v", c.Name, got, c.Valid)
		}
	}
}

func TestEd25519StatementEntry(t *testing.T) {
	var cases struct {
		HonestKey   string `json:"honest_key_pem"`
		IdentityKey string `json:"identity_key_pem"`
		Statements  []struct {
			Alg    string `json:"alg"`
			Honest string `json:"honest_hex"`
			Forged string `json:"forged_hex"`
		} `json:"statements"`
	}
	readJSON(t, "../tests/fixtures/ed25519/entry-cases.json", &cases)
	run := func(statementHex, keyPEM string) result {
		dir := t.TempDir()
		statement, key := filepath.Join(dir, "s.cose"), filepath.Join(dir, "k.pem")
		if err := os.WriteFile(statement, unhex(t, statementHex), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(key, []byte(keyPEM), 0o600); err != nil {
			t.Fatal(err)
		}
		return runBinary(t, "--statement", statement, "--pubkey", key, "--alg", "EdDSA")
	}
	// This verifier takes EdDSA (-8) only; -19 is not one of its algorithms.
	for _, s := range cases.Statements {
		if s.Alg != "EdDSA" {
			continue
		}
		if r := run(s.Honest, cases.HonestKey); !r.Valid {
			t.Errorf("honest statement: %+v", r)
		}
		if r := run(s.Forged, cases.IdentityKey); r.Valid {
			t.Errorf("forged statement verified: %+v", r)
		}
	}
}

func TestEd25519VerifierIsStrict(t *testing.T) {
	verifier, err := newVerifier("EdDSA", ed25519.PublicKey(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := verifier.(strictEd25519Verifier); !ok {
		t.Fatalf("EdDSA verifier is %T", verifier)
	}
}

func TestEd25519ReceiptEntry(t *testing.T) {
	var cases struct {
		HonestKey   string `json:"honest_key_pem"`
		IdentityKey string `json:"identity_key_pem"`
		Leaf        string `json:"leaf_entry_hex"`
		Honest      string `json:"receipt_honest_hex"`
		Forged      string `json:"receipt_forged_hex"`
	}
	readJSON(t, "../tests/fixtures/ed25519/entry-cases.json", &cases)
	run := func(receiptHex, keyPEM string) *receiptOut {
		dir := t.TempDir()
		receipt, key := filepath.Join(dir, "r.cose"), filepath.Join(dir, "k.pem")
		if err := os.WriteFile(receipt, unhex(t, receiptHex), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(key, []byte(keyPEM), 0o600); err != nil {
			t.Fatal(err)
		}
		return verifyReceipt(receipt, key, cases.Leaf)
	}
	if r := run(cases.Honest, cases.HonestKey); !r.Ok {
		t.Errorf("honest receipt: %+v", r)
	}
	if r := run(cases.Forged, cases.IdentityKey); r.Ok || r.FailedAt != "signature" {
		t.Errorf("forged receipt: %+v", r)
	}
}
