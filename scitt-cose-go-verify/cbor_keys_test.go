// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The cases the Python and Rust tests run (#102): only the sound ones verify.
func TestCborKeyCases(t *testing.T) {
	type c struct {
		Name  string `json:"name"`
		Valid bool   `json:"valid"`
		Hex   string `json:"hex"`
	}
	var cases struct {
		Key        string `json:"public_key_pem"`
		Leaf       string `json:"leaf_entry_hex"`
		Statements []c    `json:"statements"`
		Receipts   []c    `json:"receipts"`
	}
	readJSON(t, "../tests/fixtures/cbor-keys/cases.json", &cases)
	dir := t.TempDir()
	key := filepath.Join(dir, "k.pem")
	if err := os.WriteFile(key, []byte(cases.Key), 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(hex string) string {
		path := filepath.Join(dir, "m.cose")
		if err := os.WriteFile(path, unhex(t, hex), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, s := range cases.Statements {
		r := runBinary(t, "--statement", write(s.Hex), "--pubkey", key, "--alg", "EdDSA")
		if r.Valid != s.Valid {
			t.Errorf("statement %q: valid=%v, want %v (%s)", s.Name, r.Valid, s.Valid, r.Error)
		}
	}
	for _, s := range cases.Receipts {
		r := verifyReceipt(write(s.Hex), key, cases.Leaf)
		if r.Ok != s.Valid {
			t.Errorf("receipt %q: ok=%v, want %v (%+v)", s.Name, r.Ok, s.Valid, r)
		}
	}
}
