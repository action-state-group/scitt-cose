// SPDX-License-Identifier: Apache-2.0

// ML-DSA-65 (-49) and ML-DSA-87 (-50): the signature layer against the CLL -03
// generic vectors, and both CLI entries (--statement and --receipt) against
// fixtures signed by the Python package
// (scripts/generate_mldsa_receipt_fixtures.py, pinned in
// tests/fixtures/mldsa/SHA256SUMS). On a Go toolchain older than 1.27 there
// is no crypto/mldsa and the verifier must say "ML-DSA not checked", never
// pass; the tests expect whichever outcome the build can give, so both are
// exercised across toolchains.
package main

import (
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

func mldsaDir() string { return filepath.Join("..", "tests", "fixtures", "mldsa") }

// mldsaChecked reports whether this build can verify ML-DSA.
func mldsaChecked() bool { return mldsaUnavailable("ML-DSA-65") == nil }

type mldsaSet struct {
	n                       string
	receipt, pem, akp, stmt string
	receiptBytes, akpBytes  []byte
	leafHex                 string
}

func loadMLDSASet(t *testing.T, n string) mldsaSet {
	t.Helper()
	var manifest struct {
		Entries   []string `json:"entries_hex"`
		LeafIndex int      `json:"leaf_index"`
	}
	raw, err := os.ReadFile(filepath.Join(mldsaDir(), "receipt_fixtures.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	s := mldsaSet{
		n:       n,
		receipt: filepath.Join(mldsaDir(), "receipt_ml_dsa_"+n+".cbor"),
		pem:     filepath.Join(mldsaDir(), "key_ml_dsa_"+n+".pem"),
		akp:     filepath.Join(mldsaDir(), "key_ml_dsa_"+n+".akp.cbor"),
		stmt:    filepath.Join(mldsaDir(), "statement_ml_dsa_"+n+".cbor"),
		leafHex: manifest.Entries[manifest.LeafIndex],
	}
	if s.receiptBytes, err = os.ReadFile(s.receipt); err != nil {
		t.Fatal(err)
	}
	if s.akpBytes, err = os.ReadFile(s.akp); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s mldsaSet) algName() string { return "ML-DSA-" + s.n }

func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// akpEdited returns the set's AKP key with edit applied to its map.
func akpEdited(t *testing.T, s mldsaSet, edit func(m map[int64]any)) []byte {
	t.Helper()
	m := map[int64]any{}
	if err := cbor.Unmarshal(s.akpBytes, &m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	out, err := cbor.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func notChecked(msg string) bool { return strings.Contains(msg, "ML-DSA not checked") }

// receiptRun verifies the set's receipt (or `receipt` bytes) with the key flag.
func receiptRun(t *testing.T, s mldsaSet, receipt []byte, keyFlag, keyPath string) result {
	t.Helper()
	rp := s.receipt
	if receipt != nil {
		rp = writeTemp(t, "receipt.cbor", receipt)
	}
	return runBinary(t, "--receipt", rp, keyFlag, keyPath, "--leaf-entry-hex", s.leafHex)
}

func TestMLDSAReceiptsVerifyOrSayNotChecked(t *testing.T) {
	for _, n := range []string{"65", "87"} {
		s := loadMLDSASet(t, n)
		for _, k := range []struct{ flag, path string }{{"--log-pubkey", s.pem}, {"--log-akp-key", s.akp}} {
			r := receiptRun(t, s, nil, k.flag, k.path)
			if r.Receipt == nil {
				t.Fatalf("ML-DSA-%s %s: no receipt result: %+v", n, k.flag, r)
			}
			if mldsaChecked() {
				if !r.Valid || !r.Receipt.Ok {
					t.Errorf("ML-DSA-%s %s: want verified, got %+v", n, k.flag, r.Receipt)
				}
				continue
			}
			if r.Valid || r.Receipt.Ok || !notChecked(r.Receipt.Error) {
				t.Errorf("ML-DSA-%s %s: want \"ML-DSA not checked\" and not ok, got valid=%v %+v", n, k.flag, r.Valid, r.Receipt)
			}
		}
	}
}

func TestMLDSAReceiptRefusals(t *testing.T) {
	if !mldsaChecked() {
		t.Skip("crypto/mldsa unavailable in this build: covered by TestMLDSAReceiptsVerifyOrSayNotChecked")
	}
	a, b := loadMLDSASet(t, "65"), loadMLDSASet(t, "87")
	refuse := func(what string, r result) {
		t.Helper()
		if r.Valid || r.Receipt == nil || r.Receipt.Ok || r.Receipt.FailedAt != failedAtSignature || r.Receipt.Error == "" {
			t.Errorf("%s: want a signature failure, got valid=%v %+v", what, r.Valid, r.Receipt)
		}
		if notChecked(r.Receipt.Error) {
			t.Errorf("%s: a refusal must not read as not checked: %s", what, r.Receipt.Error)
		}
	}
	for _, s := range []mldsaSet{a, b} {
		other := b
		if s.n == "87" {
			other = a
		}
		// A byte of the signature (the last item) changed.
		bad := append([]byte(nil), s.receiptBytes...)
		bad[len(bad)-100] ^= 1
		refuse("tampered, PEM "+s.n, receiptRun(t, s, bad, "--log-pubkey", s.pem))
		refuse("tampered, AKP "+s.n, receiptRun(t, s, bad, "--log-akp-key", s.akp))
		// The other parameter set's key.
		refuse("other set PEM "+s.n, receiptRun(t, s, nil, "--log-pubkey", other.pem))
		refuse("other set AKP "+s.n, receiptRun(t, s, nil, "--log-akp-key", other.akp))
		// A key of the same parameter set that did not sign it: the CLL -03 key.
		for _, c := range cll03Cases(t) {
			if c.ID == "ml-dsa-"+s.n+"-cp1" {
				refuse("same set, other key "+s.n, receiptRun(t, s, nil, "--log-akp-key",
					writeTemp(t, "k.cbor", mustHex(t, c.CoseKey))))
			}
		}
		// An AKP key whose labels do not fit.
		otherAlg := int64(-50)
		if s.n == "87" {
			otherAlg = -49
		}
		for what, key := range map[string][]byte{
			"alg label of the other set": akpEdited(t, s, func(m map[int64]any) { m[3] = otherAlg }),
			"no alg label":               akpEdited(t, s, func(m map[int64]any) { delete(m, 3) }),
			"key_ops without verify":     akpEdited(t, s, func(m map[int64]any) { m[4] = []int64{1} }),
			"private member":             akpEdited(t, s, func(m map[int64]any) { m[-2] = make([]byte, 32) }),
			"kty OKP":                    akpEdited(t, s, func(m map[int64]any) { m[1] = int64(1) }),
			"truncated pub":              akpEdited(t, s, func(m map[int64]any) { m[-1] = make([]byte, 32) }),
		} {
			refuse(what+" "+s.n, receiptRun(t, s, nil, "--log-akp-key", writeTemp(t, "k.cbor", key)))
		}
		// key_ops that allows verify is accepted.
		ok := akpEdited(t, s, func(m map[int64]any) { m[4] = []int64{2} })
		if r := receiptRun(t, s, nil, "--log-akp-key", writeTemp(t, "k.cbor", ok)); !r.Valid {
			t.Errorf("key_ops with verify refused: %+v", r.Receipt)
		}
	}
}

func TestMLDSAStatementsVerifyOrSayNotChecked(t *testing.T) {
	for _, n := range []string{"65", "87"} {
		s := loadMLDSASet(t, n)
		for _, k := range []struct{ flag, path string }{{"--pubkey", s.pem}, {"--akp-key", s.akp}} {
			r := runBinary(t, "--statement", s.stmt, k.flag, k.path, "--alg", s.algName())
			if mldsaChecked() {
				if !r.Valid || r.Iss != "https://issuer.example" || r.Sub != "fixture-subject" {
					t.Errorf("%s %s: want verified with claims, got %+v", s.algName(), k.flag, r)
				}
				continue
			}
			if r.Valid || !notChecked(r.Error) || r.Iss != "" {
				t.Errorf("%s %s: want \"ML-DSA not checked\" with no claims, got %+v", s.algName(), k.flag, r)
			}
		}
	}
}

func TestMLDSAStatementRefusals(t *testing.T) {
	if !mldsaChecked() {
		t.Skip("crypto/mldsa unavailable in this build")
	}
	a, b := loadMLDSASet(t, "65"), loadMLDSASet(t, "87")
	for _, s := range []mldsaSet{a, b} {
		other := b
		if s.n == "87" {
			other = a
		}
		data, err := os.ReadFile(s.stmt)
		if err != nil {
			t.Fatal(err)
		}
		bad := append([]byte(nil), data...)
		bad[len(bad)-10] ^= 1
		cases := map[string][]string{
			"tampered":          {"--statement", writeTemp(t, "s.cbor", bad), "--pubkey", s.pem, "--alg", s.algName()},
			"other set key":     {"--statement", s.stmt, "--pubkey", other.pem, "--alg", s.algName()},
			"other set AKP":     {"--statement", s.stmt, "--akp-key", other.akp, "--alg", s.algName()},
			"wrong --alg":       {"--statement", s.stmt, "--pubkey", s.pem, "--alg", other.algName()},
			"ed25519 --alg":     {"--statement", s.stmt, "--pubkey", s.pem, "--alg", "EdDSA"},
			"AKP with EdDSA":    {"--statement", s.stmt, "--akp-key", s.akp, "--alg", "EdDSA"},
			"akp and pem given": {"--statement", s.stmt, "--akp-key", s.akp, "--pubkey", s.pem, "--alg", s.algName()},
		}
		for what, args := range cases {
			r := runBinary(t, args...)
			if r.Valid || r.Error == "" || r.Iss != "" || notChecked(r.Error) {
				t.Errorf("%s %s: want a refusal with no claims, got %+v", s.algName(), what, r)
			}
		}
	}
}

// --- CLL -03 generic vectors: the signature layer -----------------------------

type cll03Case struct {
	ID      string          `json:"id"`
	Alg     int64           `json:"alg"`
	Expect  string          `json:"expect"`
	CoseHex string          `json:"cose_hex"`
	CoseKey string          `json:"cose_key"`
	Key     json.RawMessage `json:"key"`
}

func cll03Cases(t *testing.T) []cll03Case {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(mldsaDir(), "cll03_signature_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []cll03Case `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v.Cases
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMLDSACLL03GenericVectors(t *testing.T) {
	if !mldsaChecked() {
		t.Skip("crypto/mldsa unavailable in this build")
	}
	decided := 0
	for _, c := range cll03Cases(t) {
		// Generic COSE outcomes only; the kid and algorithm-set cases belong
		// to the CLL profile, and -19/-8 are not this path.
		if (c.Alg != -49 && c.Alg != -50) ||
			(c.Expect != "valid" && c.Expect != "alg-key-mismatch" &&
				c.Expect != "signature-length" && c.Expect != "signature-invalid") {
			continue
		}
		algName := map[int64]string{-49: "ML-DSA-65", -50: "ML-DSA-87"}[c.Alg]
		keyBytes := []byte(nil)
		if c.CoseKey != "" {
			keyBytes = mustHex(t, c.CoseKey)
		} else {
			// An OKP key, rebuilt as the Python test does.
			var k struct {
				Kty int64  `json:"kty"`
				Crv int64  `json:"crv"`
				Pub string `json:"pub"`
			}
			if err := json.Unmarshal(c.Key, &k); err != nil {
				t.Fatal(err)
			}
			keyBytes, _ = cbor.Marshal(map[int64]any{1: k.Kty, -1: k.Crv, -2: mustHex(t, k.Pub)})
		}
		verified := false
		if verifier, err := newKeyVerifier(algName, keyFile{path: c.ID, data: keyBytes, akp: true}); err == nil {
			var msg cose.Sign1Message
			if err := msg.UnmarshalCBOR(mustHex(t, c.CoseHex)); err == nil {
				verified = msg.Verify(nil, verifier) == nil
			}
		}
		if verified != (c.Expect == "valid") {
			t.Errorf("%s: expected %s, verified=%v", c.ID, c.Expect, verified)
		}
		decided++
	}
	if decided < 12 {
		t.Errorf("only %d ML-DSA cases were decided", decided)
	}
}

func TestMLDSANotCheckedBeforeKeyIsRead(t *testing.T) {
	if mldsaChecked() {
		t.Skip("only meaningful where crypto/mldsa is unavailable")
	}
	// A key file that is not a key at all: the answer is still "not checked".
	s := loadMLDSASet(t, "65")
	junk := writeTemp(t, "junk.pem", []byte("not a key"))
	r := receiptRun(t, s, nil, "--log-pubkey", junk)
	if r.Receipt == nil || r.Receipt.Ok || !notChecked(r.Receipt.Error) {
		t.Errorf("want \"ML-DSA not checked\" before the key is read, got %+v", r.Receipt)
	}
}

// TestMLDSABuildBranchIsTheExpectedOne pins which branch a build takes, so a
// build that can never verify cannot pass the positive tests by falling into
// "not checked": CI sets SCITT_MLDSA_GO to "verify" (Go 1.27+) or "not-checked"
// (Go 1.21).
func TestMLDSABuildBranchIsTheExpectedOne(t *testing.T) {
	switch want := os.Getenv("SCITT_MLDSA_GO"); want {
	case "":
		t.Skip("SCITT_MLDSA_GO not set")
	case "verify":
		if !mldsaChecked() {
			t.Fatalf("expected a build that verifies ML-DSA: %v", mldsaUnavailable("ML-DSA-65"))
		}
	case "not-checked":
		if mldsaChecked() {
			t.Fatal("expected a build that reports ML-DSA not checked")
		}
	default:
		t.Fatalf("SCITT_MLDSA_GO=%q: want verify or not-checked", want)
	}
}

// A missing key file is answered "not checked" on a build that cannot check
// ML-DSA, and is a read error on one that can; neither opens it first.
func TestMLDSAMissingKeyFile(t *testing.T) {
	s := loadMLDSASet(t, "65")
	missing := filepath.Join(t.TempDir(), "absent.pem")
	r := receiptRun(t, s, nil, "--log-pubkey", missing)
	if r.Receipt == nil || r.Receipt.Ok {
		t.Fatalf("receipt must not verify: %+v", r)
	}
	st := runBinary(t, "--statement", s.stmt, "--pubkey", missing, "--alg", "ML-DSA-65")
	if st.Valid {
		t.Fatalf("statement must not verify: %+v", st)
	}
	if !mldsaChecked() && (!notChecked(r.Receipt.Error) || !notChecked(st.Error)) {
		t.Errorf("want \"ML-DSA not checked\" without opening the key: %q / %q", r.Receipt.Error, st.Error)
	}
}

func TestAKPKeyOpsAndLabelsAreStrict(t *testing.T) {
	s := loadMLDSASet(t, "65")
	pub := akpPubOf(t, s)
	// {1: 7, 3: -49, 4: [1], 4: [2], -1: pub}: key_ops twice.
	dup := append([]byte{0xa5, 0x01, 0x07, 0x03, 0x38, 0x30, 0x04, 0x81, 0x01, 0x04, 0x81, 0x02, 0x20}, cborBstr(pub)...)
	// key_ops [2, false]: a verify entry beside a value of no legal type.
	mixed, _ := cbor.Marshal(map[int64]any{1: 7, 3: -49, 4: []any{2, false}, -1: pub})
	for what, data := range map[string][]byte{"repeated key_ops": dup, "key_ops [2, false]": mixed} {
		if _, err := akpPublicBytes(data, "ML-DSA-65"); err == nil {
			t.Errorf("%s: want a refusal", what)
		}
	}
	ok, _ := cbor.Marshal(map[int64]any{1: 7, 3: -49, 4: []any{"sign", 2}, -1: pub})
	if _, err := akpPublicBytes(ok, "ML-DSA-65"); err != nil {
		t.Errorf("integers and text in key_ops are legal: %v", err)
	}
}

func akpPubOf(t *testing.T, s mldsaSet) []byte {
	t.Helper()
	m := map[int64]any{}
	if err := cbor.Unmarshal(s.akpBytes, &m); err != nil {
		t.Fatal(err)
	}
	return m[-1].([]byte)
}

func cborBstr(b []byte) []byte {
	out, _ := cbor.Marshal(b)
	return out
}

func TestSPKIWithExtraContentIsRefused(t *testing.T) {
	s := loadMLDSASet(t, "65")
	raw, err := os.ReadFile(s.pem)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if _, _, err := parseSPKI(block.Bytes); err != nil {
		t.Fatalf("the fixture SPKI must parse: %v", err)
	}
	// An extra INTEGER inside the outer SEQUENCE, after the BIT STRING.
	var spki asn1.RawValue
	if _, err := asn1.Unmarshal(block.Bytes, &spki); err != nil {
		t.Fatal(err)
	}
	extended, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: append(append([]byte{}, spki.Bytes...), 0x02, 0x01, 0x05),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := parseSPKI(extended); err == nil {
		t.Error("an SPKI with an extra element must be refused")
	}
}
