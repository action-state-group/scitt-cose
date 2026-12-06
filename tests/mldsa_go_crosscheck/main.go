// SPDX-License-Identifier: Apache-2.0

// Command mldsacrosscheck verifies ML-DSA COSE_Sign1 messages produced by the
// Python package with Go's standard library (crypto/mldsa, Go 1.27 or later),
// independently of scitt_cose: it decodes the message itself, rebuilds the RFC
// 9052 Sig_structure, and checks the signature with the empty context.
//
// Usage: go run . <cases.json>
// cases.json: [{"name": ..., "alg": -49|-50, "pub_hex": ..., "cose_hex": ...}]
package main

import (
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

type testCase struct {
	Name    string `json:"name"`
	Alg     int64  `json:"alg"`
	PubHex  string `json:"pub_hex"`
	CoseHex string `json:"cose_hex"`
	// Reject marks a case that must be refused (a malformed message); the check
	// then passes only if it is.
	Reject bool `json:"reject"`
}

// head reads one CBOR item head at b[i:], returning its major type, argument
// and the index after the head. Only definite lengths are accepted.
func head(b []byte, i int) (major byte, arg uint64, next int, err error) {
	if i >= len(b) {
		return 0, 0, 0, errors.New("truncated")
	}
	major, info := b[i]>>5, b[i]&0x1f
	i++
	switch {
	case info < 24:
		return major, uint64(info), i, nil
	case info >= 24 && info <= 27:
		n := 1 << (info - 24)
		if i+n > len(b) {
			return 0, 0, 0, errors.New("truncated")
		}
		var v uint64
		for _, c := range b[i : i+n] {
			v = v<<8 | uint64(c)
		}
		return major, v, i + n, nil
	}
	return 0, 0, 0, errors.New("unsupported (indefinite or reserved) encoding")
}

// skip returns the index after the CBOR item at b[i:].
func skip(b []byte, i int) (int, error) {
	major, arg, i, err := head(b, i)
	if err != nil {
		return 0, err
	}
	switch major {
	case 0, 1, 7:
		return i, nil
	case 2, 3:
		if uint64(len(b)-i) < arg {
			return 0, errors.New("truncated")
		}
		return i + int(arg), nil
	case 4, 5:
		n := arg
		if major == 5 {
			n *= 2
		}
		for ; n > 0; n-- {
			if i, err = skip(b, i); err != nil {
				return 0, err
			}
		}
		return i, nil
	case 6:
		return skip(b, i)
	}
	return 0, errors.New("bad major type")
}

func bstr(b []byte, i int) (val []byte, next int, err error) {
	major, arg, i, err := head(b, i)
	if err != nil {
		return nil, 0, err
	}
	if major != 2 || uint64(len(b)-i) < arg {
		return nil, 0, errors.New("expected a byte string")
	}
	return b[i : i+int(arg)], i + int(arg), nil
}

func encBstr(v []byte) []byte {
	n := len(v)
	var h []byte
	switch {
	case n < 24:
		h = []byte{0x40 | byte(n)}
	case n < 256:
		h = []byte{0x58, byte(n)}
	case n < 65536:
		h = []byte{0x59, byte(n >> 8), byte(n)}
	default:
		h = []byte{0x5a, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
	return append(h, v...)
}

// protectedAlg returns the alg (label 1) of the protected header map.
func protectedAlg(p []byte) (int64, error) {
	major, n, i, err := head(p, 0)
	if err != nil || major != 5 {
		return 0, errors.New("protected header is not a map")
	}
	for ; n > 0; n-- {
		kmajor, key, j, err := head(p, i)
		if err != nil {
			return 0, err
		}
		if kmajor == 0 && key == 1 {
			vmajor, v, _, err := head(p, j)
			if err != nil || vmajor != 1 {
				return 0, errors.New("alg is not a negative integer")
			}
			return -1 - int64(v), nil
		}
		if i, err = skip(p, i); err != nil {
			return 0, err
		}
		if i, err = skip(p, i); err != nil {
			return 0, err
		}
	}
	return 0, errors.New("no alg in protected header")
}

func check(c testCase) error {
	msg, err := hex.DecodeString(c.CoseHex)
	if err != nil {
		return err
	}
	pubBytes, err := hex.DecodeString(c.PubHex)
	if err != nil {
		return err
	}
	var params mldsa.Parameters
	switch c.Alg {
	case -49:
		params = mldsa.MLDSA65()
	case -50:
		params = mldsa.MLDSA87()
	default:
		return fmt.Errorf("alg %d is not ML-DSA-65 or ML-DSA-87", c.Alg)
	}
	pk, err := mldsa.NewPublicKey(params, pubBytes)
	if err != nil {
		return err
	}

	// COSE_Sign1 = 18([protected bstr, unprotected map, payload bstr, signature bstr])
	major, tag, i, err := head(msg, 0)
	if err != nil || major != 6 || tag != 18 {
		return errors.New("not a COSE_Sign1 (tag 18)")
	}
	major, n, i, err := head(msg, i)
	if err != nil || major != 4 || n != 4 {
		return errors.New("COSE_Sign1 is not a 4-element array")
	}
	protected, i, err := bstr(msg, i)
	if err != nil {
		return err
	}
	if major, _, _, err := head(msg, i); err != nil || major != 5 {
		return errors.New("unprotected header is not a map")
	}
	if i, err = skip(msg, i); err != nil { // unprotected header
		return err
	}
	payload, i, err := bstr(msg, i)
	if err != nil {
		return err
	}
	sig, i, err := bstr(msg, i)
	if err != nil {
		return err
	}
	if i != len(msg) {
		return errors.New("trailing bytes")
	}
	if alg, err := protectedAlg(protected); err != nil || alg != c.Alg {
		return fmt.Errorf("protected alg is %d (%v), want %d", alg, err, c.Alg)
	}

	// Sig_structure = ["Signature1", protected, h'', payload] (RFC 9052 4.4)
	tbs := []byte{0x84, 0x6a}
	tbs = append(tbs, "Signature1"...)
	tbs = append(tbs, encBstr(protected)...)
	tbs = append(tbs, 0x40)
	tbs = append(tbs, encBstr(payload)...)

	if err := mldsa.Verify(pk, tbs, sig, nil); err != nil {
		return fmt.Errorf("signature does not verify: %w", err)
	}
	// Non-vacuity: a flipped bit must not verify.
	bad := append([]byte(nil), sig...)
	bad[len(bad)/2] ^= 1
	if mldsa.Verify(pk, tbs, bad, nil) == nil {
		return errors.New("a tampered signature verified")
	}
	return nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: mldsacrosscheck <cases.json>")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var cases []testCase
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) == 0 {
		fmt.Fprintln(os.Stderr, "no cases:", err)
		os.Exit(2)
	}
	failed := false
	for _, c := range cases {
		err := check(c)
		switch {
		case c.Reject && err != nil:
			fmt.Printf("OK %s (rejected: %v)\n", c.Name, err)
		case c.Reject:
			fmt.Printf("FAIL %s: malformed message was accepted\n", c.Name)
			failed = true
		case err != nil:
			fmt.Printf("FAIL %s: %v\n", c.Name, err)
			failed = true
		default:
			fmt.Printf("OK %s\n", c.Name)
		}
	}
	if failed {
		os.Exit(1)
	}
}
