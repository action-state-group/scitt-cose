// SPDX-License-Identifier: Apache-2.0

package main

// Strict Ed25519 verification, the same in the Python, Rust and Go verifiers
// here (vectors: ../tests/fixtures/ed25519/).
//
// crypto/ed25519 accepts a signature by a small-order public key, which anyone
// can make without a private key, and an identity R. Those, and non-canonical
// encodings of A or R, are refused before crypto/ed25519 checks the rest (its
// equation is cofactorless and it refuses S >= L). Ported from
// checkpointed-local-log's go/internal/ed25519strict.

import (
	"crypto/ed25519"
	"math/big"

	cose "github.com/veraison/go-cose"
)

var (
	ed25519Prime = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	// The y coordinates of the eight small-order points: 0 (order 4), 1 (the
	// identity), p - 1 (order 2) and the order-8 pair c and p - c.
	ed25519SmallOrderY = func() []*big.Int {
		c, _ := new(big.Int).SetString("05fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826", 16)
		return []*big.Int{
			big.NewInt(0), big.NewInt(1), new(big.Int).Sub(ed25519Prime, big.NewInt(1)),
			c, new(big.Int).Sub(ed25519Prime, c),
		}
	}()
)

// acceptablePoint reports whether a 32-byte point encoding has y < p and is
// not one of the small-order points.
func acceptablePoint(encoded []byte) bool {
	bigEndian := make([]byte, 32)
	for i := range bigEndian {
		bigEndian[31-i] = encoded[i]
	}
	bigEndian[0] &= 0x7f
	y := new(big.Int).SetBytes(bigEndian)
	if y.Cmp(ed25519Prime) >= 0 {
		return false
	}
	for _, small := range ed25519SmallOrderY {
		if y.Cmp(small) == 0 {
			return false
		}
	}
	return true
}

func verifyEd25519Strict(publicKey, message, signature []byte) bool {
	return len(publicKey) == ed25519.PublicKeySize && len(signature) == ed25519.SignatureSize &&
		acceptablePoint(publicKey) && acceptablePoint(signature[:32]) &&
		ed25519.Verify(publicKey, message, signature)
}

// strictEd25519Verifier is a go-cose EdDSA verifier that checks strictly.
type strictEd25519Verifier struct{ publicKey ed25519.PublicKey }

func (strictEd25519Verifier) Algorithm() cose.Algorithm { return cose.AlgorithmEdDSA }

func (v strictEd25519Verifier) Verify(content, signature []byte) error {
	if !verifyEd25519Strict(v.publicKey, content, signature) {
		return cose.ErrVerification
	}
	return nil
}
