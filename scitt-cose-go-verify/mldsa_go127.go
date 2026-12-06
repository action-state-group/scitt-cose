// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package main

import (
	"crypto/mldsa"
	"fmt"

	"github.com/veraison/go-cose"
)

// mldsaUnavailable probes crypto/mldsa: it is unavailable when the binary uses
// the FIPS 140-3 Go Cryptographic Module v1.0.0, and every call then returns
// an error, which must not read as a bad key or a bad signature. It is asked
// before the key is read.
func mldsaUnavailable(algName string) error {
	if _, err := mldsa.GenerateKey(mldsa.MLDSA65()); err != nil {
		return fmt.Errorf("ML-DSA not checked: %s needs crypto/mldsa, which is unavailable in this build: %v", algName, err)
	}
	return nil
}

// newMLDSAVerifier checks ML-DSA signatures with the standard library's
// crypto/mldsa (Go 1.27 or later), pure ML-DSA with the empty context. The
// module's go directive stays at 1.21: this file is built only by a Go 1.27
// or later toolchain, and mldsa_old.go answers "not checked" otherwise.
func newMLDSAVerifier(algName string, raw []byte) (cose.Verifier, error) {
	params := mldsa.MLDSA65()
	if algName == "ML-DSA-87" {
		params = mldsa.MLDSA87()
	}
	pub, err := mldsa.NewPublicKey(params, raw)
	if err != nil {
		return nil, fmt.Errorf("could not load %s public key: %v", algName, err)
	}
	return mldsaVerifier{algName, func(content, signature []byte) error {
		return mldsa.Verify(pub, content, signature, &mldsa.Options{})
	}}, nil
}
