// SPDX-License-Identifier: Apache-2.0

//go:build !go1.27

package main

import (
	"fmt"
	"runtime"

	"github.com/veraison/go-cose"
)

// mldsaUnavailable reports that ML-DSA was not checked: this binary was built
// with a Go toolchain older than 1.27, which has no crypto/mldsa. The module
// keeps its Go 1.21 floor rather than take a post-quantum dependency, so the
// answer for a -49/-50 message is an explicit failure, never a pass. It is
// asked before the key is read.
func mldsaUnavailable(algName string) error {
	return fmt.Errorf("ML-DSA not checked: %s needs crypto/mldsa and this binary was built with %s (Go 1.27 or later is required)",
		algName, runtime.Version())
}

func newMLDSAVerifier(algName string, _ []byte) (cose.Verifier, error) {
	return nil, mldsaUnavailable(algName)
}
