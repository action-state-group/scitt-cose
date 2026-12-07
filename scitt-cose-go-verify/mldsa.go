// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

// ML-DSA (RFC 9964): COSE code points and key facts. The signature check
// itself is in mldsa_go127.go (Go 1.27 or later, standard library
// crypto/mldsa); mldsa_old.go answers "not checked" on an older toolchain.
const (
	algMLDSA65 = -49
	algMLDSA87 = -50
)

// COSE_Key labels and values (RFC 9052 section 7.1, RFC 9964 section 3).
const (
	keyKty      = 1
	keyAlg      = 3
	keyOps      = 4
	akpPub      = -1
	akpPriv     = -2
	ktyAKP      = 7
	keyOpVerify = 2
)

// mldsaParams holds the sizes RFC 9964 fixes per parameter set.
var mldsaParams = map[string]struct {
	code    int64
	pubLen  int
	sigLen  int
	spkiOID string
}{
	"ML-DSA-65": {algMLDSA65, 1952, 3309, "2.16.840.1.101.3.4.3.18"},
	"ML-DSA-87": {algMLDSA87, 2592, 4627, "2.16.840.1.101.3.4.3.19"},
}

func isMLDSA(algName string) bool {
	_, ok := mldsaParams[algName]
	return ok
}

// keyFile names a public key file that is neither read nor parsed yet: the
// algorithm decides how it is read (an ML-DSA SPKI cannot go through x509
// before Go 1.27), and the algorithm of a receipt is only known after its
// header is read. An ML-DSA message on a build that cannot check it is
// answered "not checked" before the file is opened. data, when set, stands in
// for the file's contents.
type keyFile struct {
	path string
	data []byte
	akp  bool // an AKP COSE_Key (CBOR), not a PEM SubjectPublicKeyInfo
}

// readKeyFile names exactly one of a PEM key file and an AKP COSE_Key file.
func readKeyFile(pemPath, akpPath string) keyFile {
	if akpPath != "" {
		return keyFile{path: akpPath, akp: true}
	}
	return keyFile{path: pemPath}
}

// contents returns the key file's bytes.
func (k keyFile) contents() ([]byte, error) {
	if k.data != nil {
		return k.data, nil
	}
	data, err := os.ReadFile(k.path)
	if err != nil {
		return nil, fmt.Errorf("read pubkey %s: %v", k.path, err)
	}
	return data, nil
}

// classicalKey parses a PEM key for EdDSA, ES256 or ES384 and refuses an AKP
// key, which is only valid for ML-DSA.
func (k keyFile) classicalKey() any {
	if k.akp {
		fail("an AKP COSE_Key (%s) is only valid with --alg ML-DSA-65 or ML-DSA-87", k.path)
	}
	data, err := k.contents()
	if err != nil {
		fail("%v", err)
	}
	return parsePublicKey(k.path, data)
}

// newKeyVerifier builds the verifier for algName and key: the existing
// EdDSA/ES256/ES384 path, or ML-DSA.
func newKeyVerifier(algName string, k keyFile) (cose.Verifier, error) {
	if isMLDSA(algName) {
		if err := mldsaUnavailable(algName); err != nil {
			return nil, err
		}
		raw, err := k.mldsaPublicBytes(algName)
		if err != nil {
			return nil, err
		}
		return newMLDSAVerifier(algName, raw)
	}
	return newVerifier(algName, k.classicalKey())
}

// mldsaPublicBytes returns the raw ML-DSA public key from a PEM SPKI (RFC
// 9881: the algorithm OID names the parameter set, parameters absent) or an
// AKP COSE_Key, refusing a key of another parameter set.
func (k keyFile) mldsaPublicBytes(algName string) ([]byte, error) {
	p := mldsaParams[algName]
	data, err := k.contents()
	if err != nil {
		return nil, err
	}
	if k.akp {
		return akpPublicBytes(data, algName)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("pubkey %s: no PEM block found", k.path)
	}
	raw, oid, err := parseSPKI(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pubkey %s: %v", k.path, err)
	}
	if oid != p.spkiOID {
		return nil, fmt.Errorf("alg is %s (%d) but the public key algorithm is %s", algName, p.code, oid)
	}
	if len(raw) != p.pubLen {
		return nil, fmt.Errorf("alg is %s (%d) but the public key is %d bytes, not %d", algName, p.code, len(raw), p.pubLen)
	}
	return raw, nil
}

// akpPublicBytes applies the RFC 9964 section 3 checks to an AKP public
// COSE_Key for algName: kty AKP, a required alg label equal to the message
// algorithm, key_ops (if present) allowing verify, no private member, and a
// public key of the parameter set's length.
func akpPublicBytes(data []byte, algName string) ([]byte, error) {
	p := mldsaParams[algName]
	var m map[any]any
	// A repeated label is ambiguous (key_ops twice, say), so it is refused.
	if err := akpDec.Unmarshal(data, &m); err != nil || m == nil {
		return nil, fmt.Errorf("AKP COSE_Key is not a CBOR map: %v", err)
	}
	if kty, ok := intAt(m, keyKty); !ok || kty != ktyAKP {
		return nil, fmt.Errorf("COSE_Key kty is not AKP (7)")
	}
	alg, ok := intAt(m, keyAlg)
	if _, present := mapGet(m, keyAlg); !present {
		return nil, fmt.Errorf("AKP key has no alg label (3)")
	}
	if !ok {
		return nil, fmt.Errorf("AKP key alg label (3) must be an integer")
	}
	if alg != p.code {
		return nil, fmt.Errorf("alg is %s (%d) but the AKP key alg label is %d", algName, p.code, alg)
	}
	if opsAny, present := mapGet(m, keyOps); present {
		ops, isArray := opsAny.([]any)
		if !isArray {
			return nil, fmt.Errorf("AKP key key_ops (label 4) must be an array")
		}
		allowed := false
		for _, o := range ops {
			// RFC 9052 section 7.1: every operation is an integer or a text string.
			switch n := o.(type) {
			case int64:
				allowed = allowed || n == keyOpVerify
			case uint64:
				allowed = allowed || n == keyOpVerify
			case string:
			default:
				return nil, fmt.Errorf("AKP key key_ops (label 4) must hold integers or text strings")
			}
		}
		if !allowed {
			return nil, fmt.Errorf("AKP key key_ops does not allow verify (2)")
		}
	}
	if _, present := mapGet(m, akpPriv); present {
		return nil, fmt.Errorf("a public AKP key must not carry the private member (label -2)")
	}
	pubAny, _ := mapGet(m, akpPub)
	raw, ok := pubAny.([]byte)
	if !ok {
		return nil, fmt.Errorf("AKP key has no public key bytes (label -1)")
	}
	if len(raw) != p.pubLen {
		return nil, fmt.Errorf("alg is %s (%d) but the AKP pub is %d bytes, not %d", algName, p.code, len(raw), p.pubLen)
	}
	return raw, nil
}

// akpDec decodes an AKP COSE_Key and refuses a repeated map label.
var akpDec = func() cbor.DecMode {
	dm, err := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}()

// parseSPKI reads a DER SubjectPublicKeyInfo with no algorithm parameters
// and returns its public key bytes and algorithm OID.
func parseSPKI(der []byte) (key []byte, oid string, err error) {
	var spki struct {
		Algorithm struct {
			OID    asn1.ObjectIdentifier
			Params asn1.RawValue `asn1:"optional"`
		}
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil {
		return nil, "", fmt.Errorf("could not parse SubjectPublicKeyInfo: %v", err)
	}
	if len(rest) != 0 {
		return nil, "", fmt.Errorf("trailing bytes after SubjectPublicKeyInfo")
	}
	// Unmarshal ignores a SEQUENCE element the struct has no field for; the
	// re-encoding of what was read must be the input, so nothing extra rode along.
	if again, err := asn1.Marshal(spki); err != nil || !bytes.Equal(again, der) {
		return nil, "", fmt.Errorf("SubjectPublicKeyInfo has unexpected content")
	}
	if len(spki.Algorithm.Params.FullBytes) != 0 {
		return nil, "", fmt.Errorf("ML-DSA SubjectPublicKeyInfo must not carry algorithm parameters")
	}
	if spki.PublicKey.BitLength%8 != 0 {
		return nil, "", fmt.Errorf("public key is not a whole number of bytes")
	}
	return spki.PublicKey.Bytes, spki.Algorithm.OID.String(), nil
}

// mldsaVerifier is a cose.Verifier for ML-DSA: pure ML-DSA with the empty
// context over the Sig_structure, which go-cose passes in as the content.
type mldsaVerifier struct {
	name   string
	verify func(content, signature []byte) error
}

func (v mldsaVerifier) Algorithm() cose.Algorithm {
	return cose.Algorithm(mldsaParams[v.name].code)
}

func (v mldsaVerifier) Verify(content, signature []byte) error {
	if want := mldsaParams[v.name].sigLen; len(signature) != want {
		return fmt.Errorf("%s COSE signature must be %d bytes, got %d", v.name, want, len(signature))
	}
	return v.verify(content, signature)
}
