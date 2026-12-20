// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"unicode/utf8"
)

// The Signed Statement encoding check.
//
// It refuses what the Python package refuses in the octets of a statement
// (scitt_cose/cose_sign1.py, strict_decode with cbor2 6), in the COSE_Sign1 and
// again inside its protected bstr: more or less than one item, any tag but the
// outer 18, an indefinite length, an integer, length or float that is not in
// its shortest form, and two keys of one map that are equal in Python (1 equals
// 1.0, true and simple(1), though 1.0 and simple(1) differ). The payload stays opaque. It is not the
// receipt encoding rule (encoding.go): floats, simple values, undefined and
// other key types stay accepted, and map order is not checked.

// maxStatementDepth is the most arrays and maps one inside another, counted
// from the message and from the protected header item alone: the outer tag does
// not count, the outer array and a header map do, so a protected header value
// nests 31 levels and an unprotected one 30. It is the COSE library's own limit
// (fxamacker/cbor MaxNestedLevels), stated so that Python refuses the same
// statements. Python's MAX_STATEMENT_DEPTH is the same number.
const maxStatementDepth = 32

// maxStatementCount is the most elements an array, or pairs a map, may hold in a
// Signed Statement, in the message and in the protected header alike. It is the
// COSE library's own cap (fxamacker/cbor MaxArrayElements and MaxMapPairs
// defaults), stated so that Python refuses the same statements: Python's
// MAX_STATEMENT_COUNT is the same number. TestStatementCountIsTheLibrarysCap
// fails if the library's cap moves.
const maxStatementCount = 131072

// checkStatementEncoding checks a tagged COSE_Sign1 before the COSE library
// decodes it. A message without the d2 84 prefix is left to the library, which
// refuses it.
func checkStatementEncoding(data []byte) error {
	if len(data) < 2 || data[0] != 0xd2 || data[1] != 0x84 {
		return nil
	}
	// The item after the one-octet tag 18.
	if err := statementOctets(data[1:]); err != nil {
		return fmt.Errorf("message encoding: %w", err)
	}
	// The walk passed, so the first element, at data[2], is whole.
	major, _, length, pos, err := encodingHead(data, 2)
	if err != nil {
		return err
	}
	if major != 2 {
		return errors.New("the protected header is not a byte string")
	}
	protected := data[pos : pos+int(length)]
	if len(protected) == 0 {
		return nil
	}
	if err := statementOctets(protected); err != nil {
		return fmt.Errorf("protected header encoding: %w", err)
	}
	return nil
}

// statementOctets checks that octets is exactly one item.
func statementOctets(octets []byte) error {
	end, err := statementItem(octets, 0, 0)
	if err == nil && end != len(octets) {
		err = errors.New("trailing octets after the CBOR item")
	}
	return err
}

// statementItem checks the item at pos, which sits inside depth arrays and
// maps, and returns the position after it.
func statementItem(octets []byte, pos, depth int) (int, error) {
	major, info, argument, pos, err := encodingHead(octets, pos)
	if err != nil {
		return 0, err
	}
	if (major == 4 || major == 5) && argument > maxStatementCount {
		return 0, errors.New("more elements than the COSE library reads")
	}
	if (major == 4 || major == 5) && depth >= maxStatementDepth {
		return 0, fmt.Errorf("an item nested more than %d levels deep", maxStatementDepth)
	}
	switch major {
	case 0, 1:
		if argument >= 1<<63 {
			return 0, errors.New("an integer outside 64 signed bits")
		}
		return pos, nil
	case 2, 3:
		if argument > uint64(len(octets)-pos) {
			return 0, errTruncated
		}
		end := pos + int(argument)
		if major == 3 && !utf8.Valid(octets[pos:end]) {
			return 0, errors.New("a text string that is not valid UTF-8")
		}
		return end, nil
	case 4:
		for i := uint64(0); i < argument; i++ {
			if pos, err = statementItem(octets, pos, depth+1); err != nil {
				return 0, err
			}
		}
		return pos, nil
	case 5:
		keys := make(map[string]keyKind)
		for i := uint64(0); i < argument; i++ {
			start := pos
			if pos, err = statementItem(octets, pos, depth+1); err != nil {
				return 0, err
			}
			if key, kind := pythonKey(octets[start:pos]); kind != 0 {
				// A float and a simple value are the only unequal pair
				// sharing a name.
				for seen := keyKind(1); seen <= simpleKey; seen <<= 1 {
					unequal := seen|kind == floatKey|simpleKey
					if keys[key]&seen != 0 && !unequal {
						return 0, errors.New("a repeated map key")
					}
				}
				keys[key] |= kind
			}
			if pos, err = statementItem(octets, pos, depth+1); err != nil {
				return 0, err
			}
		}
		return pos, nil
	case 6:
		return 0, errors.New("a CBOR tag")
	default:
		switch {
		case info == 24 && argument < 32:
			return 0, errors.New("a two-byte simple value below 32")
		case info == 26 || info == 27:
			if !shortestFloat(info, argument) {
				return 0, errors.New("a float longer than its shortest form")
			}
		}
		return pos, nil
	}
}

// shortestFloat reports whether a 4- or 8-octet float has no shorter form with
// the same value. NaN and the infinities always have a 2-octet form.
func shortestFloat(info byte, bits uint64) bool {
	var f float64
	if info == 26 {
		f = float64(math.Float32frombits(uint32(bits)))
	} else {
		f = math.Float64frombits(bits)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || fitsHalf(f) {
		return false
	}
	return info == 26 || float64(float32(f)) != f
}

// fitsHalf reports whether a finite f is exactly a half-precision value.
func fitsHalf(f float64) bool {
	if math.Abs(f) > 65504 {
		return false
	}
	_, exp := math.Frexp(f)
	// Half precision keeps 11 significant bits, and its smallest step is 2^-24.
	scaled := math.Ldexp(f, min(11-exp, 24))
	return scaled == math.Trunc(scaled)
}

// keyKind says how a map key compares with an equal-named one.
type keyKind uint8

const (
	plainKey  keyKind = 1 << iota // integer, boolean, string, null, undefined
	floatKey                      // equals integers and floats
	simpleKey                     // equals integers and simple values (cbor2 6)
)

// pythonKey names the Python value of a map key that already passed
// statementItem. Its kind is 0 for a key that equals no other: NaN, and an
// array or map, which the COSE library refuses as a key.
func pythonKey(item []byte) (string, keyKind) {
	major, info, argument, pos, err := encodingHead(item, 0)
	if err != nil {
		return "", 0
	}
	number := func(n *big.Int, kind keyKind) (string, keyKind) { return "n" + n.String(), kind }
	switch major {
	case 0:
		return number(new(big.Int).SetUint64(argument), plainKey)
	case 1:
		n := new(big.Int).SetUint64(argument)
		return number(n.Not(n), plainKey)
	case 2:
		return "b" + string(item[pos:]), plainKey
	case 3:
		return "t" + string(item[pos:]), plainKey
	case 7:
		var f float64
		switch {
		case info == 25:
			f = halfValue(uint16(argument))
		case info == 26:
			f = float64(math.Float32frombits(uint32(argument)))
		case info == 27:
			f = math.Float64frombits(argument)
		case argument == 20 || argument == 21:
			return number(big.NewInt(int64(argument-20)), plainKey)
		case argument == 22 || argument == 23:
			return fmt.Sprintf("s%d", argument), plainKey
		default:
			return number(new(big.Int).SetUint64(argument), simpleKey)
		}
		switch {
		case math.IsNaN(f):
			return "", 0
		case math.IsInf(f, 0) || f != math.Trunc(f):
			return fmt.Sprintf("f%x", math.Float64bits(f)), floatKey
		}
		n, _ := big.NewFloat(f).Int(nil)
		return number(n, floatKey)
	}
	return "", 0
}

// halfValue is the value of a half-precision float.
func halfValue(bits uint16) float64 {
	exp, mant := int(bits>>10&0x1f), float64(bits&0x3ff)
	var f float64
	switch exp {
	case 0:
		f = math.Ldexp(mant, -24)
	case 31:
		if mant != 0 {
			return math.NaN()
		}
		f = math.Inf(1)
	default:
		f = math.Ldexp(mant+1024, exp-25)
	}
	if bits&0x8000 != 0 {
		return -f
	}
	return f
}
