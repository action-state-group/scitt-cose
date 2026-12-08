// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/veraison/go-cose"
)

// Every published statement-encoding vector gets its stated Go verdict from the
// encoding check and the COSE library's decoder together.
func TestStatementEncodingVectors(t *testing.T) {
	dir := filepath.Join("..", "test-vectors", "statement-encoding")
	raw, err := os.ReadFile(filepath.Join(dir, "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Name, Go string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range cases {
		data, err := os.ReadFile(filepath.Join(dir, c.Name+".cose"))
		if err != nil {
			t.Fatal(err)
		}
		err = checkStatementEncoding(data)
		if err == nil {
			var msg cose.Sign1Message
			err = msg.UnmarshalCBOR(data)
		}
		if (err == nil) != (c.Go == "accept") {
			t.Errorf("%s: want %s, got error %v", c.Name, c.Go, err)
		}
	}
}

// Every half-precision value is recognised as one, so its 4-octet form is
// refused, and its neighbouring float32 values are not.
func TestShortestFloatCoversEveryHalf(t *testing.T) {
	for bits := 0; bits <= 0xffff; bits++ {
		f := halfValue(uint16(bits))
		single := math.Float32bits(float32(f))
		if shortestFloat(26, uint64(single)) {
			t.Fatalf("half %#04x: its float32 form was called shortest", bits)
		}
		if math.IsNaN(f) || math.IsInf(f, 0) || f == 0 {
			continue
		}
		for _, next := range []uint32{single - 1, single + 1} {
			if !shortestFloat(26, uint64(next)) {
				t.Fatalf("float32 %#08x next to half %#04x was not called shortest", next, bits)
			}
		}
	}
}
