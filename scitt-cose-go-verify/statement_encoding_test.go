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
	// cases.json is not pinned, so a published vector must not drop out of it.
	files, err := filepath.Glob(filepath.Join(dir, "*.cose"))
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, c := range cases {
		listed[c.Name+".cose"] = true
	}
	if len(listed) != len(cases) || len(files) != len(cases) {
		t.Fatalf("%d vector files, %d cases, %d distinct names", len(files), len(cases), len(listed))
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

// The check itself stops at an over-large count, before reading any element.
func TestStatementCountCap(t *testing.T) {
	// Heads for 131,073 array elements and map pairs, with nothing after them.
	for _, head := range [][]byte{{0x9a, 0, 2, 0, 1}, {0xba, 0, 2, 0, 1}} {
		err := statementOctets(head)
		if err == nil || err.Error() != "more elements than the COSE library reads" {
			t.Errorf("% x: got %v", head, err)
		}
	}
}

// The cap is the COSE library's own: it decodes the vectors at the cap and
// refuses the ones one past it, in the protected and the unprotected header,
// so the encoding check adds no refusal the library would not make.
func TestStatementCountIsTheLibrarysCap(t *testing.T) {
	dir := filepath.Join("..", "test-vectors", "statement-encoding")
	for _, kind := range []string{"array", "map"} {
		for _, where := range []string{"protected", "unprotected"} {
			for _, size := range []string{"131072", "131073"} {
				name := kind + "-" + size + "-" + where
				data, err := os.ReadFile(filepath.Join(dir, name+".cose"))
				if err != nil {
					t.Fatal(err)
				}
				var msg cose.Sign1Message
				err = msg.UnmarshalCBOR(data)
				if (err == nil) != (size == "131072") {
					t.Errorf("%s: the library's verdict is %v", name, err)
				}
			}
		}
	}
}
