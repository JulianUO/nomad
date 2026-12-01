// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package nomadtoken

import (
	"crypto/rand"
	"fmt"
	"regexp"
	"testing"
)

var uuidV4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func randomUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func TestRoundTrip(t *testing.T) {
	c, err := New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500; i++ {
		alloc := randomUUID()
		tok, err := c.Encode(alloc)
		if err != nil {
			t.Fatal(err)
		}
		if !uuidV4.MatchString(tok) {
			t.Fatalf("token %q does not look like a v4 UUID", tok)
		}
		prefix, ok := c.Decode(tok)
		if !ok {
			t.Fatalf("token for %s not recognised", alloc)
		}
		if prefix != alloc[:18] {
			t.Fatalf("prefix %q, want %q", prefix, alloc[:18])
		}
		again, _ := c.Encode(alloc)
		if again != tok {
			t.Fatal("encoding is not deterministic")
		}
	}
}

func TestRejectsRealTokensAndOtherKeys(t *testing.T) {
	c, _ := New([]byte("0123456789abcdef0123456789abcdef"))
	other, _ := New([]byte("fedcba9876543210fedcba9876543210"))
	for i := 0; i < 2000; i++ {
		if _, ok := c.Decode(randomUUID()); ok {
			t.Fatal("random UUID recognised as honey token")
		}
	}
	tok, _ := other.Encode(randomUUID())
	if _, ok := c.Decode(tok); ok {
		t.Fatal("token from another cluster key recognised")
	}
	for _, bad := range []string{"", "anonymous", "not-a-uuid", "00000000-0000-0000-0000-000000000000"} {
		if _, ok := c.Decode(bad); ok {
			t.Fatalf("%q recognised", bad)
		}
	}
}

func TestShortKey(t *testing.T) {
	if _, err := New([]byte("short")); err == nil {
		t.Fatal("expected error for short key")
	}
}
