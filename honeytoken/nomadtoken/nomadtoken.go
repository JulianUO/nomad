// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package nomadtoken derives and recognises honey NOMAD_TOKEN values.
//
// A honey token is formatted exactly like a Nomad ACL secret ID (a random
// version 4 UUID) but is never stored anywhere. Its 122 free bits carry:
//
//	tag (58 bits) = HMAC-SHA256(macKey, allocPrefix) truncated
//	ct  (64 bits) = allocPrefix XOR AES(encKey, tag)[:8]
//
// where allocPrefix is the first 8 bytes of the allocation ID. Any agent that
// holds the cluster key can verify a presented token and recover which
// allocation it was issued to, with no lookup and no shared state.
package nomadtoken

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const tagBits = 58

// Codec encodes and decodes honey Nomad tokens with one cluster key.
type Codec struct {
	encKey [32]byte
	macKey [32]byte
}

// New derives sub-keys from the cluster key. The key must be at least 16 bytes.
func New(clusterKey []byte) (*Codec, error) {
	if len(clusterKey) < 16 {
		return nil, errors.New("honeytoken cluster key must be at least 16 bytes")
	}
	c := &Codec{}
	copy(c.encKey[:], derive(clusterKey, "nomad-honeytoken/enc"))
	copy(c.macKey[:], derive(clusterKey, "nomad-honeytoken/mac"))
	return c, nil
}

func derive(key []byte, label string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label))
	return m.Sum(nil)
}

// Encode returns the honey NOMAD_TOKEN for an allocation ID.
func (c *Codec) Encode(allocID string) (string, error) {
	prefix, err := allocPrefix(allocID)
	if err != nil {
		return "", err
	}
	tag := c.tag(prefix)
	ct := binary.BigEndian.Uint64(prefix[:]) ^ c.pad(tag)

	payload := new(big.Int).SetUint64(tag)
	payload.Lsh(payload, 64)
	payload.Or(payload, new(big.Int).SetUint64(ct))
	return formatUUID(payload), nil
}

// Decode checks a presented token. If it is a honey token it returns the
// allocation ID prefix in Nomad's prefix-search form (xxxxxxxx-xxxx-xxxx).
func (c *Codec) Decode(token string) (string, bool) {
	payload, ok := parseUUID(token)
	if !ok {
		return "", false
	}
	mask64 := new(big.Int).SetUint64(^uint64(0))
	ct := new(big.Int).And(payload, mask64).Uint64()
	tag := new(big.Int).Rsh(payload, 64).Uint64()

	var prefix [8]byte
	binary.BigEndian.PutUint64(prefix[:], ct^c.pad(tag))
	if !hmac.Equal(u64(c.tag(prefix)), u64(tag)) {
		return "", false
	}
	h := hex.EncodeToString(prefix[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16], true
}

func (c *Codec) tag(prefix [8]byte) uint64 {
	m := hmac.New(sha256.New, c.macKey[:])
	m.Write(prefix[:])
	return binary.BigEndian.Uint64(m.Sum(nil)[:8]) >> (64 - tagBits)
}

func (c *Codec) pad(tag uint64) uint64 {
	block, _ := aes.NewCipher(c.encKey[:])
	var in, out [16]byte
	binary.BigEndian.PutUint64(in[:8], tag)
	block.Encrypt(out[:], in[:])
	return binary.BigEndian.Uint64(out[:8])
}

func u64(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}

func allocPrefix(allocID string) ([8]byte, error) {
	var p [8]byte
	h := strings.ReplaceAll(allocID, "-", "")
	if len(h) < 16 {
		return p, fmt.Errorf("allocation ID %q too short", allocID)
	}
	b, err := hex.DecodeString(h[:16])
	if err != nil {
		return p, fmt.Errorf("allocation ID %q: %w", allocID, err)
	}
	copy(p[:], b)
	return p, nil
}

// formatUUID spreads 122 payload bits around the version and variant bits.
func formatUUID(payload *big.Int) string {
	var b [16]byte
	// bits are numbered from the most significant end of the 128-bit UUID.
	get := func(i int) uint { return payload.Bit(121 - i) }
	pi := 0
	for bit := 0; bit < 128; bit++ {
		var v uint
		switch {
		case bit >= 48 && bit < 52: // version 4 = 0100
			v = uint((0x4 >> (51 - bit)) & 1)
		case bit == 64:
			v = 1
		case bit == 65:
			v = 0
		default:
			v = get(pi)
			pi++
		}
		if v == 1 {
			b[bit/8] |= 1 << (7 - bit%8)
		}
	}
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func parseUUID(s string) (*big.Int, bool) {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return nil, false
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(raw) != 16 {
		return nil, false
	}
	bitAt := func(bit int) uint { return uint(raw[bit/8]>>(7-bit%8)) & 1 }
	if raw[6]>>4 != 4 || bitAt(64) != 1 || bitAt(65) != 0 {
		return nil, false
	}
	payload := new(big.Int)
	for bit := 0; bit < 128; bit++ {
		if (bit >= 48 && bit < 52) || bit == 64 || bit == 65 {
			continue
		}
		payload.Lsh(payload, 1)
		if bitAt(bit) == 1 {
			payload.SetBit(payload, 0, 1)
		}
	}
	return payload, true
}
