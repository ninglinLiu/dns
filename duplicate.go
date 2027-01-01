package dns

import (
	"bytes"
	"strings"
)

//go:generate go run duplicate_generate.go

// IsDuplicate checks of r1 and r2 are duplicates of each other, excluding the TTL.
// So this means the header data is equal *and* the RDATA is the same. Returns true
// if so, otherwise false. It's a protocol violation to have identical RRs in a message.
func IsDuplicate(r1, r2 RR) bool {
	// Check whether the record header is identical.
	if !r1.Header().isDuplicate(r2.Header()) {
		return false
	}

	// Check whether the RDATA is identical.
	return r1.isDuplicate(r2)
}

func (r1 *RR_Header) isDuplicate(_r2 RR) bool {
	r2, ok := _r2.(*RR_Header)
	if !ok {
		return false
	}
	if r1.Class != r2.Class {
		return false
	}
	if r1.Rrtype != r2.Rrtype {
		return false
	}
	if !isDuplicateName(r1.Name, r2.Name) {
		return false
	}
	// ignore TTL
	return true
}

// isDuplicateName checks if the domain names s1 and s2 are equal.
// Presentation-format escapes (\DDD and \X) are decoded so names that
// are identical on the wire compare equal.
func isDuplicateName(s1, s2 string) bool {
	if equal(s1, s2) {
		return true
	}
	if !strings.ContainsRune(s1, '\\') && !strings.ContainsRune(s2, '\\') {
		return false
	}
	b1, err1 := packNameWire(s1)
	b2, err2 := packNameWire(s2)
	if err1 != nil || err2 != nil {
		return false
	}
	return bytes.Equal(b1, b2)
}

func packNameWire(s string) ([]byte, error) {
	buf := make([]byte, 255)
	off, err := PackDomainName(s, buf, 0, nil, false)
	if err != nil {
		return nil, err
	}
	wire := buf[:off]
	for i := range wire {
		if wire[i] >= 'A' && wire[i] <= 'Z' {
			wire[i] |= 'a' - 'A'
		}
	}
	return wire, nil
}
