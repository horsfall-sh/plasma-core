// SPDX-License-Identifier: AGPL-3.0-only

// Package cbor is a small strict CBOR codec written for goverify from RFC 8949 and
// spec/protocol.md §2 (Core Deterministic Encoding, no floats). It shares no code with the
// Rust crates.
//
// Value model (what Decode returns and Encode accepts):
//
//	uint64        major 0
//	Neg           major 1 (the value is -1 - n)
//	[]byte        major 2
//	string        major 3
//	[]any         major 4
//	*Map          major 5 (pairs in encoded order)
//	Tag           major 6
//	bool, nil     simple values 20, 21, 22 (false, true, null)
//
// int and int64 are accepted by Encode as a convenience.
package cbor

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"unicode/utf8"
)

// Neg is a CBOR negative integer: the value -1 - N.
type Neg uint64

// Tag is a tagged item.
type Tag struct {
	Num     uint64
	Content any
}

// Pair is one map entry.
type Pair struct {
	K, V any
}

// Map is a CBOR map. Decode keeps the received order; Encode sorts by encoded key.
type Map struct {
	Pairs []Pair
}

// M builds a map from alternating keys and values.
func M(kv ...any) *Map {
	m := &Map{}
	for i := 0; i+1 < len(kv); i += 2 {
		m.Pairs = append(m.Pairs, Pair{kv[i], kv[i+1]})
	}
	return m
}

// Get returns the value for a key compared by encoding.
func (m *Map) Get(k any) (any, bool) {
	kb := MustEncode(k)
	for _, p := range m.Pairs {
		if bytes.Equal(MustEncode(p.K), kb) {
			return p.V, true
		}
	}
	return nil, false
}

// Has reports whether the key is present.
func (m *Map) Has(k any) bool { _, ok := m.Get(k); return ok }

// Set replaces or appends a key.
func (m *Map) Set(k, v any) {
	kb := MustEncode(k)
	for i, p := range m.Pairs {
		if bytes.Equal(MustEncode(p.K), kb) {
			m.Pairs[i].V = v
			return
		}
	}
	m.Pairs = append(m.Pairs, Pair{k, v})
}

// Del removes a key.
func (m *Map) Del(k any) {
	kb := MustEncode(k)
	out := m.Pairs[:0]
	for _, p := range m.Pairs {
		if !bytes.Equal(MustEncode(p.K), kb) {
			out = append(out, p)
		}
	}
	m.Pairs = out
}

// Clone copies the pair list (values shared).
func (m *Map) Clone() *Map {
	return &Map{Pairs: append([]Pair(nil), m.Pairs...)}
}

// Int returns an integer key for convenience: Int(-8) is Neg(7), Int(3) is uint64(3).
func Int(i int64) any {
	if i < 0 {
		return Neg(uint64(-1 - i))
	}
	return uint64(i)
}

func head(buf *bytes.Buffer, major byte, n uint64) {
	m := major << 5
	switch {
	case n < 24:
		buf.WriteByte(m | byte(n))
	case n <= 0xff:
		buf.WriteByte(m | 24)
		buf.WriteByte(byte(n))
	case n <= 0xffff:
		buf.WriteByte(m | 25)
		buf.Write([]byte{byte(n >> 8), byte(n)})
	case n <= 0xffffffff:
		buf.WriteByte(m | 26)
		buf.Write([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
	default:
		buf.WriteByte(m | 27)
		for s := 56; s >= 0; s -= 8 {
			buf.WriteByte(byte(n >> uint(s)))
		}
	}
}

// Encode writes the deterministic encoding of v.
func Encode(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := enc(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// MustEncode panics on an unencodable value (a programming error in the checker).
func MustEncode(v any) []byte {
	b, err := Encode(v)
	if err != nil {
		panic(err)
	}
	return b
}

// Raw is pre-encoded CBOR inserted verbatim.
type Raw []byte

func enc(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteByte(0xf6)
	case bool:
		if x {
			b.WriteByte(0xf5)
		} else {
			b.WriteByte(0xf4)
		}
	case uint64:
		head(b, 0, x)
	case int:
		return enc(b, Int(int64(x)))
	case int64:
		return enc(b, Int(x))
	case Neg:
		head(b, 1, uint64(x))
	case []byte:
		head(b, 2, uint64(len(x)))
		b.Write(x)
	case string:
		head(b, 3, uint64(len(x)))
		b.WriteString(x)
	case []any:
		head(b, 4, uint64(len(x)))
		for _, e := range x {
			if err := enc(b, e); err != nil {
				return err
			}
		}
	case *Map:
		type kv struct{ k, v []byte }
		var es []kv
		for _, p := range x.Pairs {
			kb, err := Encode(p.K)
			if err != nil {
				return err
			}
			vb, err := Encode(p.V)
			if err != nil {
				return err
			}
			es = append(es, kv{kb, vb})
		}
		sort.Slice(es, func(i, j int) bool { return bytes.Compare(es[i].k, es[j].k) < 0 })
		for i := 1; i < len(es); i++ {
			if bytes.Equal(es[i].k, es[i-1].k) {
				return errors.New("cbor: duplicate map key")
			}
		}
		head(b, 5, uint64(len(es)))
		for _, e := range es {
			b.Write(e.k)
			b.Write(e.v)
		}
	case Tag:
		head(b, 6, x.Num)
		return enc(b, x.Content)
	case Raw:
		b.Write(x)
	default:
		return fmt.Errorf("cbor: cannot encode %T", v)
	}
	return nil
}

// ErrNonCanonical marks a well-formed but non-deterministic encoding.
var ErrNonCanonical = errors.New("cbor: not deterministic encoding")

type dec struct {
	b   []byte
	off int
}

func (d *dec) byte() (byte, error) {
	if d.off >= len(d.b) {
		return 0, errors.New("cbor: truncated")
	}
	c := d.b[d.off]
	d.off++
	return c, nil
}

func (d *dec) arg(ai byte) (uint64, error) {
	var n int
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		n = 1
	case ai == 25:
		n = 2
	case ai == 26:
		n = 4
	case ai == 27:
		n = 8
	case ai == 31:
		return 0, fmt.Errorf("%w: indefinite length", ErrNonCanonical)
	default:
		return 0, errors.New("cbor: reserved additional info")
	}
	if d.off+n > len(d.b) {
		return 0, errors.New("cbor: truncated")
	}
	var v uint64
	for i := 0; i < n; i++ {
		v = v<<8 | uint64(d.b[d.off+i])
	}
	d.off += n
	min := map[int]uint64{1: 24, 2: 0x100, 4: 0x10000, 8: 0x100000000}[n]
	if v < min {
		return 0, fmt.Errorf("%w: non-shortest argument", ErrNonCanonical)
	}
	return v, nil
}

func (d *dec) item(depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New("cbor: nesting too deep")
	}
	ib, err := d.byte()
	if err != nil {
		return nil, err
	}
	major, ai := ib>>5, ib&0x1f
	if major == 7 {
		switch ai {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		case 25, 26, 27:
			return nil, errors.New("cbor: float")
		case 31:
			return nil, errors.New("cbor: unexpected break")
		default:
			return nil, fmt.Errorf("cbor: simple value %d", ai)
		}
	}
	n, err := d.arg(ai)
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		return n, nil
	case 1:
		return Neg(n), nil
	case 2, 3:
		if n > uint64(len(d.b)-d.off) {
			return nil, errors.New("cbor: truncated string")
		}
		s := d.b[d.off : d.off+int(n)]
		d.off += int(n)
		if major == 3 {
			if !utf8.Valid(s) {
				return nil, errors.New("cbor: invalid UTF-8")
			}
			return string(s), nil
		}
		return append([]byte(nil), s...), nil
	case 4:
		if n > uint64(len(d.b)) {
			return nil, errors.New("cbor: truncated array")
		}
		arr := make([]any, 0, n)
		for i := uint64(0); i < n; i++ {
			e, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, e)
		}
		return arr, nil
	case 5:
		if n > uint64(len(d.b)) {
			return nil, errors.New("cbor: truncated map")
		}
		m := &Map{}
		var prev []byte
		for i := uint64(0); i < n; i++ {
			ks := d.off
			k, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			kb := d.b[ks:d.off]
			if prev != nil {
				c := bytes.Compare(prev, kb)
				if c == 0 {
					return nil, fmt.Errorf("%w: duplicate map key", ErrNonCanonical)
				}
				if c > 0 {
					return nil, fmt.Errorf("%w: unsorted map keys", ErrNonCanonical)
				}
			}
			prev = kb
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			m.Pairs = append(m.Pairs, Pair{k, v})
		}
		return m, nil
	case 6:
		c, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}
		return Tag{n, c}, nil
	}
	return nil, errors.New("cbor: unreachable")
}

// Decode strictly decodes exactly one item filling all of b. Any departure from the
// deterministic encoding (§2) is an error; the decoded value re-encodes to b.
func Decode(b []byte) (any, error) {
	d := &dec{b: b}
	v, err := d.item(0)
	if err != nil {
		return nil, err
	}
	if d.off != len(b) {
		return nil, fmt.Errorf("%w: trailing bytes", ErrNonCanonical)
	}
	re, err := Encode(v)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(re, b) {
		return nil, fmt.Errorf("%w: re-encoding differs", ErrNonCanonical)
	}
	return v, nil
}

// DecodeFirst decodes one strict item from the front of b and returns the rest.
func DecodeFirst(b []byte) (any, []byte, error) {
	d := &dec{b: b}
	v, err := d.item(0)
	if err != nil {
		return nil, nil, err
	}
	return v, b[d.off:], nil
}

// Diag renders a value in CBOR diagnostic-like notation (for debugging and messages).
func Diag(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case uint64:
		return fmt.Sprint(x)
	case Neg:
		return fmt.Sprintf("-%d", uint64(x)+1)
	case []byte:
		return fmt.Sprintf("h'%x'", x)
	case string:
		return fmt.Sprintf("%q", x)
	case []any:
		s := "["
		for i, e := range x {
			if i > 0 {
				s += ", "
			}
			s += Diag(e)
		}
		return s + "]"
	case *Map:
		s := "{"
		for i, p := range x.Pairs {
			if i > 0 {
				s += ", "
			}
			s += Diag(p.K) + ": " + Diag(p.V)
		}
		return s + "}"
	case Tag:
		return fmt.Sprintf("%d(%s)", x.Num, Diag(x.Content))
	}
	return fmt.Sprint(v)
}
