// Package wire implements the compact binary encoding shared by the capture
// file format and the WASM module ABI. It is dependency-free so that it can be
// compiled into WebAssembly modules as well.
package wire

import (
	"encoding/binary"
	"errors"
)

// ErrShort is returned when decoding runs past the end of the input.
var ErrShort = errors.New("wire: short buffer")

// Writer appends encoded values to B.
type Writer struct{ B []byte }

func (w *Writer) U8(v uint8)       { w.B = append(w.B, v) }
func (w *Writer) Uvarint(v uint64) { w.B = binary.AppendUvarint(w.B, v) }
func (w *Writer) Varint(v int64)   { w.B = binary.AppendVarint(w.B, v) }
func (w *Writer) String(s string)  { w.Uvarint(uint64(len(s))); w.B = append(w.B, s...) }
func (w *Writer) Bytes(b []byte)   { w.Uvarint(uint64(len(b))); w.B = append(w.B, b...) }
func (w *Writer) Bool(v bool) {
	if v {
		w.B = append(w.B, 1)
	} else {
		w.B = append(w.B, 0)
	}
}

// OptBytes writes a presence flag followed by b when present.
func (w *Writer) OptBytes(b []byte, present bool) {
	w.Bool(present)
	if present {
		w.Bytes(b)
	}
}

// Strings writes a length-prefixed list of strings.
func (w *Writer) Strings(ss []string) {
	w.Uvarint(uint64(len(ss)))
	for _, s := range ss {
		w.String(s)
	}
}

// Reader decodes values from a byte slice. The first error is sticky.
type Reader struct {
	b   []byte
	err error
}

func NewReader(b []byte) *Reader { return &Reader{b: b} }

func (r *Reader) Err() error { return r.err }
func (r *Reader) Len() int   { return len(r.b) }

func (r *Reader) fail() {
	if r.err == nil {
		r.err = ErrShort
	}
	r.b = nil
}

func (r *Reader) U8() uint8 {
	if len(r.b) < 1 {
		r.fail()
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

func (r *Reader) Bool() bool { return r.U8() != 0 }

func (r *Reader) Uvarint() uint64 {
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.fail()
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *Reader) Varint() int64 {
	v, n := binary.Varint(r.b)
	if n <= 0 {
		r.fail()
		return 0
	}
	r.b = r.b[n:]
	return v
}

// BytesRef returns a slice aliasing the input buffer.
func (r *Reader) BytesRef() []byte {
	n := r.Uvarint()
	if r.err != nil || uint64(len(r.b)) < n {
		r.fail()
		return nil
	}
	v := r.b[:n:n]
	r.b = r.b[n:]
	return v
}

// Bytes returns a copy of the next length-prefixed byte string.
func (r *Reader) Bytes() []byte {
	ref := r.BytesRef()
	if ref == nil {
		return nil
	}
	return append([]byte(nil), ref...)
}

func (r *Reader) String() string { return string(r.BytesRef()) }

// OptBytes reads a value written by Writer.OptBytes.
func (r *Reader) OptBytes() ([]byte, bool) {
	if !r.Bool() {
		return nil, false
	}
	b := r.Bytes()
	if b == nil {
		b = []byte{}
	}
	return b, true
}

func (r *Reader) Strings() []string {
	n := r.Uvarint()
	if r.err != nil || n > uint64(len(r.b)) {
		r.fail()
		return nil
	}
	out := make([]string, 0, n)
	for i := uint64(0); i < n && r.err == nil; i++ {
		out = append(out, r.String())
	}
	return out
}
