// Package store implements the append-only capture file format (.pxc),
// capture sessions, the asynchronous recorder and the live event hub.
package store

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"sync"

	"github.com/klauspost/compress/zstd"
)

const (
	magic      = "PXSCOPE\x00"
	headerSize = 16
	version    = 1
	flagZstd   = 1

	recHeaderSize = 4 + 1 + 4 + 4 // length, type, crc, summaryLen

	RecExchange   uint8 = 1
	RecFrameBatch uint8 = 2

	maxRecordSize = 1 << 30
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

var (
	encOnce sync.Once
	encoder *zstd.Encoder
	decoder *zstd.Decoder
)

func codecs() (*zstd.Encoder, *zstd.Decoder) {
	encOnce.Do(func() {
		encoder, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
		decoder, _ = zstd.NewReader(nil, zstd.WithDecoderConcurrency(0))
	})
	return encoder, decoder
}

// ErrBadFile indicates the file is not a capture file.
var ErrBadFile = errors.New("not a proxyscope capture file")

// Writer appends records to a capture file.
type Writer struct {
	f      *os.File
	bw     *bufio.Writer
	off    int64
	flags  uint16
	hdrBuf [recHeaderSize]byte
	zbuf   []byte
}

// CreateFile creates a new capture file and writes the file header.
func CreateFile(path string) (*Writer, *os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, nil, err
	}
	w := &Writer{f: f, bw: bufio.NewWriterSize(f, 256<<10), flags: flagZstd}
	var hdr [headerSize]byte
	copy(hdr[:8], magic)
	binary.LittleEndian.PutUint16(hdr[8:], version)
	binary.LittleEndian.PutUint16(hdr[10:], w.flags)
	if _, err := w.bw.Write(hdr[:]); err != nil {
		f.Close()
		return nil, nil, err
	}
	w.off = headerSize
	if err := w.bw.Flush(); err != nil {
		f.Close()
		return nil, nil, err
	}
	return w, f, nil
}

// appendWriter continues an existing capture file at off, the end of its last record.
func appendWriter(f *os.File, flags uint16, off int64) (*Writer, error) {
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil, err
	}
	return &Writer{f: f, bw: bufio.NewWriterSize(f, 256<<10), flags: flags, off: off}, nil
}

// Append writes one record and returns its offset. The payload is compressed.
func (w *Writer) Append(typ uint8, summary, payload []byte) (int64, error) {
	if w.flags&flagZstd != 0 {
		enc, _ := codecs()
		w.zbuf = enc.EncodeAll(payload, w.zbuf[:0])
		payload = w.zbuf
	}
	total := 1 + 4 + 4 + len(summary) + len(payload)
	if total > maxRecordSize {
		return 0, fmt.Errorf("record too large (%d bytes)", total)
	}
	crc := crc32.Update(0, crcTable, summary)
	crc = crc32.Update(crc, crcTable, payload)
	h := w.hdrBuf[:]
	binary.LittleEndian.PutUint32(h[0:], uint32(total))
	h[4] = typ
	binary.LittleEndian.PutUint32(h[5:], crc)
	binary.LittleEndian.PutUint32(h[9:], uint32(len(summary)))
	off := w.off
	if _, err := w.bw.Write(h); err != nil {
		return 0, err
	}
	if _, err := w.bw.Write(summary); err != nil {
		return 0, err
	}
	if _, err := w.bw.Write(payload); err != nil {
		return 0, err
	}
	w.off += int64(4 + total)
	return off, nil
}

// Flush writes buffered records to the OS.
func (w *Writer) Flush() error { return w.bw.Flush() }

// Close flushes and closes the writer (the underlying file is closed too).
func (w *Writer) Close() error {
	err := w.bw.Flush()
	if cerr := w.f.Close(); err == nil {
		err = cerr
	}
	return err
}

// RecordMeta describes a record found while scanning.
type RecordMeta struct {
	Offset int64
	Type   uint8
}

func readFileHeader(r io.Reader) (uint16, error) {
	var hdr [headerSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, ErrBadFile
	}
	if string(hdr[:8]) != magic {
		return 0, ErrBadFile
	}
	if v := binary.LittleEndian.Uint16(hdr[8:]); v != version {
		return 0, fmt.Errorf("unsupported capture file version %d", v)
	}
	return binary.LittleEndian.Uint16(hdr[10:]), nil
}

// Scan reads all record summaries sequentially, skipping payloads. A torn or
// corrupt tail ends the scan without error.
func Scan(f *os.File, fn func(RecordMeta, []byte) error) (flags uint16, end int64, err error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, 0, err
	}
	br := bufio.NewReaderSize(f, 1<<20)
	flags, err = readFileHeader(br)
	if err != nil {
		return 0, 0, err
	}
	off := int64(headerSize)
	var h [recHeaderSize]byte
	var sum []byte
	for {
		if _, err := io.ReadFull(br, h[:]); err != nil {
			return flags, off, nil
		}
		total := int64(binary.LittleEndian.Uint32(h[0:]))
		typ := h[4]
		sumLen := int64(binary.LittleEndian.Uint32(h[9:]))
		if total < 9 || total > maxRecordSize || sumLen > total-9 {
			return flags, off, nil
		}
		if cap(sum) < int(sumLen) {
			sum = make([]byte, sumLen)
		}
		sum = sum[:sumLen]
		if _, err := io.ReadFull(br, sum); err != nil {
			return flags, off, nil
		}
		rest := total - 9 - sumLen
		if n, err := br.Discard(int(rest)); err != nil || int64(n) != rest {
			return flags, off, nil
		}
		if err := fn(RecordMeta{Offset: off, Type: typ}, sum); err != nil {
			return flags, off, err
		}
		off += 4 + total
	}
}

// ReadRecord reads and verifies the record at off and returns its type and
// decompressed payload.
func ReadRecord(f io.ReaderAt, flags uint16, off int64) (uint8, []byte, error) {
	var h [recHeaderSize]byte
	if _, err := f.ReadAt(h[:], off); err != nil {
		return 0, nil, err
	}
	total := int64(binary.LittleEndian.Uint32(h[0:]))
	typ := h[4]
	crc := binary.LittleEndian.Uint32(h[5:])
	sumLen := int64(binary.LittleEndian.Uint32(h[9:]))
	if total < 9 || total > maxRecordSize || sumLen > total-9 {
		return 0, nil, errors.New("corrupt record header")
	}
	body := make([]byte, total-9)
	if _, err := f.ReadAt(body, off+recHeaderSize); err != nil {
		return 0, nil, err
	}
	if crc32.Checksum(body, crcTable) != crc {
		return 0, nil, errors.New("record checksum mismatch")
	}
	payload := body[sumLen:]
	if flags&flagZstd != 0 {
		_, dec := codecs()
		out, err := dec.DecodeAll(payload, nil)
		if err != nil {
			return 0, nil, err
		}
		payload = out
	}
	return typ, payload, nil
}
