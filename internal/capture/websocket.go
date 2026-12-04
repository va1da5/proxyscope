package capture

import (
	"encoding/binary"
	"io"
	"sync"
	"time"
)

// FrameParser passively decodes a WebSocket byte stream (RFC 6455) in one
// direction and emits a Frame per decoded frame. It never alters the stream.
type FrameParser struct {
	exID       uint64
	dir        uint8
	maxPayload int
	emit       func(Frame)

	hdr       [14]byte
	hdrLen    int
	hdrNeed   int
	inPayload bool
	remaining int64
	mask      [4]byte
	masked    bool
	maskPos   int
	cur       Frame
	broken    bool
}

// NewFrameParser creates a parser for one direction of a connection.
func NewFrameParser(exID uint64, dir uint8, maxPayload int, emit func(Frame)) *FrameParser {
	return &FrameParser{exID: exID, dir: dir, maxPayload: maxPayload, emit: emit, hdrNeed: 2}
}

// Write feeds observed bytes into the parser. It always reports success.
func (p *FrameParser) Write(b []byte) (int, error) {
	n := len(b)
	for len(b) > 0 && !p.broken {
		if !p.inPayload {
			take := p.hdrNeed - p.hdrLen
			if take > len(b) {
				take = len(b)
			}
			copy(p.hdr[p.hdrLen:], b[:take])
			p.hdrLen += take
			b = b[take:]
			if p.hdrLen < p.hdrNeed {
				return n, nil
			}
			if !p.parseHeader() {
				continue
			}
			if p.remaining == 0 {
				p.flush()
			}
			continue
		}
		take := int64(len(b))
		if take > p.remaining {
			take = p.remaining
		}
		chunk := b[:take]
		if room := p.maxPayload - len(p.cur.Payload); room > 0 {
			c := chunk
			if len(c) > room {
				c = c[:room]
				p.cur.Truncated = true
			}
			start := len(p.cur.Payload)
			p.cur.Payload = append(p.cur.Payload, c...)
			if p.masked {
				for i := start; i < len(p.cur.Payload); i++ {
					p.cur.Payload[i] ^= p.mask[(p.maskPos+i-start)%4]
				}
			}
		} else {
			p.cur.Truncated = true
		}
		p.maskPos = (p.maskPos + int(take)) % 4
		p.remaining -= take
		b = b[take:]
		if p.remaining == 0 {
			p.flush()
		}
	}
	return n, nil
}

// parseHeader returns true once the full header is available.
func (p *FrameParser) parseHeader() bool {
	b0, b1 := p.hdr[0], p.hdr[1]
	masked := b1&0x80 != 0
	l7 := int(b1 & 0x7f)
	need := 2
	switch l7 {
	case 126:
		need += 2
	case 127:
		need += 8
	}
	if masked {
		need += 4
	}
	if p.hdrNeed < need {
		p.hdrNeed = need
		return false
	}
	var length int64
	off := 2
	switch l7 {
	case 126:
		length = int64(binary.BigEndian.Uint16(p.hdr[2:4]))
		off = 4
	case 127:
		u := binary.BigEndian.Uint64(p.hdr[2:10])
		if u > 1<<62 {
			p.broken = true
			return false
		}
		length = int64(u)
		off = 10
	default:
		length = int64(l7)
	}
	p.masked = masked
	if masked {
		copy(p.mask[:], p.hdr[off:off+4])
	}
	p.maskPos = 0
	p.remaining = length
	p.inPayload = true
	p.cur = Frame{
		ExchangeID: p.exID,
		Time:       time.Now(),
		Dir:        p.dir,
		Opcode:     b0 & 0x0f,
		Fin:        b0&0x80 != 0,
		Size:       length,
	}
	return true
}

func (p *FrameParser) flush() {
	if p.emit != nil {
		p.emit(p.cur)
	}
	p.cur = Frame{}
	p.inPayload = false
	p.hdrLen = 0
	p.hdrNeed = 2
}

// WSConn wraps the upstream side of an upgraded connection and observes
// traffic in both directions.
type WSConn struct {
	io.ReadWriteCloser
	FromServer *FrameParser // bytes read from upstream
	FromClient *FrameParser // bytes written to upstream
	OnClose    func()
	once       sync.Once
}

func (c *WSConn) Read(b []byte) (int, error) {
	n, err := c.ReadWriteCloser.Read(b)
	if n > 0 {
		c.FromServer.Write(b[:n])
	}
	return n, err
}

// Write observes client bytes before forwarding them, so a client frame is
// always recorded before any server reply to it.
func (c *WSConn) Write(b []byte) (int, error) {
	c.FromClient.Write(b)
	return c.ReadWriteCloser.Write(b)
}

func (c *WSConn) Close() error {
	err := c.ReadWriteCloser.Close()
	c.once.Do(func() {
		if c.OnClose != nil {
			c.OnClose()
		}
	})
	return err
}
