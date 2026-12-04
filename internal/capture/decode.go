package capture

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// MaxDecoded bounds decompressed output to protect against decompression bombs.
const MaxDecoded = 64 << 20

// DecodeBody reverses the Content-Encoding chain applied to body. Unknown
// encodings return an error; "identity" and "" are no-ops.
func DecodeBody(body []byte, contentEncoding string) ([]byte, error) {
	if contentEncoding == "" || len(body) == 0 {
		return body, nil
	}
	encs := strings.Split(contentEncoding, ",")
	out := body
	for i := len(encs) - 1; i >= 0; i-- {
		enc := strings.ToLower(strings.TrimSpace(encs[i]))
		var r io.Reader
		switch enc {
		case "", "identity":
			continue
		case "gzip", "x-gzip":
			gr, err := gzip.NewReader(bytes.NewReader(out))
			if err != nil {
				return nil, err
			}
			r = gr
		case "deflate":
			// "deflate" is zlib-wrapped per spec, but raw deflate is common.
			if zr, err := zlib.NewReader(bytes.NewReader(out)); err == nil {
				r = zr
			} else {
				r = flate.NewReader(bytes.NewReader(out))
			}
		case "br":
			r = brotli.NewReader(bytes.NewReader(out))
		case "zstd":
			zr, err := zstd.NewReader(bytes.NewReader(out), zstd.WithDecoderConcurrency(1))
			if err != nil {
				return nil, err
			}
			defer zr.Close()
			r = zr
		default:
			return nil, fmt.Errorf("unsupported content-encoding %q", enc)
		}
		dec, err := io.ReadAll(io.LimitReader(r, MaxDecoded))
		if err != nil && len(dec) == 0 {
			return nil, err
		}
		out = dec
	}
	return out, nil
}
