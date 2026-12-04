package capture

import (
	"testing"
	"time"

	"proxyscope/internal/wire"
)

func TestExchangeRoundTrip(t *testing.T) {
	ex := &Exchange{ID: 7, Kind: KindHTTP, StartedAt: time.Unix(0, 123),
		Request:     Request{Method: "GET", URL: "http://x/", Message: Message{Headers: []Header{{"A", "b"}}}},
		HasResponse: true,
		Response:    Response{Status: 200, Message: Message{BodySize: 99, Skipped: true}},
		Tags:        []string{"t"}}
	got, err := UnmarshalExchange(ex.AppendBinary(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Response.Skipped || got.Response.BodySize != 99 || got.Request.Skipped || got.Tags[0] != "t" {
		t.Fatalf("round trip mismatch: %+v", got)
	}
}

// Version 1 records (written before Message.Skipped existed) must still decode.
func TestExchangeV1Compat(t *testing.T) {
	w := wire.Writer{}
	w.U8(1)
	w.Uvarint(5)
	w.U8(uint8(KindHTTP))
	w.Varint(0)
	w.Varint(0)
	w.Varint(0)
	w.Varint(0)
	w.String("127.0.0.1:1")
	w.String("GET")
	w.String("http://old/")
	w.String("HTTP/1.1")
	msg := func() { w.Uvarint(0); w.Bytes([]byte("body")); w.Varint(4); w.Bool(false) }
	msg()
	w.Bool(true)
	w.Uvarint(200)
	w.String("HTTP/1.1")
	msg()
	w.Bool(false)
	w.String("")
	w.String("")
	w.String("")
	w.Strings(nil)
	w.Varint(0)
	w.Varint(0)
	got, err := UnmarshalExchange(w.B)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != 5 || string(got.Response.Body) != "body" || got.Response.Skipped {
		t.Fatalf("v1 decode: %+v", got)
	}
}
