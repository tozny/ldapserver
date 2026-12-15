package ldapserver

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"runtime"
	"testing"
	"testing/iotest"

	ldap "github.com/tozny/goldap/message"
)

func TestMain(m *testing.M) {
	Logger = DiscardingLogger
	os.Exit(m.Run())
}

// bindRequest encodes a simple bind request for name with an empty password.
// name must be shorter than 100 bytes so every length fits the short form.
func bindRequest(id byte, name string) []byte {
	bind := append([]byte{0x02, 0x01, 0x03, 0x04, byte(len(name))}, name...)
	bind = append(bind, 0x80, 0x00)
	msg := append([]byte{0x02, 0x01, id, 0x60, byte(len(bind))}, bind...)
	return append([]byte{0x30, byte(len(msg))}, msg...)
}

func TestReadMessagePacket(t *testing.T) {
	bind := bindRequest(1, "alice")
	// The same message with a 4-byte length, as Windows LDAP clients send it.
	longForm := append([]byte{0x30, 0x84, 0, 0, 0, bind[1]}, bind[2:]...)

	tests := []struct {
		name    string
		in      []byte
		max     int
		wantErr error // nil: the message must be read and decoded
		anyErr  bool  // some error, of any type
	}{
		{name: "short form length", in: bind},
		{name: "long form length with leading zeros", in: longForm},
		{name: "not an LDAP message", in: []byte("GET / HTTP/1.0\r\n\r\n"), anyErr: true},
		{name: "indefinite length", in: []byte{0x30, 0x80, 0x00, 0x00}, anyErr: true},
		{name: "too many length bytes", in: []byte{0x30, 0x89, 1, 1, 1, 1, 1, 1, 1, 1, 1}, anyErr: true},
		{name: "announced size over default limit", in: []byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff}, wantErr: ErrMessageTooLarge},
		{name: "announced size over custom limit", in: bind, max: 4, wantErr: ErrMessageTooLarge},
		{name: "truncated content", in: bind[:len(bind)-2], wantErr: io.ErrUnexpectedEOF},
		{name: "truncated length", in: []byte{0x30, 0x84, 0x00}, wantErr: io.ErrUnexpectedEOF},
		{name: "no data", in: nil, wantErr: io.EOF},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// One byte per Read, as when a message arrives in several TCP
			// segments. Must not panic, whatever the input.
			br := bufio.NewReader(iotest.OneByteReader(bytes.NewReader(tc.in)))
			p, err := readMessagePacket(br, tc.max)

			switch {
			case tc.anyErr:
				if err == nil {
					t.Fatalf("got no error, want one")
				}
			case tc.wantErr != nil:
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("got error %v, want %v", err, tc.wantErr)
				}
			default:
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if !bytes.Equal(p.bytes, tc.in) {
					t.Fatalf("got bytes %x, want %x", p.bytes, tc.in)
				}
				msg, err := p.readMessage()
				if err != nil {
					t.Fatalf("decode: %v", err)
				}
				req, ok := msg.ProtocolOp().(ldap.BindRequest)
				if !ok || string(req.Name()) != "alice" {
					t.Fatalf("decoded %s, want a bind request for alice", msg.ProtocolOpName())
				}
			}
		})
	}
}

// A client must not be able to make the server reserve memory just by
// announcing a large message it never sends.
func TestReadMessagePacketAllocatesOnlyWhatArrives(t *testing.T) {
	// Announces exactly DefaultMaxMessageSize (allowed), then sends 10 bytes.
	in := append([]byte{0x30, 0x83, 0x10, 0x00, 0x00}, make([]byte, 10)...)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := readMessagePacket(bufio.NewReader(bytes.NewReader(in)), 0)
	runtime.ReadMemStats(&after)

	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("got error %v, want %v", err, io.ErrUnexpectedEOF)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > DefaultMaxMessageSize/2 {
		t.Fatalf("allocated %d bytes for a 15-byte input", allocated)
	}
}
