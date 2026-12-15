package ldapserver

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"

	ldap "github.com/tozny/goldap/message"
)

// DefaultMaxMessageSize is the largest LDAP message, in bytes, that a client
// may send when Server.MaxMessageSize is not set. Bind and search requests
// are typically a few hundred bytes.
const DefaultMaxMessageSize = 1 << 20 // 1 MiB

// maxInitialBuffer caps the memory reserved for a message before its content
// has been received.
const maxInitialBuffer = 64 << 10 // 64 KiB

// ErrMessageTooLarge is returned when a client announces an LDAP message
// larger than the server's maximum message size.
var ErrMessageTooLarge = errors.New("ldap message exceeds the maximum message size")

type messagePacket struct {
	bytes []byte
}

// readMessagePacket reads one BER-encoded LDAPMessage from br. It never
// panics on malformed input: any framing problem is returned as an error, and
// the caller should close the connection since the stream can no longer be
// trusted to be aligned on a message boundary.
func readMessagePacket(br *bufio.Reader, maxSize int) (*messagePacket, error) {
	b, err := readLdapMessageBytes(br, maxSize)
	if err != nil {
		return &messagePacket{}, err
	}
	return &messagePacket{bytes: b}, nil
}

func (msg *messagePacket) readMessage() (m ldap.LDAPMessage, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("invalid packet received hex=%x, %#v", msg.bytes, r)
		}
	}()

	return decodeMessage(msg.bytes)
}

func decodeMessage(bytes []byte) (ret ldap.LDAPMessage, err error) {
	defer func() {
		if e := recover(); e != nil {
			err = errors.New(fmt.Sprintf("%s", e))
		}
	}()
	zero := 0
	ret, err = ldap.ReadLDAPMessage(ldap.NewBytes(zero, bytes))
	return
}

// readLdapMessageBytes returns the complete message: its tag and length
// header followed by exactly `length` content bytes.
func readLdapMessageBytes(br *bufio.Reader, maxSize int) ([]byte, error) {
	if maxSize <= 0 {
		maxSize = DefaultMaxMessageSize
	}
	header, length, err := readTagAndLength(br, maxSize)
	if err != nil {
		return nil, err
	}
	// Grow the buffer only as content actually arrives, so a client cannot make
	// the server allocate memory just by announcing a large length.
	initial := length
	if initial > maxInitialBuffer {
		initial = maxInitialBuffer
	}
	buf := bytes.NewBuffer(make([]byte, 0, len(header)+initial))
	buf.Write(header)
	if _, err := io.CopyN(buf, br, int64(length)); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return buf.Bytes(), nil
}

// readTagAndLength reads the tag and length of an LDAPMessage from a live
// connection. It returns the raw header bytes and the content length.
func readTagAndLength(br *bufio.Reader, maxSize int) (header []byte, length int, err error) {
	b, err := br.ReadByte()
	if err != nil {
		return nil, 0, err
	}
	header = append(header, b)
	// Every LDAPMessage is a SEQUENCE (RFC 4511 section 4.1.1).
	if b != 0x30 {
		return header, 0, ldap.SyntaxError{Msg: fmt.Sprintf("expecting 0x30 as first byte, but got %#x instead", b)}
	}

	if b, err = readHeaderByte(br); err != nil {
		return header, 0, err
	}
	header = append(header, b)
	var n uint64
	if b&0x80 == 0 {
		// Short form: the length is encoded in the bottom 7 bits.
		n = uint64(b & 0x7f)
		return checkLength(header, n, maxSize)
	}

	// Long form: the bottom 7 bits give the number of length bytes to follow.
	// Leading zeros are accepted, since some clients (such as Windows) always
	// send a 4-byte length.
	numBytes := int(b & 0x7f)
	if numBytes == 0 {
		return header, 0, ldap.SyntaxError{Msg: "indefinite length found (not DER)"}
	}
	if numBytes > 8 {
		return header, 0, ldap.StructuralError{Msg: "length too large"}
	}
	for i := 0; i < numBytes; i++ {
		if b, err = readHeaderByte(br); err != nil {
			return header, 0, err
		}
		header = append(header, b)
		n = n<<8 | uint64(b)
	}
	return checkLength(header, n, maxSize)
}

func checkLength(header []byte, n uint64, maxSize int) ([]byte, int, error) {
	if n > uint64(maxSize) {
		return header, 0, fmt.Errorf("%w: %d bytes announced, limit is %d", ErrMessageTooLarge, n, maxSize)
	}
	return header, int(n), nil
}

// readHeaderByte reads a byte that must exist because a message has started.
func readHeaderByte(br *bufio.Reader) (byte, error) {
	b, err := br.ReadByte()
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return b, err
}
