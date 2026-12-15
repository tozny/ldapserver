package ldapserver

import (
	"bufio"
	"bytes"
	"net"
	"testing"
	"time"
)

// bindSuccess is the encoded BindResponse{resultCode: success} for message id.
func bindSuccess(id byte) []byte {
	return []byte{0x30, 0x0c, 0x02, 0x01, id, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}
}

type heldBind struct {
	w ResponseWriter
	c *client
}

// testHandlerSource answers binds with success, except two special names:
// "panic" makes the handler panic, and "hold" returns without answering and
// hands the ResponseWriter to the test, like a bind waiting for MFA.
type testHandlerSource struct {
	held chan heldBind
}

func (hs *testHandlerSource) GetHandler() Handler {
	routes := NewRouteMux()
	routes.Bind(func(w ResponseWriter, m *Message) {
		req := m.GetBindRequest()
		switch string(req.Name()) {
		case "panic":
			var claims map[string]interface{}
			_ = claims["session_code"].(string) // panics, like an unchecked type assertion
		case "hold":
			hs.held <- heldBind{w: w, c: m.Client}
			return
		}
		w.Write(NewBindResponse(LDAPResultSuccess))
	})
	return routes
}

func startServer(t *testing.T) (string, *testHandlerSource) {
	t.Helper()
	hs := &testHandlerSource{held: make(chan heldBind, 1)}
	s := NewServerWithHandlerSource(hs)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.Listener = ln
	done := make(chan error, 1)
	go func() { done <- s.serve() }()
	t.Cleanup(func() {
		ln.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("accept loop did not return after its listener was closed")
		}
	})
	return ln.Addr().String(), hs
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("server is not accepting connections: %v", err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { conn.Close() })
	return conn
}

// expectBindSucceeds checks that the server is still up and answering binds.
func expectBindSucceeds(t *testing.T, addr string) {
	t.Helper()
	conn := dial(t, addr)
	if _, err := conn.Write(bindRequest(7, "alice")); err != nil {
		t.Fatal(err)
	}
	p, err := readMessagePacket(bufio.NewReader(conn), 0)
	if err != nil {
		t.Fatalf("no bind response: %v", err)
	}
	if !bytes.Equal(p.bytes, bindSuccess(7)) {
		t.Fatalf("got response %x, want %x", p.bytes, bindSuccess(7))
	}
}

// expectClosedByServer checks that the server ends the connection.
func expectClosedByServer(t *testing.T, conn net.Conn) {
	t.Helper()
	buf := make([]byte, 512)
	for {
		_, err := conn.Read(buf)
		if err == nil {
			continue
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("server did not close the connection")
		}
		return
	}
}

func TestMalformedInputClosesOnlyThatConnection(t *testing.T) {
	addr, _ := startServer(t)
	inputs := map[string][]byte{
		"HTTP request":          []byte("GET / HTTP/1.0\r\n\r\n"),
		"single zero byte":      {0x00},
		"2 GiB announced":       {0x30, 0x84, 0x7f, 0xff, 0xff, 0xff},
		"indefinite length":     {0x30, 0x80, 0x00, 0x00},
		"too many length bytes": {0x30, 0x89, 1, 1, 1, 1, 1, 1, 1, 1, 1},
	}
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			conn := dial(t, addr)
			if _, err := conn.Write(in); err != nil {
				t.Fatal(err)
			}
			expectClosedByServer(t, conn)
			expectBindSucceeds(t, addr)
		})
	}
}

func TestHandlerPanicClosesOnlyThatConnection(t *testing.T) {
	addr, _ := startServer(t)
	conn := dial(t, addr)
	if _, err := conn.Write(bindRequest(1, "panic")); err != nil {
		t.Fatal(err)
	}
	expectClosedByServer(t, conn)
	expectBindSucceeds(t, addr)
}

// A handler that answers after the client has gone, such as a bind completed
// by an MFA approval, must not panic on the closed connection.
func TestWriteAfterDisconnectIsDropped(t *testing.T) {
	addr, hs := startServer(t)
	conn := dial(t, addr)
	if _, err := conn.Write(bindRequest(1, "hold")); err != nil {
		t.Fatal(err)
	}
	var held heldBind
	select {
	case held = <-hs.held:
	case <-time.After(5 * time.Second):
		t.Fatal("bind did not reach the handler")
	}
	conn.Close()

	deadline := time.Now().Add(5 * time.Second)
	for {
		held.c.outMu.RLock()
		closed := held.c.outClosed
		held.c.outMu.RUnlock()
		if closed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("server did not close the client")
		}
		time.Sleep(10 * time.Millisecond)
	}

	held.w.Write(NewBindResponse(LDAPResultSuccess)) // must not panic
	expectBindSucceeds(t, addr)
}

// A message that arrives in several TCP segments must be read whole.
func TestMessageSplitAcrossSegments(t *testing.T) {
	addr, _ := startServer(t)
	conn := dial(t, addr)
	for _, b := range bindRequest(3, "alice") {
		if _, err := conn.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	p, err := readMessagePacket(bufio.NewReader(conn), 0)
	if err != nil {
		t.Fatalf("no bind response: %v", err)
	}
	if !bytes.Equal(p.bytes, bindSuccess(3)) {
		t.Fatalf("got response %x, want %x", p.bytes, bindSuccess(3))
	}
}
