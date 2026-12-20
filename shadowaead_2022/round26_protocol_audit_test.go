package shadowaead_2022_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const round26Method = "2022-blake3-aes-128-gcm"

func TestRound26SS2022InvalidRequestDoesNotBurnSalt(t *testing.T) {
	var psk [16]byte
	if _, err := rand.Read(psk[:]); err != nil {
		t.Fatal(err)
	}
	client, err := shadowaead_2022.New(round26Method, [][]byte{psk[:]}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	capture := &round26CaptureConn{}
	if _, err = client.DialConn(capture, M.ParseSocksaddr("example.com:443")); err != nil {
		t.Fatal(err)
	}
	valid := capture.Bytes()
	bad := append([]byte(nil), valid...)
	bad[16+1] ^= 0xff // corrupt the first encrypted chunk after the clear salt

	handler := new(round26SSHandler)
	service, err := shadowaead_2022.NewService(round26Method, psk[:], 500, handler, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err = service.NewConnection(context.Background(), &round26FragmentedConn{Reader: bytes.NewReader(bad), maxRead: 1024}, M.Metadata{}); err == nil {
		t.Fatal("corrupted request was accepted")
	}
	if handler.called {
		t.Fatal("corrupted request reached the handler")
	}
	err = service.NewConnection(context.Background(), &round26FragmentedConn{Reader: bytes.NewReader(valid), maxRead: 1024}, M.Metadata{})
	if err != nil {
		t.Fatalf("valid request was rejected because an unauthenticated request had burned its salt: %v", err)
	}
	if !handler.called {
		t.Fatal("valid request did not reach the handler")
	}
}

func TestRound26SS2022MultiInvalidRequestDoesNotBurnSalt(t *testing.T) {
	var identityPSK, userPSK [16]byte
	if _, err := rand.Read(identityPSK[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(userPSK[:]); err != nil {
		t.Fatal(err)
	}
	client, err := shadowaead_2022.New(round26Method, [][]byte{identityPSK[:], userPSK[:]}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	capture := &round26CaptureConn{}
	if _, err = client.DialConn(capture, M.ParseSocksaddr("example.com:443")); err != nil {
		t.Fatal(err)
	}
	valid := capture.Bytes()
	bad := append([]byte(nil), valid...)
	bad[16+1] ^= 0xff // corrupt the encrypted identity header after the clear salt

	handler := new(round26SSHandler)
	service, err := shadowaead_2022.NewMultiService[int](round26Method, identityPSK[:], 500, handler, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err = service.UpdateUsers([]int{0}, [][]byte{userPSK[:]}); err != nil {
		t.Fatal(err)
	}
	if err = service.NewConnection(context.Background(), &round26FragmentedConn{Reader: bytes.NewReader(bad), maxRead: 1024}, M.Metadata{}); err == nil {
		t.Fatal("corrupted multi-user request was accepted")
	}
	if handler.called {
		t.Fatal("corrupted multi-user request reached the handler")
	}
	err = service.NewConnection(context.Background(), &round26FragmentedConn{Reader: bytes.NewReader(valid), maxRead: 1024}, M.Metadata{})
	if err != nil {
		t.Fatalf("valid multi-user request was rejected because an unauthenticated request had burned its salt: %v", err)
	}
	if !handler.called {
		t.Fatal("valid multi-user request did not reach the handler")
	}
}

type round26SSHandler struct {
	called bool
}

func (h *round26SSHandler) NewConnection(context.Context, net.Conn, M.Metadata) error {
	h.called = true
	return nil
}

func (h *round26SSHandler) NewPacketConnection(context.Context, N.PacketConn, M.Metadata) error {
	h.called = true
	return nil
}

func (h *round26SSHandler) NewError(context.Context, error) {}

type round26CaptureConn struct {
	bytes.Buffer
}

func (c *round26CaptureConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *round26CaptureConn) Close() error                     { return nil }
func (c *round26CaptureConn) LocalAddr() net.Addr              { return round26Addr("local") }
func (c *round26CaptureConn) RemoteAddr() net.Addr             { return round26Addr("remote") }
func (c *round26CaptureConn) SetDeadline(time.Time) error      { return nil }
func (c *round26CaptureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *round26CaptureConn) SetWriteDeadline(time.Time) error { return nil }

type round26FragmentedConn struct {
	*bytes.Reader
	maxRead int
}

func (c *round26FragmentedConn) Read(p []byte) (int, error) {
	if len(p) > c.maxRead {
		p = p[:c.maxRead]
	}
	return c.Reader.Read(p)
}

func (c *round26FragmentedConn) Write(p []byte) (int, error)      { return io.Discard.Write(p) }
func (c *round26FragmentedConn) Close() error                     { return nil }
func (c *round26FragmentedConn) LocalAddr() net.Addr              { return round26Addr("local") }
func (c *round26FragmentedConn) RemoteAddr() net.Addr             { return round26Addr("remote") }
func (c *round26FragmentedConn) SetDeadline(time.Time) error      { return nil }
func (c *round26FragmentedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *round26FragmentedConn) SetWriteDeadline(time.Time) error { return nil }

type round26Addr string

func (a round26Addr) Network() string { return "tcp" }
func (a round26Addr) String() string  { return string(a) }
