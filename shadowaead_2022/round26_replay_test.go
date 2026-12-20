package shadowaead_2022_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"
)

func TestRound26SS2022ValidReplayStillRejected(t *testing.T) {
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
	wire := append([]byte(nil), capture.Bytes()...)

	handler := new(round26SSHandler)
	service, err := shadowaead_2022.NewService(round26Method, psk[:], 500, handler, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err = service.NewConnection(context.Background(), &round26FragmentedConn{Reader: bytes.NewReader(wire), maxRead: 1024}, M.Metadata{}); err != nil {
		t.Fatalf("first valid request: %v", err)
	}
	if !handler.called {
		t.Fatal("first valid request did not reach the handler")
	}
	handler.called = false
	err = service.NewConnection(context.Background(), &round26FragmentedConn{Reader: bytes.NewReader(wire), maxRead: 1024}, M.Metadata{})
	if !errors.Is(err, shadowaead_2022.ErrSaltNotUnique) {
		t.Fatalf("replayed valid request: got %v, want ErrSaltNotUnique", err)
	}
	if handler.called {
		t.Fatal("replayed valid request reached the handler")
	}
}

func TestRound26SS2022MultiValidReplayStillRejected(t *testing.T) {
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
	wire := append([]byte(nil), capture.Bytes()...)

	handler := new(round26SSHandler)
	service, err := shadowaead_2022.NewMultiService[int](round26Method, identityPSK[:], 500, handler, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err = service.UpdateUsers([]int{0}, [][]byte{userPSK[:]}); err != nil {
		t.Fatal(err)
	}
	if err = service.NewConnection(context.Background(), &round26FragmentedConn{Reader: bytes.NewReader(wire), maxRead: 1024}, M.Metadata{}); err != nil {
		t.Fatalf("first valid multi-user request: %v", err)
	}
	if !handler.called {
		t.Fatal("first valid multi-user request did not reach the handler")
	}
	handler.called = false
	err = service.NewConnection(context.Background(), &round26FragmentedConn{Reader: bytes.NewReader(wire), maxRead: 1024}, M.Metadata{})
	if !errors.Is(err, shadowaead_2022.ErrSaltNotUnique) {
		t.Fatalf("replayed multi-user request: got %v, want ErrSaltNotUnique", err)
	}
	if handler.called {
		t.Fatal("replayed multi-user request reached the handler")
	}
}
