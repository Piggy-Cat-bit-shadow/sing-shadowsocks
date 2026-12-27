package shadowaead_2022

import (
	"bytes"
	"context"
	"crypto/aes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const paddingZeroPoison = byte(0xA5)

var paddingZeroTestTime = time.Unix(1700000000, 0)

type paddingZeroMethodSpec struct {
	name    string
	method  string
	pskSize int
}

var paddingZeroMethodSpecs = []paddingZeroMethodSpec{
	{name: "aes-128-gcm", method: "2022-blake3-aes-128-gcm", pskSize: 16},
	{name: "chacha20-poly1305", method: "2022-blake3-chacha20-poly1305", pskSize: 32},
}

func (s paddingZeroMethodSpec) psk() []byte {
	psk := make([]byte, s.pskSize)
	for i := range psk {
		psk[i] = byte(0x31 + i)
	}
	return psk
}

func paddingZeroTime() time.Time {
	return paddingZeroTestTime
}

func paddingZeroNewMethod(t *testing.T, spec paddingZeroMethodSpec) *Method {
	t.Helper()
	method, err := New(spec.method, [][]byte{spec.psk()}, paddingZeroTime)
	if err != nil {
		t.Fatal(err)
	}
	return method.(*Method)
}

// paddingZeroAllocator returns dirty storage every time. It also keeps freed
// slices so successful reuses and capacity shortening can be asserted instead
// of depending on sync.Pool or allocator implementation details.
type paddingZeroAllocator struct {
	free      [][]byte
	gets      int
	puts      int
	reused    int
	shortened int
}

func (a *paddingZeroAllocator) Get(size int) []byte {
	if size <= 0 || size > 65536 {
		return nil
	}
	a.gets++
	var data []byte
	for i := len(a.free) - 1; i >= 0; i-- {
		if cap(a.free[i]) < size {
			continue
		}
		full := a.free[i]
		a.free = append(a.free[:i], a.free[i+1:]...)
		if len(full) > size {
			a.shortened++
		}
		a.reused++
		data = full[:size]
		break
	}
	if data == nil {
		data = make([]byte, size)
	}
	for i := range data {
		data[i] = paddingZeroPoison
	}
	return data
}

func (a *paddingZeroAllocator) Put(data []byte) error {
	if cap(data) == 0 {
		return nil
	}
	a.puts++
	a.free = append(a.free, data[:cap(data)])
	return nil
}

func paddingZeroInstallAllocator(t *testing.T) *paddingZeroAllocator {
	t.Helper()
	previous := buf.DefaultAllocator
	allocator := new(paddingZeroAllocator)
	buf.DefaultAllocator = allocator
	t.Cleanup(func() { buf.DefaultAllocator = previous })
	return allocator
}

// These tests replace the package-global allocator, so they deliberately do
// not call t.Parallel.
func paddingZeroSeedPool(t *testing.T, size int) {
	t.Helper()
	seed := buf.NewSize(size)
	if seed == nil || seed.Cap() != size {
		t.Fatalf("poisoned seed allocation: got %#v, want capacity %d", seed, size)
	}
	seed.Release()
}

type paddingZeroConn struct {
	bytes.Buffer
}

func (c *paddingZeroConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *paddingZeroConn) Close() error             { return nil }
func (c *paddingZeroConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}
func (c *paddingZeroConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 23456}
}
func (c *paddingZeroConn) SetDeadline(time.Time) error      { return nil }
func (c *paddingZeroConn) SetReadDeadline(time.Time) error  { return nil }
func (c *paddingZeroConn) SetWriteDeadline(time.Time) error { return nil }

type paddingZeroPacketSink struct {
	paddingZeroConn
	packets [][]byte
}

func (s *paddingZeroPacketSink) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	s.packets = append(s.packets, append([]byte(nil), buffer.Bytes()...))
	buffer.Release()
	return nil
}

func (s *paddingZeroPacketSink) ReadPacket(*buf.Buffer) (M.Socksaddr, error) {
	return M.Socksaddr{}, io.EOF
}

var _ N.PacketConn = (*paddingZeroPacketSink)(nil)

type paddingZeroHandler struct{}

func (*paddingZeroHandler) NewConnection(context.Context, net.Conn, M.Metadata) error {
	return nil
}

func (*paddingZeroHandler) NewPacketConnection(context.Context, N.PacketConn, M.Metadata) error {
	return nil
}

func (*paddingZeroHandler) NewError(context.Context, error) {}

func paddingZeroCheckPadding(t *testing.T, padding []byte, padded bool) {
	t.Helper()
	if padded && len(padding) == 0 {
		t.Fatal("expected a non-zero padding length")
	}
	if !padded && len(padding) != 0 {
		t.Fatalf("expected a zero padding length, got %d", len(padding))
	}
	for i, value := range padding {
		if value != 0 {
			t.Fatalf("padding byte %d = 0x%02x, want 0x00", i, value)
		}
	}
}

func paddingZeroIncrementNonce(nonce []byte) {
	for i := range nonce {
		nonce[i]++
		if nonce[i] != 0 {
			return
		}
	}
}

func paddingZeroCheckDestination(t *testing.T, got, want M.Socksaddr) {
	t.Helper()
	if got != want {
		t.Fatalf("destination = %v, want %v", got, want)
	}
}

func paddingZeroDecodeRequest(t *testing.T, method *Method, raw []byte, wantPayload []byte, wantDestination M.Socksaddr, padded bool) {
	t.Helper()
	saltLength := method.keySaltLength
	if len(raw) <= saltLength {
		t.Fatalf("request too short: %d bytes, salt is %d", len(raw), saltLength)
	}
	salt := raw[:saltLength]
	key := SessionKey(method.pskList[len(method.pskList)-1], salt, saltLength)
	readCipher, err := method.constructor(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, readCipher.NonceSize())
	rest := raw[saltLength:]

	// The request header uses an external fixed chunk followed by one external
	// variable-length chunk. Neither carries a length prefix on the wire.
	fixedCipherLength := RequestHeaderFixedChunkLength + shadowaead.Overhead
	if len(rest) < fixedCipherLength {
		t.Fatalf("truncated fixed request chunk: have %d, need %d", len(rest), fixedCipherLength)
	}
	fixed, err := readCipher.Open(nil, nonce, rest[:fixedCipherLength], nil)
	if err != nil {
		t.Fatalf("decrypt fixed request chunk: %v", err)
	}
	paddingZeroIncrementNonce(nonce)
	rest = rest[fixedCipherLength:]
	if len(fixed) != RequestHeaderFixedChunkLength {
		t.Fatalf("fixed chunk length = %d, want %d", len(fixed), RequestHeaderFixedChunkLength)
	}
	if fixed[0] != HeaderTypeClient {
		t.Fatalf("header type = %d, want %d", fixed[0], HeaderTypeClient)
	}
	if timestamp := binary.BigEndian.Uint64(fixed[1:9]); timestamp != uint64(paddingZeroTestTime.Unix()) {
		t.Fatalf("timestamp = %d, want %d", timestamp, paddingZeroTestTime.Unix())
	}
	variableLength := int(binary.BigEndian.Uint16(fixed[9:11]))
	if len(rest) != variableLength+shadowaead.Overhead {
		t.Fatalf("request framing changed: remaining ciphertext %d, want %d for declared variable length %d", len(rest), variableLength+shadowaead.Overhead, variableLength)
	}
	variable, err := readCipher.Open(nil, nonce, rest, nil)
	if err != nil {
		t.Fatalf("decrypt variable request chunk: %v", err)
	}
	if len(variable) != variableLength {
		t.Fatalf("variable chunk length = %d, want %d", len(variable), variableLength)
	}

	variableBuffer := buf.As(variable)
	destination, err := M.SocksaddrSerializer.ReadAddrPort(variableBuffer)
	if err != nil {
		t.Fatal(err)
	}
	paddingZeroCheckDestination(t, destination, wantDestination)
	var paddingLength uint16
	if err = binary.Read(variableBuffer, binary.BigEndian, &paddingLength); err != nil {
		t.Fatal(err)
	}
	if int(paddingLength) > variableBuffer.Len() {
		t.Fatalf("padding length %d exceeds remaining variable chunk %d", paddingLength, variableBuffer.Len())
	}
	padding := variableBuffer.Bytes()[:paddingLength]
	paddingZeroCheckPadding(t, append([]byte(nil), padding...), padded)
	if padded && int(paddingLength) > MaxPaddingLength {
		t.Fatalf("request padding length %d exceeds %d", paddingLength, MaxPaddingLength)
	}
	variableBuffer.Advance(int(paddingLength))
	payload := append([]byte(nil), variableBuffer.Bytes()...)
	if !bytes.Equal(payload, wantPayload) {
		t.Fatalf("request payload changed: got %d bytes, want %d", len(payload), len(wantPayload))
	}
	expectedLength := M.SocksaddrSerializer.AddrPortLen(wantDestination) + 2 + int(paddingLength) + len(payload)
	if variableLength != expectedLength {
		t.Fatalf("declared variable length = %d, want %d", variableLength, expectedLength)
	}
}

func paddingZeroDecodeClientPacket(t *testing.T, method *Method, conn *clientPacketConn, raw []byte, wantPayload []byte, wantDestination M.Socksaddr, padded bool) {
	t.Helper()
	var plaintext []byte
	var sessionID, packetID uint64
	var err error
	if method.udpCipher != nil {
		if len(raw) < PacketNonceSize+shadowaead.Overhead {
			t.Fatalf("client packet too short: %d", len(raw))
		}
		plaintext, err = method.udpCipher.Open(nil, raw[:PacketNonceSize], raw[PacketNonceSize:], nil)
		if err != nil {
			t.Fatalf("decrypt client packet: %v", err)
		}
		reader := buf.As(plaintext)
		if err = binary.Read(reader, binary.BigEndian, &sessionID); err != nil {
			t.Fatal(err)
		}
		if err = binary.Read(reader, binary.BigEndian, &packetID); err != nil {
			t.Fatal(err)
		}
		plaintext = reader.Bytes()
	} else {
		if len(raw) < aes.BlockSize+shadowaead.Overhead {
			t.Fatalf("client packet too short: %d", len(raw))
		}
		packetHeader := make([]byte, aes.BlockSize)
		method.udpBlockDecryptCipher.Decrypt(packetHeader, raw[:aes.BlockSize])
		sessionID = binary.BigEndian.Uint64(packetHeader[:8])
		packetID = binary.BigEndian.Uint64(packetHeader[8:16])
		if conn.session.cipher == nil {
			t.Fatal("client session cipher is nil")
		}
		plaintext, err = conn.session.cipher.Open(nil, packetHeader[4:16], raw[aes.BlockSize:], nil)
		if err != nil {
			t.Fatalf("decrypt client packet body: %v", err)
		}
	}
	if sessionID != conn.session.sessionId {
		t.Fatalf("client packet session ID = %d, want %d", sessionID, conn.session.sessionId)
	}
	if packetID != conn.session.packetId {
		t.Fatalf("client packet ID = %d, want %d", packetID, conn.session.packetId)
	}
	reader := buf.As(plaintext)
	headerType, err := reader.ReadByte()
	if err != nil {
		t.Fatal(err)
	}
	if headerType != HeaderTypeClient {
		t.Fatalf("client packet header type = %d, want %d", headerType, HeaderTypeClient)
	}
	var timestamp uint64
	if err = binary.Read(reader, binary.BigEndian, &timestamp); err != nil {
		t.Fatal(err)
	}
	if timestamp != uint64(paddingZeroTestTime.Unix()) {
		t.Fatalf("client packet timestamp = %d, want %d", timestamp, paddingZeroTestTime.Unix())
	}
	var paddingLength uint16
	if err = binary.Read(reader, binary.BigEndian, &paddingLength); err != nil {
		t.Fatal(err)
	}
	if int(paddingLength) > reader.Len() {
		t.Fatalf("padding length %d exceeds remaining packet %d", paddingLength, reader.Len())
	}
	padding := append([]byte(nil), reader.Bytes()[:paddingLength]...)
	paddingZeroCheckPadding(t, padding, padded)
	if padded && int(paddingLength) > MaxPaddingLength-len(wantPayload) {
		t.Fatalf("client packet padding length %d exceeds %d for payload length %d", paddingLength, MaxPaddingLength-len(wantPayload), len(wantPayload))
	}
	reader.Advance(int(paddingLength))
	destination, err := M.SocksaddrSerializer.ReadAddrPort(reader)
	if err != nil {
		t.Fatal(err)
	}
	paddingZeroCheckDestination(t, destination, wantDestination)
	if !bytes.Equal(reader.Bytes(), wantPayload) {
		t.Fatalf("client packet payload changed: got %d bytes, want %d", reader.Len(), len(wantPayload))
	}
}

func paddingZeroDecodeServerPacket(t *testing.T, service *Service, session *serverUDPSession, raw []byte, wantPayload []byte, wantDestination M.Socksaddr, padded bool) {
	t.Helper()
	var plaintext []byte
	var sessionID, packetID uint64
	var err error
	if service.udpCipher != nil {
		if len(raw) < PacketNonceSize+shadowaead.Overhead {
			t.Fatalf("server packet too short: %d", len(raw))
		}
		plaintext, err = service.udpCipher.Open(nil, raw[:PacketNonceSize], raw[PacketNonceSize:], nil)
		if err != nil {
			t.Fatalf("decrypt server packet: %v", err)
		}
		reader := buf.As(plaintext)
		if err = binary.Read(reader, binary.BigEndian, &sessionID); err != nil {
			t.Fatal(err)
		}
		if err = binary.Read(reader, binary.BigEndian, &packetID); err != nil {
			t.Fatal(err)
		}
		plaintext = reader.Bytes()
	} else {
		if len(raw) < aes.BlockSize+shadowaead.Overhead {
			t.Fatalf("server packet too short: %d", len(raw))
		}
		packetHeader := make([]byte, aes.BlockSize)
		service.udpBlockCipher.Decrypt(packetHeader, raw[:aes.BlockSize])
		sessionID = binary.BigEndian.Uint64(packetHeader[:8])
		packetID = binary.BigEndian.Uint64(packetHeader[8:16])
		key := SessionKey(service.psk, packetHeader[:8], service.keySaltLength)
		readCipher, cipherErr := service.constructor(key)
		if cipherErr != nil {
			t.Fatal(cipherErr)
		}
		plaintext, err = readCipher.Open(nil, packetHeader[4:16], raw[aes.BlockSize:], nil)
		if err != nil {
			t.Fatalf("decrypt server packet body: %v", err)
		}
	}
	if sessionID != session.sessionId {
		t.Fatalf("server packet session ID = %d, want %d", sessionID, session.sessionId)
	}
	if packetID != session.packetId {
		t.Fatalf("server packet ID = %d, want %d", packetID, session.packetId)
	}
	reader := buf.As(plaintext)
	headerType, err := reader.ReadByte()
	if err != nil {
		t.Fatal(err)
	}
	if headerType != HeaderTypeServer {
		t.Fatalf("server packet header type = %d, want %d", headerType, HeaderTypeServer)
	}
	var timestamp uint64
	if err = binary.Read(reader, binary.BigEndian, &timestamp); err != nil {
		t.Fatal(err)
	}
	if timestamp != uint64(paddingZeroTestTime.Unix()) {
		t.Fatalf("server packet timestamp = %d, want %d", timestamp, paddingZeroTestTime.Unix())
	}
	var remoteSessionID uint64
	if err = binary.Read(reader, binary.BigEndian, &remoteSessionID); err != nil {
		t.Fatal(err)
	}
	if remoteSessionID != session.remoteSessionId {
		t.Fatalf("server packet remote session ID = %d, want %d", remoteSessionID, session.remoteSessionId)
	}
	var paddingLength uint16
	if err = binary.Read(reader, binary.BigEndian, &paddingLength); err != nil {
		t.Fatal(err)
	}
	if int(paddingLength) > reader.Len() {
		t.Fatalf("padding length %d exceeds remaining packet %d", paddingLength, reader.Len())
	}
	padding := append([]byte(nil), reader.Bytes()[:paddingLength]...)
	paddingZeroCheckPadding(t, padding, padded)
	if padded && int(paddingLength) > MaxPaddingLength-len(wantPayload) {
		t.Fatalf("server packet padding length %d exceeds %d for payload length %d", paddingLength, MaxPaddingLength-len(wantPayload), len(wantPayload))
	}
	reader.Advance(int(paddingLength))
	destination, err := M.SocksaddrSerializer.ReadAddrPort(reader)
	if err != nil {
		t.Fatal(err)
	}
	paddingZeroCheckDestination(t, destination, wantDestination)
	if !bytes.Equal(reader.Bytes(), wantPayload) {
		t.Fatalf("server packet payload changed: got %d bytes, want %d", reader.Len(), len(wantPayload))
	}
}

func paddingZeroCallerBuffer(t *testing.T, allocator *paddingZeroAllocator, headroom int, payload []byte, shortened bool) *buf.Buffer {
	t.Helper()
	gets := allocator.gets
	buffer := buf.NewPacket()
	if allocator.gets != gets+1 {
		t.Fatalf("caller buffer used %d poisoned allocations, want 1", allocator.gets-gets)
	}
	if headroom+len(payload)+64 > buffer.Cap() {
		t.Fatalf("caller buffer capacity %d cannot hold headroom %d and payload %d", buffer.Cap(), headroom, len(payload))
	}
	buffer.Resize(headroom, 0)
	if n, err := buffer.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("write caller payload: n=%d err=%v", n, err)
	}
	if shortened {
		// Give the buffer a longer prior body, shrink its logical length, and
		// leave the freed tail as dirty storage for the padding encoder.
		if _, err := buffer.Write(bytes.Repeat([]byte{0x5A}, 64)); err != nil {
			t.Fatal(err)
		}
		buffer.Truncate(len(payload))
		for i := range buffer.FreeBytes() {
			buffer.FreeBytes()[i] = paddingZeroPoison
		}
	}
	if !bytes.Equal(buffer.Bytes(), payload) {
		t.Fatal("caller buffer payload was not constructed correctly")
	}
	return buffer
}

func TestSS2022PaddingZeroClientRequest(t *testing.T) {
	allocator := paddingZeroInstallAllocator(t)
	destination := M.ParseSocksaddr("example.com:443")
	type testCase struct {
		name      string
		payload   []byte
		padded    bool
		seedReuse bool
	}
	cases := []testCase{
		{name: "padded-small-payload", payload: []byte("S69-3 tcp request"), padded: true},
		{name: "padded-upper-boundary", payload: bytes.Repeat([]byte{0x31}, MaxPaddingLength-1), padded: true},
		{name: "padded-reused-shortened-buffer", payload: []byte("S69-3 reused tcp request"), padded: true, seedReuse: true},
		{name: "zero-boundary", payload: bytes.Repeat([]byte{0x32}, MaxPaddingLength), padded: false},
		{name: "zero-reused-shortened-buffer", payload: bytes.Repeat([]byte{0x33}, MaxPaddingLength), padded: false, seedReuse: true},
	}
	for _, spec := range paddingZeroMethodSpecs {
		t.Run(spec.name, func(t *testing.T) {
			method := paddingZeroNewMethod(t, spec)
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					conn := new(paddingZeroConn)
					client := &clientConn{Method: method, Conn: conn, destination: destination}
					if tc.seedReuse {
						paddingZeroSeedPool(t, 4096)
					}
					gets, reused, shortened := allocator.gets, allocator.reused, allocator.shortened
					if err := client.writeRequest(tc.payload); err != nil {
						t.Fatal(err)
					}
					if allocator.gets <= gets {
						t.Fatal("request encoder did not allocate from the poisoned allocator")
					}
					if tc.seedReuse && (allocator.reused <= reused || allocator.shortened <= shortened) {
						t.Fatalf("request buffer did not reuse and shorten dirty storage: reused %d->%d, shortened %d->%d", reused, allocator.reused, shortened, allocator.shortened)
					}
					paddingZeroDecodeRequest(t, method, append([]byte(nil), conn.Bytes()...), tc.payload, destination, tc.padded)
				})
			}
		})
	}
}

func TestSS2022PaddingZeroClientWritePacket(t *testing.T) {
	allocator := paddingZeroInstallAllocator(t)
	type testCase struct {
		name           string
		payload        []byte
		destination    string
		padded         bool
		shortened      bool
		expectPoolUsed bool
	}
	cases := []testCase{
		{name: "padded-port53", payload: []byte("S69-3 udp dns query"), destination: "1.1.1.1:53", padded: true},
		{name: "padded-port53-reused-shortened", payload: []byte("S69-3 reused udp dns query"), destination: "1.1.1.1:53", padded: true, shortened: true, expectPoolUsed: true},
		{name: "zero-non53-reused-shortened", payload: []byte("S69-3 ordinary udp payload"), destination: "1.1.1.1:443", padded: false, shortened: true, expectPoolUsed: true},
		{name: "zero-boundary-port53-reused-shortened", payload: bytes.Repeat([]byte{0x34}, MaxPaddingLength), destination: "1.1.1.1:53", padded: false, shortened: true, expectPoolUsed: true},
	}
	for _, spec := range paddingZeroMethodSpecs {
		t.Run(spec.name, func(t *testing.T) {
			method := paddingZeroNewMethod(t, spec)
			conn := new(paddingZeroConn)
			client := &clientPacketConn{Method: method, Conn: conn, session: method.newUDPSession()}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					conn.Reset()
					reused := allocator.reused
					buffer := paddingZeroCallerBuffer(t, allocator, client.FrontHeadroom(), tc.payload, tc.shortened)
					if tc.expectPoolUsed && allocator.reused <= reused {
						t.Fatal("caller packet buffer did not reuse freed poisoned storage")
					}
					destination := M.ParseSocksaddr(tc.destination)
					if err := client.WritePacket(buffer, destination); err != nil {
						t.Fatal(err)
					}
					paddingZeroDecodeClientPacket(t, method, client, append([]byte(nil), conn.Bytes()...), tc.payload, destination, tc.padded)
				})
			}
		})
	}
}

func TestSS2022PaddingZeroClientWriteTo(t *testing.T) {
	allocator := paddingZeroInstallAllocator(t)
	type testCase struct {
		name        string
		payload     []byte
		destination string
		padded      bool
		seedReuse   bool
	}
	cases := []testCase{
		{name: "padded-port53", payload: []byte("S69-3 udp dns query"), destination: "1.1.1.1:53", padded: true},
		{name: "padded-reused-shortened-buffer", payload: []byte("S69-3 reused udp dns query"), destination: "1.1.1.1:53", padded: true, seedReuse: true},
		{name: "zero-non53-reused-shortened-buffer", payload: []byte("S69-3 ordinary udp payload"), destination: "1.1.1.1:443", padded: false, seedReuse: true},
		{name: "zero-boundary-port53", payload: bytes.Repeat([]byte{0x35}, MaxPaddingLength), destination: "1.1.1.1:53", padded: false},
	}
	for _, spec := range paddingZeroMethodSpecs {
		t.Run(spec.name, func(t *testing.T) {
			method := paddingZeroNewMethod(t, spec)
			conn := new(paddingZeroConn)
			client := &clientPacketConn{Method: method, Conn: conn, session: method.newUDPSession()}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					conn.Reset()
					if tc.seedReuse {
						paddingZeroSeedPool(t, 4096)
					}
					gets, reused, shortened := allocator.gets, allocator.reused, allocator.shortened
					destination := M.ParseSocksaddr(tc.destination)
					n, err := client.WriteTo(tc.payload, destination.UDPAddr())
					if err != nil {
						t.Fatal(err)
					}
					if n != len(tc.payload) {
						t.Fatalf("WriteTo returned %d, want %d", n, len(tc.payload))
					}
					if allocator.gets <= gets {
						t.Fatal("WriteTo did not allocate from the poisoned allocator")
					}
					if tc.seedReuse && (allocator.reused <= reused || allocator.shortened <= shortened) {
						t.Fatalf("WriteTo buffer did not reuse and shorten dirty storage: reused %d->%d, shortened %d->%d", reused, allocator.reused, shortened, allocator.shortened)
					}
					paddingZeroDecodeClientPacket(t, method, client, append([]byte(nil), conn.Bytes()...), tc.payload, destination, tc.padded)
				})
			}
		})
	}
}

func TestSS2022PaddingZeroServerWritePacket(t *testing.T) {
	allocator := paddingZeroInstallAllocator(t)
	type testCase struct {
		name           string
		payload        []byte
		destination    string
		padded         bool
		shortened      bool
		expectPoolUsed bool
	}
	cases := []testCase{
		{name: "padded-port53", payload: []byte("S69-3 server dns reply"), destination: "8.8.8.8:53", padded: true},
		{name: "padded-port53-reused-shortened", payload: []byte("S69-3 reused server dns reply"), destination: "8.8.8.8:53", padded: true, shortened: true, expectPoolUsed: true},
		{name: "zero-non53-reused-shortened", payload: []byte("S69-3 ordinary server payload"), destination: "8.8.8.8:443", padded: false, shortened: true, expectPoolUsed: true},
		{name: "zero-boundary-port53-reused-shortened", payload: bytes.Repeat([]byte{0x36}, MaxPaddingLength), destination: "8.8.8.8:53", padded: false, shortened: true, expectPoolUsed: true},
	}
	for _, spec := range paddingZeroMethodSpecs {
		t.Run(spec.name, func(t *testing.T) {
			serviceValue, err := NewService(spec.method, spec.psk(), 500, new(paddingZeroHandler), paddingZeroTime)
			if err != nil {
				t.Fatal(err)
			}
			service := serviceValue.(*Service)
			session := service.newUDPSession()
			session.remoteSessionId = 0x0102030405060708
			sink := new(paddingZeroPacketSink)
			writer := &serverPacketWriter{Service: service, source: sink, nat: sink, session: session, udpBlockCipher: service.udpBlockCipher}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					sink.packets = nil
					reused := allocator.reused
					buffer := paddingZeroCallerBuffer(t, allocator, writer.FrontHeadroom(), tc.payload, tc.shortened)
					if tc.expectPoolUsed && allocator.reused <= reused {
						t.Fatal("server caller packet buffer did not reuse freed poisoned storage")
					}
					destination := M.ParseSocksaddr(tc.destination)
					if err = writer.WritePacket(buffer, destination); err != nil {
						t.Fatal(err)
					}
					if len(sink.packets) != 1 {
						t.Fatalf("server packet writes = %d, want 1", len(sink.packets))
					}
					paddingZeroDecodeServerPacket(t, service, session, sink.packets[0], tc.payload, destination, tc.padded)
				})
			}
		})
	}
}
