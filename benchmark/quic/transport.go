// The QUIC runtime serves the two laboratory agents through a fixed C ABI.
package main

/*
#include <stdint.h>
*/
import "C"

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"runtime/cgo"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/quic-go/quic-go"
)

const (
	bodyLimit  = 1 << 20
	headerSize = 5
	lanes      = 2
	streams    = 4
	deadline   = 5 * time.Second
	reset      = 0x100
)

type tickets struct {
	tls.ClientSessionCache
	ready chan struct{}
	once  sync.Once
}

func (cache *tickets) Put(key string, value *tls.ClientSessionState) {
	cache.ClientSessionCache.Put(key, value)
	if value != nil {
		cache.once.Do(func() { close(cache.ready) })
	}
}

type reply struct {
	body []byte
	err  error
}

type exchange struct {
	slot    int64
	lane    int
	stream  *quic.Stream
	session int
	resumed bool
	body    []byte
	reply   chan reply
}

type endpoint struct {
	ctx       context.Context
	cancel    context.CancelFunc
	tls       *tls.Config
	listener  *quic.Listener
	tickets   *tickets
	workers   sync.WaitGroup
	slots     chan struct{}
	rooms     chan struct{}
	incoming  [lanes]chan *exchange
	sequence  atomic.Int64
	sessions  atomic.Int64
	requests  sync.Map
	lock      sync.Mutex
	client    *quic.Conn
	status    chan struct{}
	lastError error
	dialing   context.CancelFunc
}

func newEndpoint(ca, certificate, key string, server bool) (*endpoint, error) {
	file, err := os.ReadFile(ca)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(file) {
		return nil, errors.New("certificate authority")
	}
	cert, err := tls.LoadX509KeyPair(certificate, key)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"kohmar/q1"},
		Certificates: []tls.Certificate{cert},
	}
	e := &endpoint{
		ctx: ctx, cancel: cancel, tls: tlsConfig,
		slots: make(chan struct{}, streams), rooms: make(chan struct{}, 2),
	}
	if server {
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		tlsConfig.ClientCAs = roots
		for i := range e.incoming {
			e.incoming[i] = make(chan *exchange, streams)
		}
	} else {
		e.tickets = &tickets{ClientSessionCache: tls.NewLRUClientSessionCache(1), ready: make(chan struct{})}
		tlsConfig.RootCAs = roots
		tlsConfig.ServerName = "127.0.0.1"
		tlsConfig.ClientSessionCache = e.tickets
	}
	return e, nil
}

func settings() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:           deadline,
		MaxIdleTimeout:                 10 * time.Second,
		MaxIncomingStreams:             streams,
		MaxIncomingUniStreams:          -1,
		InitialStreamReceiveWindow:     2 * bodyLimit,
		MaxStreamReceiveWindow:         2 * bodyLimit,
		InitialConnectionReceiveWindow: 4 * bodyLimit,
		MaxConnectionReceiveWindow:     4 * bodyLimit,
	}
}

func validLane(lane int) bool { return lane >= 1 && lane <= lanes }
func validBody(size int) bool { return size >= 2 && size <= bodyLimit }
func abort(stream *quic.Stream) {
	stream.CancelRead(reset)
	stream.CancelWrite(reset)
}

func writeFrame(stream *quic.Stream, lane int, body []byte) error {
	frame := make([]byte, headerSize+len(body))
	frame[0] = byte(lane)
	binary.BigEndian.PutUint32(frame[1:], uint32(len(body)))
	copy(frame[headerSize:], body)
	written, err := stream.Write(frame)
	if err != nil {
		return err
	}
	if written != len(frame) {
		return io.ErrShortWrite
	}
	return stream.Close()
}

func readFrame(stream *quic.Stream) (int, []byte, error) {
	var header [headerSize]byte
	if _, err := io.ReadFull(stream, header[:]); err != nil {
		return 0, nil, err
	}
	lane, size := int(header[0]), int(binary.BigEndian.Uint32(header[1:]))
	if !validLane(lane) || !validBody(size) {
		return 0, nil, errors.New("stream frame")
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(stream, body); err != nil {
		return 0, nil, err
	}
	var extra [1]byte
	if _, err := io.ReadFull(stream, extra[:]); err != io.EOF {
		return 0, nil, errors.New("expected stream end")
	}
	return lane, body, nil
}

func (e *endpoint) release(id int64) *exchange {
	value, found := e.requests.LoadAndDelete(id)
	if !found {
		return nil
	}
	<-e.slots
	return value.(*exchange)
}

func (e *endpoint) listen() {
	defer e.workers.Done()
	for {
		connection, err := e.listener.Accept(e.ctx)
		if err != nil {
			return
		}
		select {
		case e.rooms <- struct{}{}:
			e.workers.Go(func() { e.accept(connection) })
		default:
			connection.CloseWithError(reset, "connection limit")
		}
	}
}

func (e *endpoint) accept(connection *quic.Conn) {
	defer func() { <-e.rooms }()
	defer connection.CloseWithError(0, "closed")
	serial := int(e.sessions.Add(1))
	resumed := connection.ConnectionState().TLS.DidResume
	for {
		stream, err := connection.AcceptStream(e.ctx)
		if err != nil {
			return
		}
		select {
		case e.slots <- struct{}{}:
			e.workers.Go(func() { e.enqueue(connection.Context(), stream, serial, resumed) })
		default:
			abort(stream)
		}
	}
}

func (e *endpoint) enqueue(ctx context.Context, stream *quic.Stream, serial int, resumed bool) {
	_ = stream.SetDeadline(time.Now().Add(deadline))
	lane, body, err := readFrame(stream)
	if err != nil {
		abort(stream)
		<-e.slots
		return
	}
	x := &exchange{
		slot: e.sequence.Add(1), lane: lane, stream: stream, session: serial, resumed: resumed, body: body,
	}
	e.requests.Store(x.slot, x)
	select {
	case e.incoming[lane-1] <- x:
	case <-ctx.Done():
		if e.release(x.slot) != nil {
			abort(stream)
		}
	}
}

//export kohmar_quic_probe
func kohmar_quic_probe() C.int { return 1 }

//export kohmar_quic_server
func kohmar_quic_server(ca, certificate, key *C.char, port *C.int) C.uintptr_t {
	if port == nil {
		return 0
	}
	e, err := newEndpoint(C.GoString(ca), C.GoString(certificate), C.GoString(key), true)
	if err != nil {
		return 0
	}
	e.listener, err = quic.ListenAddr("127.0.0.1:0", e.tls, settings())
	if err != nil {
		e.cancel()
		return 0
	}
	*port = C.int(e.listener.Addr().(*net.UDPAddr).Port)
	e.workers.Add(1)
	go e.listen()
	return C.uintptr_t(cgo.NewHandle(e))
}

//export kohmar_quic_client
func kohmar_quic_client(ca, certificate, key *C.char) C.uintptr_t {
	e, err := newEndpoint(C.GoString(ca), C.GoString(certificate), C.GoString(key), false)
	if err != nil {
		return 0
	}
	return C.uintptr_t(cgo.NewHandle(e))
}

func owner(handle C.uintptr_t) *endpoint { return cgo.Handle(handle).Value().(*endpoint) }

func wait(channel <-chan struct{}, timeout C.int) bool {
	timer := time.NewTimer(time.Duration(timeout) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-channel:
		return true
	case <-timer.C:
		return false
	}
}

//export kohmar_quic_connect
func kohmar_quic_connect(handle C.uintptr_t, port, resume C.int) C.int {
	if port <= 0 || port > 65535 {
		return 0
	}
	e := owner(handle)
	e.lock.Lock()
	defer e.lock.Unlock()
	if e.tickets == nil || e.dialing != nil || e.client != nil {
		return 0
	}
	tlsConfig := e.tls.Clone()
	if resume == 0 {
		// Still save a ticket from this handshake, but start with an empty cache.
		e.tickets = &tickets{ClientSessionCache: tls.NewLRUClientSessionCache(1), ready: make(chan struct{})}
		e.tls.ClientSessionCache = e.tickets
		tlsConfig.ClientSessionCache = e.tickets
	}
	status := make(chan struct{})
	ctx, cancel := context.WithTimeout(e.ctx, deadline)
	e.status, e.dialing, e.lastError = status, cancel, nil
	e.workers.Go(func() {
		defer cancel()
		connection, err := quic.DialAddr(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))), tlsConfig, settings())
		e.lock.Lock()
		defer e.lock.Unlock()
		e.client, e.dialing, e.lastError = connection, nil, err
		if err == nil {
			e.sessions.Add(1)
		}
		close(status)
	})
	return 1
}

//export kohmar_quic_connected
func kohmar_quic_connected(handle C.uintptr_t, timeout C.int, session, resumed *C.int) C.int {
	e := owner(handle)
	e.lock.Lock()
	status := e.status
	e.lock.Unlock()
	if status == nil || session == nil || resumed == nil {
		return -1
	}
	if !wait(status, timeout) {
		return 0
	}
	e.lock.Lock()
	defer e.lock.Unlock()
	if e.lastError != nil || e.client == nil || e.client.Context().Err() != nil {
		return -1
	}
	*session = C.int(e.sessions.Load())
	*resumed = 0
	if e.client.ConnectionState().TLS.DidResume {
		*resumed = 1
	}
	return 1
}

//export kohmar_quic_ticket_ready
func kohmar_quic_ticket_ready(handle C.uintptr_t, timeout C.int) C.int {
	e := owner(handle)
	e.lock.Lock()
	cache := e.tickets
	e.lock.Unlock()
	if cache != nil && wait(cache.ready, timeout) {
		return 1
	}
	return 0
}

//export kohmar_quic_disconnect
func kohmar_quic_disconnect(handle C.uintptr_t) {
	e := owner(handle)
	e.lock.Lock()
	if e.dialing != nil {
		e.dialing()
	}
	connection := e.client
	e.client = nil
	e.lock.Unlock()
	if connection != nil {
		connection.CloseWithError(0, "closed")
	}
}

//export kohmar_quic_request
func kohmar_quic_request(handle C.uintptr_t, lane C.int, data unsafe.Pointer, size C.int) C.int64_t {
	if !validLane(int(lane)) || data == nil || !validBody(int(size)) {
		return -1
	}
	e := owner(handle)
	e.lock.Lock()
	connection := e.client
	e.lock.Unlock()
	if connection == nil {
		return -1
	}
	select {
	case e.slots <- struct{}{}:
	default:
		return -1
	}
	expires := time.Now().Add(deadline)
	ctx, cancel := context.WithDeadline(connection.Context(), expires)
	defer cancel()
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		<-e.slots
		return -1
	}
	_ = stream.SetDeadline(expires)
	if err = writeFrame(stream, int(lane), C.GoBytes(data, size)); err != nil {
		abort(stream)
		<-e.slots
		return -1
	}
	x := &exchange{slot: e.sequence.Add(1), lane: int(lane), stream: stream, reply: make(chan reply, 1)}
	e.requests.Store(x.slot, x)
	e.workers.Go(func() {
		path, body, err := readFrame(stream)
		if err == nil && path != int(lane) {
			err = errors.New("reply lane")
		}
		x.reply <- reply{body: body, err: err}
	})
	return C.int64_t(x.slot)
}

func output(destination unsafe.Pointer, capacity C.int, body []byte) C.int {
	if destination == nil || capacity < C.int(len(body)) {
		return -1
	}
	copy(unsafe.Slice((*byte)(destination), len(body)), body)
	return C.int(len(body))
}

//export kohmar_quic_reply
func kohmar_quic_reply(handle C.uintptr_t, request C.int64_t, destination unsafe.Pointer, capacity, timeout C.int, streamID *C.int64_t) C.int {
	e := owner(handle)
	value, found := e.requests.Load(int64(request))
	if !found || streamID == nil {
		return -1
	}
	x := value.(*exchange)
	timer := time.NewTimer(time.Duration(timeout) * time.Millisecond)
	defer timer.Stop()
	select {
	case result := <-x.reply:
		e.release(x.slot)
		if result.err != nil {
			abort(x.stream)
			return -1
		}
		*streamID = C.int64_t(x.stream.StreamID())
		return output(destination, capacity, result.body)
	case <-timer.C:
		return 0
	}
}

//export kohmar_quic_receive
func kohmar_quic_receive(handle C.uintptr_t, lane C.int, destination unsafe.Pointer, capacity, timeout C.int,
	request, streamID *C.int64_t, session, resumed *C.int) C.int {
	e := owner(handle)
	if e.listener == nil || !validLane(int(lane)) || request == nil || streamID == nil || session == nil || resumed == nil {
		return -1
	}
	timer := time.NewTimer(time.Duration(timeout) * time.Millisecond)
	defer timer.Stop()
	select {
	case x := <-e.incoming[lane-1]:
		*request, *streamID, *session = C.int64_t(x.slot), C.int64_t(x.stream.StreamID()), C.int(x.session)
		*resumed = 0
		if x.resumed {
			*resumed = 1
		}
		bytes := output(destination, capacity, x.body)
		x.body = nil
		if bytes < 0 {
			kohmar_quic_abort(handle, *request)
		}
		return bytes
	case <-timer.C:
		return 0
	}
}

//export kohmar_quic_respond
func kohmar_quic_respond(handle C.uintptr_t, request C.int64_t, body unsafe.Pointer, size C.int) C.int {
	e := owner(handle)
	x := e.release(int64(request))
	if x == nil {
		return 0
	}
	if body == nil || !validBody(int(size)) || writeFrame(x.stream, x.lane, C.GoBytes(body, size)) != nil {
		abort(x.stream)
		return 0
	}
	return 1
}

//export kohmar_quic_abort
func kohmar_quic_abort(handle C.uintptr_t, request C.int64_t) {
	if x := owner(handle).release(int64(request)); x != nil {
		abort(x.stream)
	}
}

//export kohmar_quic_close
func kohmar_quic_close(handle C.uintptr_t) {
	e := owner(handle)
	e.cancel()
	if e.listener != nil {
		_ = e.listener.Close()
	} else {
		kohmar_quic_disconnect(handle)
	}
	e.workers.Wait()
	cgo.Handle(handle).Delete()
}

func main() {}
