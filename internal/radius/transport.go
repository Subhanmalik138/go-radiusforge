package radius

import (
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

// PacketConn is the datagram transport the client and server run over.
// *net.UDPConn satisfies it directly; MemConn satisfies it in memory so
// tests and the demo need no sockets (and no UDP privileges).
type PacketConn interface {
	ReadFrom(b []byte) (n int, addr net.Addr, err error)
	WriteTo(b []byte, addr net.Addr) (n int, err error)
	SetReadDeadline(t time.Time) error
	Close() error
}

type memAddr string

func (a memAddr) Network() string { return "mem" }
func (a memAddr) String() string  { return string(a) }

type memDatagram struct {
	data []byte
	from net.Addr
}

// MemHub is an in-memory datagram network. Endpoints are named; a WriteTo
// delivers a copy into the destination endpoint's queue.
type MemHub struct {
	mu        sync.Mutex
	endpoints map[string]*MemConn
}

// NewMemHub creates an empty in-memory network.
func NewMemHub() *MemHub {
	return &MemHub{endpoints: make(map[string]*MemConn)}
}

// Endpoint registers and returns a named endpoint on the hub. It panics on
// a duplicate name, which is a programming error in tests and demos.
func (h *MemHub) Endpoint(name string) *MemConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.endpoints[name]; exists {
		panic("duplicate mem endpoint " + name)
	}
	c := &MemConn{
		hub:   h,
		addr:  memAddr(name),
		queue: make(chan memDatagram, 64),
		done:  make(chan struct{}),
	}
	h.endpoints[name] = c
	return c
}

// Addr returns the address other endpoints use to reach name.
func (h *MemHub) Addr(name string) net.Addr { return memAddr(name) }

func (h *MemHub) deliver(to net.Addr, d memDatagram) error {
	h.mu.Lock()
	dest, ok := h.endpoints[to.String()]
	h.mu.Unlock()
	if !ok {
		return errors.New("mem: no endpoint named " + to.String())
	}
	select {
	case dest.queue <- d:
		return nil
	case <-dest.done:
		return net.ErrClosed
	}
}

// MemConn is one endpoint on a MemHub.
type MemConn struct {
	hub   *MemHub
	addr  memAddr
	queue chan memDatagram
	done  chan struct{}

	mu       sync.Mutex
	deadline time.Time
	closed   bool
}

// LocalAddr returns this endpoint's address.
func (c *MemConn) LocalAddr() net.Addr { return c.addr }

// ReadFrom waits for the next datagram, honouring the read deadline.
func (c *MemConn) ReadFrom(b []byte) (int, net.Addr, error) {
	c.mu.Lock()
	deadline := c.deadline
	c.mu.Unlock()
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case d := <-c.queue:
		return copy(b, d.data), d.from, nil
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
}

// WriteTo delivers a copy of b to the named endpoint.
func (c *MemConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	data := make([]byte, len(b))
	copy(data, b)
	if err := c.hub.deliver(addr, memDatagram{data: data, from: c.addr}); err != nil {
		return 0, err
	}
	return len(b), nil
}

// SetReadDeadline sets the deadline for future ReadFrom calls; the zero
// time clears it.
func (c *MemConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	return nil
}

// Close shuts the endpoint; pending and future reads fail.
func (c *MemConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	c.closed = true
	close(c.done)
	return nil
}
