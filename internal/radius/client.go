package radius

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"
)

// ErrTimeout is returned when no valid response arrives after every
// retransmission. RADIUS runs over UDP, so silence — not an error packet —
// is how a dead or wrong-secret server usually presents.
var ErrTimeout = errors.New("no valid RADIUS response before timeout")

// Client is a RADIUS client bound to one server and shared secret. It is
// safe for sequential use; run one Client (or one socket) per goroutine
// for concurrent requests, as identifiers are matched per socket.
type Client struct {
	Conn       PacketConn
	ServerAddr net.Addr
	Secret     string
	// Timeout is the wait for the first response; each retransmission
	// doubles it. Zero means 3 seconds.
	Timeout time.Duration
	// Retries is the number of retransmissions after the first send.
	// Zero means 3.
	Retries int
	// Rand supplies Request Authenticators; nil means crypto/rand.
	// Tests inject a deterministic reader.
	Rand io.Reader

	nextID atomic.Uint32
}

func (c *Client) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 3 * time.Second
}

func (c *Client) retries() int {
	if c.Retries > 0 {
		return c.Retries
	}
	return 3
}

func (c *Client) randomAuthenticator() ([16]byte, error) {
	var auth [16]byte
	r := c.Rand
	if r == nil {
		r = rand.Reader
	}
	_, err := io.ReadFull(r, auth[:])
	return auth, err
}

// exchange sends one request datagram and waits for its response,
// retransmitting the identical bytes (same Identifier and Request
// Authenticator, as RFC 2865 §2.5 requires so the server can spot the
// duplicate) with doubling timeouts. Datagrams with the wrong identifier,
// a bad Response Authenticator, or a bad Message-Authenticator are
// silently discarded and the wait continues — they prove nothing about
// the real server.
func (c *Client) exchange(request *Packet, requestAuth [16]byte) (*Packet, error) {
	wire, err := request.Encode()
	if err != nil {
		return nil, err
	}
	wait := c.timeout()
	buf := make([]byte, maxPacketLen)
	for attempt := 0; attempt <= c.retries(); attempt++ {
		if _, err := c.Conn.WriteTo(wire, c.ServerAddr); err != nil {
			return nil, fmt.Errorf("send to %s: %w", c.ServerAddr, err)
		}
		deadline := time.Now().Add(wait)
		for {
			if err := c.Conn.SetReadDeadline(deadline); err != nil {
				return nil, err
			}
			n, _, err := c.Conn.ReadFrom(buf)
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					break // retransmit
				}
				return nil, fmt.Errorf("read response: %w", err)
			}
			resp, err := Decode(buf[:n])
			if err != nil {
				continue // malformed datagram: discard, keep waiting
			}
			if resp.Identifier != request.Identifier {
				continue // someone else's response, or a stray
			}
			if !resp.VerifyResponse(requestAuth, c.Secret) {
				continue // forged, or the server has a different secret
			}
			if resp.HasMessageAuthenticator() {
				if err := resp.VerifyMessageAuthenticator(c.Secret, requestAuth); err != nil {
					continue
				}
			}
			return resp, nil
		}
		wait *= 2
	}
	return nil, ErrTimeout
}

// Authenticate sends an Access-Request for user/password plus any extra
// attributes (NAS-IP-Address, NAS-Port, Service-Type, ...). The returned
// packet is the Access-Accept, Access-Reject or Access-Challenge; check
// its Code. A Message-Authenticator is always included (RFC 3579).
func (c *Client) Authenticate(user, password string, extra []Attribute) (*Packet, error) {
	requestAuth, err := c.randomAuthenticator()
	if err != nil {
		return nil, fmt.Errorf("generate Request Authenticator: %w", err)
	}
	hidden, err := HidePassword(password, c.Secret, requestAuth)
	if err != nil {
		return nil, err
	}
	p := &Packet{
		Code:          CodeAccessRequest,
		Identifier:    byte(c.nextID.Add(1)),
		Authenticator: requestAuth,
	}
	p.AddString(AttrUserName, user)
	p.Add(AttrUserPassword, hidden)
	p.Attributes = append(p.Attributes, extra...)
	if err := p.AddMessageAuthenticator(c.Secret, requestAuth); err != nil {
		return nil, err
	}
	return c.exchange(p, requestAuth)
}

// Account sends an Accounting-Request carrying the given attributes
// (Acct-Status-Type, Acct-Session-Id, User-Name, ...) and returns the
// Accounting-Response. The authenticator is derived from the secret, not
// random (RFC 2866 §3).
func (c *Client) Account(attrs []Attribute) (*Packet, error) {
	p := &Packet{
		Code:       CodeAccountingRequest,
		Identifier: byte(c.nextID.Add(1)),
	}
	p.Attributes = append(p.Attributes, attrs...)
	if err := p.SignAccountingRequest(c.Secret); err != nil {
		return nil, err
	}
	return c.exchange(p, p.Authenticator)
}

// StatusServer sends a Status-Server probe (RFC 5997) and returns the
// response, which is an Access-Accept or Access-Reject depending on the
// server's configuration.
func (c *Client) StatusServer() (*Packet, error) {
	requestAuth, err := c.randomAuthenticator()
	if err != nil {
		return nil, fmt.Errorf("generate Request Authenticator: %w", err)
	}
	p := &Packet{
		Code:          CodeStatusServer,
		Identifier:    byte(c.nextID.Add(1)),
		Authenticator: requestAuth,
	}
	if err := p.AddMessageAuthenticator(c.Secret, requestAuth); err != nil {
		return nil, err
	}
	return c.exchange(p, requestAuth)
}
