package radius

import (
	"crypto/subtle"
	"fmt"
	"net"
	"sync"
)

// ServerStats counts what the server has seen. The discard counters matter
// operationally: a rising BadMessageAuthenticator usually means a client
// with the wrong secret, not an attack — but the response is silence
// either way.
type ServerStats struct {
	Received                int
	Malformed               int
	BadMessageAuthenticator int
	BadAccountingAuth       int
	Duplicates              int
	Accepts                 int
	Rejects                 int
	Accounting              int
}

// Server answers Access-Requests against a user table and acknowledges
// Accounting-Requests. It is deliberately small — no EAP, no proxying, no
// per-NAS secrets — but the wire behaviour follows the RFCs: malformed
// datagrams and bad Message-Authenticators get silence, and a duplicate
// request (same source, Identifier and Authenticator) gets the cached
// response resent without re-running authentication, which is what makes
// client retransmission safe.
type Server struct {
	Secret string
	// Users maps user names to clear-text passwords. A real deployment
	// would check a directory or a salted hash store; RADIUS PAP hands
	// the server the clear password either way, which is why the shared
	// secret and the network path need protecting.
	Users map[string]string
	// ReplyAttributes, if set, supplies extra attributes for an
	// Access-Accept (Session-Timeout, Framed-IP-Address, ...).
	ReplyAttributes func(user string) []Attribute
	// OnAccounting, if set, is called with each verified
	// Accounting-Request before the Accounting-Response is sent.
	OnAccounting func(p *Packet, from net.Addr)
	// RequireMessageAuthenticator drops Access-Requests that arrive
	// without a Message-Authenticator (the post-BlastRADIUS default in
	// modern servers).
	RequireMessageAuthenticator bool

	mu    sync.Mutex
	stats ServerStats
	cache map[string][]byte
	order []string
}

const duplicateCacheSize = 256

// Stats returns a snapshot of the server counters.
func (s *Server) Stats() ServerStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

func (s *Server) bump(fn func(*ServerStats)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.stats)
}

// Handle processes one datagram and returns the response bytes, or
// (nil, nil) when the RFC answer is silence. It is pure with respect to
// the network, so tests can drive it directly.
func (s *Server) Handle(data []byte, from net.Addr) ([]byte, error) {
	s.bump(func(st *ServerStats) { st.Received++ })
	req, err := Decode(data)
	if err != nil {
		s.bump(func(st *ServerStats) { st.Malformed++ })
		return nil, nil
	}

	// Duplicate suppression: identical source + Identifier + Authenticator
	// means a retransmission whose original response was lost. Resend the
	// cached bytes; do not authenticate or account twice.
	key := fmt.Sprintf("%s|%d|%d|%x", from, req.Code, req.Identifier, req.Authenticator)
	s.mu.Lock()
	if s.cache == nil {
		s.cache = make(map[string][]byte)
	}
	cached, seen := s.cache[key]
	s.mu.Unlock()
	if seen {
		s.bump(func(st *ServerStats) { st.Duplicates++ })
		return cached, nil
	}

	var resp *Packet
	switch req.Code {
	case CodeAccessRequest, CodeStatusServer:
		resp = s.handleAccess(req)
	case CodeAccountingRequest:
		resp = s.handleAccounting(req, from)
	default:
		// Responses and unknown codes are not requests; stay silent.
		s.bump(func(st *ServerStats) { st.Malformed++ })
		return nil, nil
	}
	if resp == nil {
		return nil, nil
	}
	// Mirror the client's hardening: if it sent a Message-Authenticator,
	// the response carries one too, computed over the request's
	// authenticator per RFC 3579.
	if req.HasMessageAuthenticator() && req.Code != CodeAccountingRequest {
		if err := resp.AddMessageAuthenticator(s.Secret, req.Authenticator); err != nil {
			return nil, err
		}
	}
	if err := resp.SignResponse(req.Authenticator, s.Secret); err != nil {
		return nil, err
	}
	wire, err := resp.Encode()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if len(s.order) >= duplicateCacheSize {
		delete(s.cache, s.order[0])
		s.order = s.order[1:]
	}
	s.cache[key] = wire
	s.order = append(s.order, key)
	s.mu.Unlock()
	return wire, nil
}

func (s *Server) handleAccess(req *Packet) *Packet {
	if req.HasMessageAuthenticator() {
		if err := req.VerifyMessageAuthenticator(s.Secret, req.Authenticator); err != nil {
			s.bump(func(st *ServerStats) { st.BadMessageAuthenticator++ })
			return nil
		}
	} else if s.RequireMessageAuthenticator && req.Code == CodeAccessRequest {
		s.bump(func(st *ServerStats) { st.BadMessageAuthenticator++ })
		return nil
	}
	reject := func(message string) *Packet {
		s.bump(func(st *ServerStats) { st.Rejects++ })
		p := &Packet{Code: CodeAccessReject, Identifier: req.Identifier}
		p.AddString(AttrReplyMessage, message)
		return p
	}
	if req.Code == CodeStatusServer {
		s.bump(func(st *ServerStats) { st.Accepts++ })
		return &Packet{Code: CodeAccessAccept, Identifier: req.Identifier}
	}
	user, ok := req.StringAttr(AttrUserName)
	if !ok || user == "" {
		return reject("missing User-Name")
	}
	hidden, ok := req.Get(AttrUserPassword)
	if !ok {
		return reject("missing User-Password")
	}
	password, err := UnhidePassword(hidden.Value, s.Secret, req.Authenticator)
	if err != nil {
		s.bump(func(st *ServerStats) { st.Malformed++ })
		return nil
	}
	expected, known := s.Users[user]
	// Compare in constant time and run the comparison even for unknown
	// users, so timing does not reveal which names exist. The message is
	// identical either way for the same reason.
	match := subtle.ConstantTimeCompare([]byte(password), []byte(expected)) == 1
	if !known || !match {
		return reject("invalid user name or password")
	}
	s.bump(func(st *ServerStats) { st.Accepts++ })
	p := &Packet{Code: CodeAccessAccept, Identifier: req.Identifier}
	if s.ReplyAttributes != nil {
		p.Attributes = append(p.Attributes, s.ReplyAttributes(user)...)
	}
	return p
}

func (s *Server) handleAccounting(req *Packet, from net.Addr) *Packet {
	if !req.VerifyAccountingRequest(s.Secret) {
		s.bump(func(st *ServerStats) { st.BadAccountingAuth++ })
		return nil
	}
	s.bump(func(st *ServerStats) { st.Accounting++ })
	if s.OnAccounting != nil {
		s.OnAccounting(req, from)
	}
	return &Packet{Code: CodeAccountingResponse, Identifier: req.Identifier}
}

// Serve reads datagrams from conn and answers them until the connection
// fails or is closed. Requests are handled sequentially; RADIUS request
// handling here is CPU-trivial, and sequential handling keeps the
// duplicate cache exact.
func (s *Server) Serve(conn PacketConn) error {
	buf := make([]byte, maxPacketLen)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return err
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		resp, err := s.Handle(data, from)
		if err != nil {
			return err
		}
		if resp == nil {
			continue
		}
		if _, err := conn.WriteTo(resp, from); err != nil {
			return err
		}
	}
}
