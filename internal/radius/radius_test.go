package radius

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func testAuth() [16]byte {
	var a [16]byte
	for i := range a {
		a[i] = byte(i)
	}
	return a
}

func TestCodecRoundTrip(t *testing.T) {
	p := &Packet{Code: CodeAccessRequest, Identifier: 42, Authenticator: testAuth()}
	p.AddString(AttrUserName, "alice")
	p.AddUint32(AttrNASPort, 7)
	if err := p.AddIP(AttrNASIPAddress, net.ParseIP("192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	p.AddString(AttrReplyMessage, "first")
	p.AddString(AttrReplyMessage, "second")
	wire, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if int(wire[2])<<8|int(wire[3]) != len(wire) {
		t.Fatalf("length field %d, datagram %d", int(wire[2])<<8|int(wire[3]), len(wire))
	}
	got, err := Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got.Code != p.Code || got.Identifier != 42 || got.Authenticator != p.Authenticator {
		t.Fatalf("header mismatch: %+v", got)
	}
	if user, ok := got.StringAttr(AttrUserName); !ok || user != "alice" {
		t.Fatalf("User-Name = %q, %v", user, ok)
	}
	if port, ok := got.Uint32Attr(AttrNASPort); !ok || port != 7 {
		t.Fatalf("NAS-Port = %d, %v", port, ok)
	}
	if ip, ok := got.IPAttr(AttrNASIPAddress); !ok || ip.String() != "192.0.2.1" {
		t.Fatalf("NAS-IP-Address = %v, %v", ip, ok)
	}
	messages := got.GetAll(AttrReplyMessage)
	if len(messages) != 2 || string(messages[1].Value) != "second" {
		t.Fatalf("Reply-Message attributes = %v", messages)
	}
}

func TestDecodeRejectsMalformed(t *testing.T) {
	valid := &Packet{Code: CodeAccessRequest, Identifier: 1, Authenticator: testAuth()}
	valid.AddString(AttrUserName, "alice")
	wire, _ := valid.Encode()

	cases := map[string][]byte{
		"empty":              {},
		"short header":       wire[:19],
		"length below hdr":   {1, 1, 0, 19},
		"length over max":    append([]byte{1, 1, 0x10, 0x01}, make([]byte, 16)...),
		"length mismatch":    append(append([]byte{}, wire...), 0),
		"truncated attr hdr": nil,
		"attr length 1":      nil,
		"attr overrun":       nil,
	}
	// Build the attribute-level cases with consistent length fields.
	mk := func(attrs ...byte) []byte {
		length := 20 + len(attrs)
		b := []byte{1, 1, byte(length >> 8), byte(length)}
		b = append(b, make([]byte, 16)...)
		return append(b, attrs...)
	}
	cases["truncated attr hdr"] = mk(AttrUserName)
	cases["attr length 1"] = mk(AttrUserName, 1)
	cases["attr overrun"] = mk(AttrUserName, 10, 'a', 'b')

	for name, data := range cases {
		if _, err := Decode(data); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v, want ErrMalformed", name, err)
		}
	}
}

func TestEncodeRejectsOversize(t *testing.T) {
	p := &Packet{Code: CodeAccessRequest}
	p.Add(AttrReplyMessage, make([]byte, 254))
	if _, err := p.Encode(); err == nil {
		t.Fatal("254-byte attribute value accepted")
	}
	p = &Packet{Code: CodeAccessRequest}
	for i := 0; i < 20; i++ {
		p.Add(AttrReplyMessage, make([]byte, 253))
	}
	if _, err := p.Encode(); err == nil {
		t.Fatal("packet over 4096 bytes accepted")
	}
}

func TestPasswordHidingRoundTrip(t *testing.T) {
	auth := testAuth()
	for _, password := range []string{"", "a", "wonderland", strings.Repeat("x", 16),
		strings.Repeat("y", 17), strings.Repeat("z", 128)} {
		hidden, err := HidePassword(password, "s3cret", auth)
		if err != nil {
			t.Fatalf("len %d: %v", len(password), err)
		}
		if len(hidden)%16 != 0 || len(hidden) == 0 {
			t.Fatalf("len %d: ciphertext %d bytes", len(password), len(hidden))
		}
		got, err := UnhidePassword(hidden, "s3cret", auth)
		if err != nil {
			t.Fatalf("len %d: %v", len(password), err)
		}
		if got != password {
			t.Fatalf("round trip = %q, want %q", got, password)
		}
		// A different secret must not recover the password.
		if password != "" {
			wrong, _ := UnhidePassword(hidden, "wrong", auth)
			if wrong == password {
				t.Fatalf("len %d: wrong secret recovered password", len(password))
			}
		}
	}
	if _, err := HidePassword(strings.Repeat("x", 129), "s", auth); err == nil {
		t.Fatal("129-byte password accepted")
	}
	for _, bad := range [][]byte{{}, make([]byte, 15), make([]byte, 144)} {
		if _, err := UnhidePassword(bad, "s", auth); !errors.Is(err, ErrMalformed) {
			t.Fatalf("ciphertext %d bytes: err = %v", len(bad), err)
		}
	}
}

func TestResponseAuthenticator(t *testing.T) {
	reqAuth := testAuth()
	resp := &Packet{Code: CodeAccessAccept, Identifier: 9}
	resp.AddUint32(AttrSessionTimeout, 3600)
	if err := resp.SignResponse(reqAuth, "s3cret"); err != nil {
		t.Fatal(err)
	}
	if !resp.VerifyResponse(reqAuth, "s3cret") {
		t.Fatal("valid response authenticator rejected")
	}
	if resp.VerifyResponse(reqAuth, "wrong") {
		t.Fatal("wrong secret verified")
	}
	other := testAuth()
	other[0] ^= 0xff
	if resp.VerifyResponse(other, "s3cret") {
		t.Fatal("wrong request authenticator verified")
	}
	resp.Attributes[0].Value[3] ^= 0x01 // tamper after signing
	if resp.VerifyResponse(reqAuth, "s3cret") {
		t.Fatal("tampered attribute verified")
	}
}

func TestAccountingAuthenticator(t *testing.T) {
	p := &Packet{Code: CodeAccountingRequest, Identifier: 3}
	p.AddUint32(AttrAcctStatusType, AcctStart)
	p.AddString(AttrAcctSessionID, "sess-1")
	if err := p.SignAccountingRequest("s3cret"); err != nil {
		t.Fatal(err)
	}
	if !p.VerifyAccountingRequest("s3cret") {
		t.Fatal("valid accounting authenticator rejected")
	}
	if p.VerifyAccountingRequest("wrong") {
		t.Fatal("wrong secret verified")
	}
	p.Identifier++
	if p.VerifyAccountingRequest("s3cret") {
		t.Fatal("tampered identifier verified")
	}
}

func TestMessageAuthenticator(t *testing.T) {
	reqAuth := testAuth()
	req := &Packet{Code: CodeAccessRequest, Identifier: 5, Authenticator: reqAuth}
	req.AddString(AttrUserName, "alice")
	if err := req.AddMessageAuthenticator("s3cret", reqAuth); err != nil {
		t.Fatal(err)
	}
	if err := req.VerifyMessageAuthenticator("s3cret", reqAuth); err != nil {
		t.Fatalf("valid MA rejected: %v", err)
	}
	if err := req.VerifyMessageAuthenticator("wrong", reqAuth); err == nil {
		t.Fatal("MA verified under wrong secret")
	}
	if err := req.AddMessageAuthenticator("s3cret", reqAuth); err == nil {
		t.Fatal("second Message-Authenticator accepted")
	}
	req.Attributes[0].Value[0] ^= 0x01
	if err := req.VerifyMessageAuthenticator("s3cret", reqAuth); err == nil {
		t.Fatal("MA verified after tampering")
	}

	// Response: MA is computed over the *request* authenticator, then the
	// Response Authenticator is signed over everything including the MA.
	resp := &Packet{Code: CodeAccessAccept, Identifier: 5}
	resp.AddUint32(AttrSessionTimeout, 60)
	if err := resp.AddMessageAuthenticator("s3cret", reqAuth); err != nil {
		t.Fatal(err)
	}
	if err := resp.SignResponse(reqAuth, "s3cret"); err != nil {
		t.Fatal(err)
	}
	if !resp.VerifyResponse(reqAuth, "s3cret") {
		t.Fatal("response authenticator invalid with MA present")
	}
	if err := resp.VerifyMessageAuthenticator("s3cret", reqAuth); err != nil {
		t.Fatalf("response MA rejected: %v", err)
	}

	bare := &Packet{Code: CodeAccessRequest}
	if err := bare.VerifyMessageAuthenticator("s", reqAuth); !errors.Is(err, ErrNoMessageAuthenticator) {
		t.Fatalf("missing MA: err = %v", err)
	}
}

func TestVendorSpecific(t *testing.T) {
	p := &Packet{Code: CodeAccessAccept}
	if err := p.AddVendor(311, 1, []byte("MS-CHAP")); err != nil { // Microsoft
		t.Fatal(err)
	}
	if err := p.AddVendor(9, 1, []byte("shell:priv-lvl=15")); err != nil { // Cisco
		t.Fatal(err)
	}
	got, err := p.VendorAttributes()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].VendorID != 311 || string(got[0].Value) != "MS-CHAP" ||
		got[1].VendorID != 9 || got[1].Type != 1 {
		t.Fatalf("vendor attributes = %+v", got)
	}
	broken := &Packet{Code: CodeAccessAccept}
	broken.Add(AttrVendorSpecific, []byte{0, 0, 1}) // short vendor id
	if _, err := broken.VendorAttributes(); !errors.Is(err, ErrMalformed) {
		t.Fatalf("short vendor id: err = %v", err)
	}
	broken.Attributes[0].Value = []byte{0, 0, 0, 9, 1, 50, 'x'} // sub-attr overrun
	if _, err := broken.VendorAttributes(); !errors.Is(err, ErrMalformed) {
		t.Fatalf("sub-attr overrun: err = %v", err)
	}
}

func TestDescribe(t *testing.T) {
	cases := []struct {
		attr Attribute
		want string
	}{
		{Attribute{AttrUserName, []byte("alice")}, `User-Name = "alice"`},
		{Attribute{AttrNASIPAddress, []byte{192, 0, 2, 1}}, "NAS-IP-Address = 192.0.2.1"},
		{Attribute{AttrServiceType, []byte{0, 0, 0, 2}}, "Service-Type = Framed (2)"},
		{Attribute{AttrAcctStatusType, []byte{0, 0, 0, 1}}, "Acct-Status-Type = Start (1)"},
		{Attribute{AttrNASPort, []byte{0, 0, 0, 7}}, "NAS-Port = 7"},
		{Attribute{AttrUserPassword, make([]byte, 16)}, "User-Password = <16 bytes, hidden>"},
		{Attribute{200, []byte{0xab}}, "Attr-200 = 0xab"},
	}
	for _, c := range cases {
		if got := Describe(c.attr); got != c.want {
			t.Errorf("Describe(%d) = %q, want %q", c.attr.Type, got, c.want)
		}
	}
}

// --- server behaviour, driven through Handle directly ---

func accessRequest(t *testing.T, user, password, secret string, withMA bool) []byte {
	t.Helper()
	auth := testAuth()
	hidden, err := HidePassword(password, secret, auth)
	if err != nil {
		t.Fatal(err)
	}
	p := &Packet{Code: CodeAccessRequest, Identifier: 11, Authenticator: auth}
	p.AddString(AttrUserName, user)
	p.Add(AttrUserPassword, hidden)
	if withMA {
		if err := p.AddMessageAuthenticator(secret, auth); err != nil {
			t.Fatal(err)
		}
	}
	wire, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestServerAcceptAndReject(t *testing.T) {
	srv := &Server{
		Secret: "s3cret",
		Users:  map[string]string{"alice": "wonderland"},
		ReplyAttributes: func(user string) []Attribute {
			return []Attribute{{Type: AttrSessionTimeout, Value: []byte{0, 0, 0x0e, 0x10}}}
		},
	}
	from := memAddr("nas-1")

	wire, err := srv.Handle(accessRequest(t, "alice", "wonderland", "s3cret", true), from)
	if err != nil || wire == nil {
		t.Fatalf("accept path: wire=%v err=%v", wire, err)
	}
	resp, err := Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Code != CodeAccessAccept {
		t.Fatalf("code = %s, want Access-Accept", CodeName(resp.Code))
	}
	if !resp.VerifyResponse(testAuth(), "s3cret") {
		t.Fatal("server response authenticator invalid")
	}
	if err := resp.VerifyMessageAuthenticator("s3cret", testAuth()); err != nil {
		t.Fatalf("server did not mirror Message-Authenticator: %v", err)
	}
	if timeout, ok := resp.Uint32Attr(AttrSessionTimeout); !ok || timeout != 3600 {
		t.Fatalf("Session-Timeout = %d, %v", timeout, ok)
	}

	for name, req := range map[string][]byte{
		"wrong password": accessRequest(t, "alice", "nope", "s3cret", true),
		"unknown user":   accessRequest(t, "mallory", "wonderland", "s3cret", true),
	} {
		// Distinct source so duplicate suppression does not mask the result.
		wire, err := srv.Handle(req, memAddr(name))
		if err != nil || wire == nil {
			t.Fatalf("%s: wire=%v err=%v", name, wire, err)
		}
		resp, _ := Decode(wire)
		if resp.Code != CodeAccessReject {
			t.Fatalf("%s: code = %s, want Access-Reject", name, CodeName(resp.Code))
		}
		if msg, _ := resp.StringAttr(AttrReplyMessage); msg != "invalid user name or password" {
			t.Fatalf("%s: Reply-Message = %q (must not reveal which part failed)", name, msg)
		}
	}
	stats := srv.Stats()
	if stats.Accepts != 1 || stats.Rejects != 2 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestServerSilenceCases(t *testing.T) {
	srv := &Server{Secret: "s3cret", Users: map[string]string{"alice": "wonderland"},
		RequireMessageAuthenticator: true}
	from := memAddr("nas-1")

	// Malformed datagram.
	if wire, _ := srv.Handle([]byte{1, 2, 3}, from); wire != nil {
		t.Fatal("malformed datagram got a response")
	}
	// No Message-Authenticator while required.
	if wire, _ := srv.Handle(accessRequest(t, "alice", "wonderland", "s3cret", false), from); wire != nil {
		t.Fatal("request without MA got a response while MA is required")
	}
	// MA computed under the wrong secret.
	if wire, _ := srv.Handle(accessRequest(t, "alice", "wonderland", "wrong", true), from); wire != nil {
		t.Fatal("request with bad MA got a response")
	}
	// A response code is not a request.
	resp := &Packet{Code: CodeAccessAccept, Identifier: 1, Authenticator: testAuth()}
	wire, _ := resp.Encode()
	if out, _ := srv.Handle(wire, from); out != nil {
		t.Fatal("Access-Accept sent to server got a response")
	}
	stats := srv.Stats()
	if stats.Malformed != 2 || stats.BadMessageAuthenticator != 2 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestServerDuplicateSuppression(t *testing.T) {
	accounted := 0
	srv := &Server{
		Secret:       "s3cret",
		Users:        map[string]string{"alice": "wonderland"},
		OnAccounting: func(p *Packet, from net.Addr) { accounted++ },
	}
	from := memAddr("nas-1")

	req := accessRequest(t, "alice", "wonderland", "s3cret", true)
	first, _ := srv.Handle(req, from)
	second, _ := srv.Handle(req, from)
	if first == nil || !bytes.Equal(first, second) {
		t.Fatal("duplicate request did not resend the cached response")
	}
	if got := srv.Stats(); got.Accepts != 1 || got.Duplicates != 1 {
		t.Fatalf("stats = %+v, want one accept and one duplicate", got)
	}

	acct := &Packet{Code: CodeAccountingRequest, Identifier: 21}
	acct.AddUint32(AttrAcctStatusType, AcctStop)
	acct.AddString(AttrAcctSessionID, "sess-9")
	if err := acct.SignAccountingRequest("s3cret"); err != nil {
		t.Fatal(err)
	}
	acctWire, _ := acct.Encode()
	for i := 0; i < 2; i++ {
		out, _ := srv.Handle(acctWire, from)
		resp, err := Decode(out)
		if err != nil || resp.Code != CodeAccountingResponse {
			t.Fatalf("accounting response = %v, %v", resp, err)
		}
		if !resp.VerifyResponse(acct.Authenticator, "s3cret") {
			t.Fatal("accounting response authenticator invalid")
		}
	}
	if accounted != 1 {
		t.Fatalf("accounting handler ran %d times for a duplicated request", accounted)
	}

	// Accounting under the wrong secret: silence.
	bad := &Packet{Code: CodeAccountingRequest, Identifier: 22}
	bad.AddUint32(AttrAcctStatusType, AcctStart)
	_ = bad.SignAccountingRequest("wrong")
	badWire, _ := bad.Encode()
	if out, _ := srv.Handle(badWire, from); out != nil {
		t.Fatal("bad accounting authenticator got a response")
	}
	if srv.Stats().BadAccountingAuth != 1 {
		t.Fatalf("stats = %+v", srv.Stats())
	}
}

// --- client + server over the in-memory network ---

func startPair(t *testing.T, srv *Server) (*Client, *MemHub) {
	t.Helper()
	hub := NewMemHub()
	serverConn := hub.Endpoint("radius-server")
	clientConn := hub.Endpoint("nas")
	go func() { _ = srv.Serve(serverConn) }()
	t.Cleanup(func() { _ = serverConn.Close(); _ = clientConn.Close() })
	client := &Client{
		Conn:       clientConn,
		ServerAddr: hub.Addr("radius-server"),
		Secret:     srv.Secret,
		Timeout:    200 * time.Millisecond,
		Retries:    2,
	}
	return client, hub
}

func TestClientServerEndToEnd(t *testing.T) {
	srv := &Server{Secret: "s3cret", Users: map[string]string{"alice": "wonderland"}}
	client, _ := startPair(t, srv)

	resp, err := client.Authenticate("alice", "wonderland", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Code != CodeAccessAccept {
		t.Fatalf("code = %s, want Access-Accept", CodeName(resp.Code))
	}
	resp, err = client.Authenticate("alice", "wrong-password", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Code != CodeAccessReject {
		t.Fatalf("code = %s, want Access-Reject", CodeName(resp.Code))
	}

	acct := &Packet{}
	acct.AddUint32(AttrAcctStatusType, AcctStart)
	acct.AddString(AttrAcctSessionID, "sess-1")
	acct.AddString(AttrUserName, "alice")
	resp, err = client.Account(acct.Attributes)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Code != CodeAccountingResponse {
		t.Fatalf("code = %s, want Accounting-Response", CodeName(resp.Code))
	}

	resp, err = client.StatusServer()
	if err != nil {
		t.Fatal(err)
	}
	if resp.Code != CodeAccessAccept {
		t.Fatalf("Status-Server code = %s, want Access-Accept", CodeName(resp.Code))
	}
}

// dropFirstConn swallows the first datagram written through it, forcing
// the client to retransmit; it also injects a forged response with a bad
// authenticator ahead of the real one.
type dropFirstConn struct {
	PacketConn
	writes int
	secret string
}

func (d *dropFirstConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	d.writes++
	if d.writes == 1 {
		return len(b), nil // lost on the wire
	}
	return d.PacketConn.WriteTo(b, addr)
}

func TestClientRetransmitsAndIgnoresForged(t *testing.T) {
	srv := &Server{Secret: "s3cret", Users: map[string]string{"alice": "wonderland"}}
	hub := NewMemHub()
	serverConn := hub.Endpoint("radius-server")
	rawClient := hub.Endpoint("nas")
	forger := hub.Endpoint("forger")
	go func() { _ = srv.Serve(serverConn) }()
	defer func() { _ = serverConn.Close(); _ = rawClient.Close(); _ = forger.Close() }()

	// A forged Access-Accept with the right identifier (the client's first
	// request uses identifier 1) but signed under the wrong secret.
	forged := &Packet{Code: CodeAccessAccept, Identifier: 1}
	_ = forged.SignResponse(testAuth(), "attacker-secret")
	forgedWire, _ := forged.Encode()
	go func() {
		time.Sleep(10 * time.Millisecond)
		_, _ = forger.WriteTo(forgedWire, hub.Addr("nas"))
	}()

	client := &Client{
		Conn:       &dropFirstConn{PacketConn: rawClient},
		ServerAddr: hub.Addr("radius-server"),
		Secret:     "s3cret",
		Timeout:    100 * time.Millisecond,
		Retries:    3,
		Rand:       bytes.NewReader(bytes.Repeat([]byte{0}, 16)),
	}
	// Rand of zeroes makes the request authenticator all-zero; the forged
	// packet above was signed over testAuth(), so it cannot verify either
	// way — the point is the client must not accept it and must still
	// complete via retransmission.
	resp, err := client.Authenticate("alice", "wonderland", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Code != CodeAccessAccept {
		t.Fatalf("code = %s, want Access-Accept", CodeName(resp.Code))
	}
}

func TestClientTimeoutWrongSecret(t *testing.T) {
	// Server requires Message-Authenticator; a client with the wrong
	// secret gets silence, which surfaces as ErrTimeout after retries.
	srv := &Server{Secret: "s3cret", Users: map[string]string{"alice": "wonderland"},
		RequireMessageAuthenticator: true}
	client, _ := startPair(t, srv)
	client.Secret = "wrong"
	client.Timeout = 50 * time.Millisecond
	client.Retries = 1
	if _, err := client.Authenticate("alice", "wonderland", nil); !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v, want ErrTimeout", err)
	}
}
