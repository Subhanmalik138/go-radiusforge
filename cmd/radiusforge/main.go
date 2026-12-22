// Command radiusforge is a RADIUS (RFC 2865/2866) client, server and
// packet inspector built on the internal/radius package.
//
// Exit codes: 0 success (Access-Accept, Accounting-Response, valid
// packet), 1 Access-Reject or failed check, 2 usage/input error or
// timeout — so `radiusforge auth ...` works directly as a CI/monitoring
// probe.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/Subhanmalik138/go-radiusforge/internal/radius"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "demo":
		return cmdDemo(stdout, stderr)
	case "auth":
		return cmdAuth(args[1:], stdout, stderr)
	case "account":
		return cmdAccount(args[1:], stdout, stderr)
	case "status":
		return cmdStatus(args[1:], stdout, stderr)
	case "serve":
		return cmdServe(args[1:], stdout, stderr)
	case "decode", "check":
		return cmdDecode(args[0], args[1:], stdout, stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `radiusforge — RADIUS (RFC 2865/2866) client, server and packet inspector

Usage:
  radiusforge demo
  radiusforge auth    --server host:port --user NAME [--password PW] [--secret S]
                      [--nas-ip IP] [--nas-port N] [--service-type N] [--json]
  radiusforge account --server host:port --user NAME --session ID
                      [--status start|stop|interim] [--secret S] [--json]
  radiusforge status  --server host:port [--secret S] [--json]
  radiusforge serve   [--addr :1812] [--users users.json] [--secret S]
                      [--require-message-authenticator]
  radiusforge decode  [--hex HEX] [--json]        (reads hex from stdin if no --hex)
  radiusforge check   [--hex HEX] [--secret S] [--request-auth HEX] [--json]

Secrets and passwords can come from the environment instead of flags:
RADIUS_SECRET and RADIUS_PASSWORD. Default ports: 1812 auth, 1813 accounting.

Exit codes: 0 accept/ok, 1 reject or failed check, 2 usage error or timeout.
`)
}

func secretFlag(fs *flag.FlagSet) *string {
	return fs.String("secret", os.Getenv("RADIUS_SECRET"), "shared secret (or RADIUS_SECRET)")
}

type packetJSON struct {
	Code          string   `json:"code"`
	CodeNumber    uint8    `json:"code_number"`
	Identifier    uint8    `json:"identifier"`
	Authenticator string   `json:"authenticator"`
	Attributes    []string `json:"attributes"`
}

func toJSON(p *radius.Packet) packetJSON {
	out := packetJSON{
		Code:          radius.CodeName(p.Code),
		CodeNumber:    p.Code,
		Identifier:    p.Identifier,
		Authenticator: hex.EncodeToString(p.Authenticator[:]),
	}
	for _, a := range p.Attributes {
		out.Attributes = append(out.Attributes, radius.Describe(a))
	}
	if out.Attributes == nil {
		out.Attributes = []string{}
	}
	return out
}

func printPacket(w io.Writer, p *radius.Packet, asJSON bool) {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(toJSON(p))
		return
	}
	fmt.Fprintf(w, "%s (code %d), identifier %d\n", radius.CodeName(p.Code), p.Code, p.Identifier)
	fmt.Fprintf(w, "  Authenticator = %x\n", p.Authenticator)
	for _, a := range p.Attributes {
		fmt.Fprintf(w, "  %s\n", radius.Describe(a))
	}
}

// dialClient resolves the server and opens an unconnected UDP socket
// (a DialUDP-connected socket rejects WriteTo, which the PacketConn
// interface uses). Reply filtering is done by identifier and
// authenticator checks in the client itself.
func dialClient(server, secret string, timeout time.Duration, retries int) (*radius.Client, *net.UDPConn, error) {
	addr, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve %s: %w", server, err)
	}
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, nil, fmt.Errorf("open UDP socket: %w", err)
	}
	client := &radius.Client{
		Conn: conn, ServerAddr: addr, Secret: secret,
		Timeout: timeout, Retries: retries,
	}
	return client, conn, nil
}

func clientFlags(fs *flag.FlagSet) (server, secret *string, timeout *time.Duration, retries *int, asJSON *bool) {
	server = fs.String("server", "127.0.0.1:1812", "RADIUS server host:port")
	secret = secretFlag(fs)
	timeout = fs.Duration("timeout", 3*time.Second, "wait for first response (doubles per retry)")
	retries = fs.Int("retries", 3, "retransmissions after the first send")
	asJSON = fs.Bool("json", false, "print the response packet as JSON")
	return
}

func reportClientError(err error, stderr io.Writer) int {
	if errors.Is(err, radius.ErrTimeout) {
		fmt.Fprintln(stderr, "no valid response: server down, wrong secret, or Message-Authenticator required")
		return 2
	}
	fmt.Fprintln(stderr, err)
	return 2
}

func cmdAuth(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("auth", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server, secret, timeout, retries, asJSON := clientFlags(fs)
	user := fs.String("user", "", "user name (required)")
	password := fs.String("password", os.Getenv("RADIUS_PASSWORD"), "password (or RADIUS_PASSWORD)")
	nasIP := fs.String("nas-ip", "", "NAS-IP-Address to claim")
	nasPort := fs.Int("nas-port", -1, "NAS-Port to claim")
	serviceType := fs.Int("service-type", -1, "Service-Type value (2 = Framed, 6 = Administrative, ...)")
	nasID := fs.String("nas-id", "", "NAS-Identifier to claim")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *user == "" || *secret == "" {
		fmt.Fprintln(stderr, "auth needs --user and a secret (--secret or RADIUS_SECRET)")
		return 2
	}
	var extra []radius.Attribute
	probe := &radius.Packet{}
	if *nasIP != "" {
		ip := net.ParseIP(*nasIP)
		if ip == nil {
			fmt.Fprintf(stderr, "invalid --nas-ip %q\n", *nasIP)
			return 2
		}
		if err := probe.AddIP(radius.AttrNASIPAddress, ip); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	if *nasPort >= 0 {
		probe.AddUint32(radius.AttrNASPort, uint32(*nasPort))
	}
	if *serviceType >= 0 {
		probe.AddUint32(radius.AttrServiceType, uint32(*serviceType))
	}
	if *nasID != "" {
		probe.AddString(radius.AttrNASIdentifier, *nasID)
	}
	extra = probe.Attributes

	client, conn, err := dialClient(*server, *secret, *timeout, *retries)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	defer func() { _ = conn.Close() }()
	resp, err := client.Authenticate(*user, *password, extra)
	if err != nil {
		return reportClientError(err, stderr)
	}
	printPacket(stdout, resp, *asJSON)
	if resp.Code == radius.CodeAccessAccept {
		return 0
	}
	return 1
}

func cmdAccount(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("account", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server, secret, timeout, retries, asJSON := clientFlags(fs)
	// Accounting conventionally lives on the next port; only override the
	// default, not an explicit --server.
	*server = "127.0.0.1:1813"
	user := fs.String("user", "", "user name (required)")
	session := fs.String("session", "", "Acct-Session-Id (required)")
	status := fs.String("status", "start", "start | stop | interim")
	sessionTime := fs.Int("session-time", -1, "Acct-Session-Time seconds (for stop/interim)")
	inputOctets := fs.Int64("input-octets", -1, "Acct-Input-Octets")
	outputOctets := fs.Int64("output-octets", -1, "Acct-Output-Octets")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *user == "" || *session == "" || *secret == "" {
		fmt.Fprintln(stderr, "account needs --user, --session and a secret (--secret or RADIUS_SECRET)")
		return 2
	}
	var statusType uint32
	switch strings.ToLower(*status) {
	case "start":
		statusType = radius.AcctStart
	case "stop":
		statusType = radius.AcctStop
	case "interim":
		statusType = radius.AcctInterimUpdate
	default:
		fmt.Fprintf(stderr, "invalid --status %q (start, stop or interim)\n", *status)
		return 2
	}
	probe := &radius.Packet{}
	probe.AddUint32(radius.AttrAcctStatusType, statusType)
	probe.AddString(radius.AttrAcctSessionID, *session)
	probe.AddString(radius.AttrUserName, *user)
	probe.AddUint32(radius.AttrAcctAuthentic, 1) // RADIUS
	if *sessionTime >= 0 {
		probe.AddUint32(radius.AttrAcctSessionTime, uint32(*sessionTime))
	}
	if *inputOctets >= 0 {
		probe.AddUint32(radius.AttrAcctInputOctets, uint32(*inputOctets))
	}
	if *outputOctets >= 0 {
		probe.AddUint32(radius.AttrAcctOutputOctets, uint32(*outputOctets))
	}

	client, conn, err := dialClient(*server, *secret, *timeout, *retries)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	defer func() { _ = conn.Close() }()
	resp, err := client.Account(probe.Attributes)
	if err != nil {
		return reportClientError(err, stderr)
	}
	printPacket(stdout, resp, *asJSON)
	if resp.Code == radius.CodeAccountingResponse {
		return 0
	}
	return 1
}

func cmdStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server, secret, timeout, retries, asJSON := clientFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *secret == "" {
		fmt.Fprintln(stderr, "status needs a secret (--secret or RADIUS_SECRET)")
		return 2
	}
	client, conn, err := dialClient(*server, *secret, *timeout, *retries)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	defer func() { _ = conn.Close() }()
	resp, err := client.StatusServer()
	if err != nil {
		return reportClientError(err, stderr)
	}
	printPacket(stdout, resp, *asJSON)
	return 0
}

func cmdServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", ":1812", "UDP listen address")
	usersFile := fs.String("users", "", "JSON file mapping user names to passwords")
	secret := secretFlag(fs)
	requireMA := fs.Bool("require-message-authenticator", false,
		"silently drop Access-Requests without a Message-Authenticator")
	sessionTimeout := fs.Int("session-timeout", 3600, "Session-Timeout sent on Access-Accept (0 = omit)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *secret == "" {
		fmt.Fprintln(stderr, "serve needs a secret (--secret or RADIUS_SECRET)")
		return 2
	}
	users := map[string]string{}
	if *usersFile != "" {
		data, err := os.ReadFile(*usersFile)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		if err := json.Unmarshal(data, &users); err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", *usersFile, err)
			return 2
		}
	}
	udpAddr, err := net.ResolveUDPAddr("udp", *addr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	defer func() { _ = conn.Close() }()

	srv := &radius.Server{
		Secret:                      *secret,
		Users:                       users,
		RequireMessageAuthenticator: *requireMA,
		OnAccounting: func(p *radius.Packet, from net.Addr) {
			user, _ := p.StringAttr(radius.AttrUserName)
			session, _ := p.StringAttr(radius.AttrAcctSessionID)
			status, _ := p.Uint32Attr(radius.AttrAcctStatusType)
			fmt.Fprintf(stdout, "accounting from %s: user=%q session=%q status=%s\n",
				from, user, session, radius.EnumName(radius.AttrAcctStatusType, status))
		},
	}
	if *sessionTimeout > 0 {
		srv.ReplyAttributes = func(user string) []radius.Attribute {
			p := &radius.Packet{}
			p.AddUint32(radius.AttrSessionTimeout, uint32(*sessionTimeout))
			return p.Attributes
		}
	}
	fmt.Fprintf(stdout, "radiusforge serving on %s (%d users, Message-Authenticator %s)\n",
		conn.LocalAddr(), len(users), map[bool]string{true: "required", false: "optional"}[*requireMA])
	if err := srv.Serve(conn); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	return 0
}

func readHexInput(flagValue string, stderr io.Writer) ([]byte, bool) {
	text := flagValue
	if text == "" {
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return nil, false
		}
		text = string(data)
	}
	text = strings.Join(strings.Fields(text), "")
	text = strings.TrimPrefix(strings.ToLower(text), "0x")
	data, err := hex.DecodeString(text)
	if err != nil {
		fmt.Fprintf(stderr, "invalid hex: %v\n", err)
		return nil, false
	}
	return data, true
}

func cmdDecode(command string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	hexInput := fs.String("hex", "", "packet as hex (default: read hex from stdin)")
	secret := secretFlag(fs)
	requestAuthHex := fs.String("request-auth", "", "Request Authenticator (hex) the response should verify against")
	asJSON := fs.Bool("json", false, "print as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	data, ok := readHexInput(*hexInput, stderr)
	if !ok {
		return 2
	}
	p, err := radius.Decode(data)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	printPacket(stdout, p, *asJSON)
	if command == "decode" {
		return 0
	}
	// check: verify whichever authenticators the inputs allow.
	verified := false
	if *secret != "" && p.Code == radius.CodeAccountingRequest {
		if !p.VerifyAccountingRequest(*secret) {
			fmt.Fprintln(stderr, "accounting authenticator does not verify under the given secret")
			return 1
		}
		fmt.Fprintln(stdout, "accounting authenticator: OK")
		verified = true
	}
	if *secret != "" && *requestAuthHex != "" {
		raw, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(*requestAuthHex), "0x"))
		if err != nil || len(raw) != 16 {
			fmt.Fprintln(stderr, "--request-auth must be 16 bytes of hex")
			return 2
		}
		var requestAuth [16]byte
		copy(requestAuth[:], raw)
		if !p.VerifyResponse(requestAuth, *secret) {
			fmt.Fprintln(stderr, "response authenticator does not verify")
			return 1
		}
		fmt.Fprintln(stdout, "response authenticator: OK")
		verified = true
		if p.HasMessageAuthenticator() {
			if err := p.VerifyMessageAuthenticator(*secret, requestAuth); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			fmt.Fprintln(stdout, "message-authenticator: OK")
		}
	}
	if !verified {
		fmt.Fprintln(stdout, "structure: OK (pass --secret, and --request-auth for responses, to verify authenticators)")
	}
	return 0
}

func cmdDemo(stdout, stderr io.Writer) int {
	const secret = "demo-secret-do-not-use-in-production"
	hub := radius.NewMemHub()
	serverConn := hub.Endpoint("radius-server")
	clientConn := hub.Endpoint("nas-1")
	defer func() { _ = serverConn.Close(); _ = clientConn.Close() }()

	srv := &radius.Server{
		Secret:                      secret,
		Users:                       map[string]string{"alice": "wonderland", "bob": "builder"},
		RequireMessageAuthenticator: true,
		ReplyAttributes: func(user string) []radius.Attribute {
			p := &radius.Packet{}
			p.AddUint32(radius.AttrSessionTimeout, 3600)
			p.AddUint32(radius.AttrServiceType, 2) // Framed
			return p.Attributes
		},
		OnAccounting: func(p *radius.Packet, from net.Addr) {
			user, _ := p.StringAttr(radius.AttrUserName)
			session, _ := p.StringAttr(radius.AttrAcctSessionID)
			status, _ := p.Uint32Attr(radius.AttrAcctStatusType)
			fmt.Fprintf(stdout, "  server recorded accounting: user=%q session=%q status=%s\n",
				user, session, radius.EnumName(radius.AttrAcctStatusType, status))
		},
	}
	go func() { _ = srv.Serve(serverConn) }()

	client := &radius.Client{
		Conn: clientConn, ServerAddr: hub.Addr("radius-server"), Secret: secret,
		Timeout: time.Second, Retries: 2,
	}
	nas := &radius.Packet{}
	_ = nas.AddIP(radius.AttrNASIPAddress, net.ParseIP("192.0.2.1"))
	nas.AddUint32(radius.AttrNASPort, 7)
	nas.AddString(radius.AttrNASIdentifier, "nas-1")

	steps := []struct {
		label string
		run   func() (*radius.Packet, error)
	}{
		{"alice with the right password", func() (*radius.Packet, error) {
			return client.Authenticate("alice", "wonderland", nas.Attributes)
		}},
		{"alice with a wrong password", func() (*radius.Packet, error) {
			return client.Authenticate("alice", "looking-glass", nas.Attributes)
		}},
		{"accounting Start for alice's session", func() (*radius.Packet, error) {
			p := &radius.Packet{}
			p.AddUint32(radius.AttrAcctStatusType, radius.AcctStart)
			p.AddString(radius.AttrAcctSessionID, "sess-0001")
			p.AddString(radius.AttrUserName, "alice")
			return client.Account(p.Attributes)
		}},
		{"accounting Stop after 1842 seconds", func() (*radius.Packet, error) {
			p := &radius.Packet{}
			p.AddUint32(radius.AttrAcctStatusType, radius.AcctStop)
			p.AddString(radius.AttrAcctSessionID, "sess-0001")
			p.AddString(radius.AttrUserName, "alice")
			p.AddUint32(radius.AttrAcctSessionTime, 1842)
			p.AddUint32(radius.AttrAcctInputOctets, 1048576)
			p.AddUint32(radius.AttrAcctOutputOctets, 5242880)
			return client.Account(p.Attributes)
		}},
		{"Status-Server health probe", func() (*radius.Packet, error) {
			return client.StatusServer()
		}},
	}
	for _, step := range steps {
		fmt.Fprintf(stdout, "%s:\n", step.label)
		resp, err := step.run()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		printPacket(stdout, resp, false)
		fmt.Fprintln(stdout)
	}
	fmt.Fprintf(stdout, "server stats: %+v\n", srv.Stats())
	return 0
}
