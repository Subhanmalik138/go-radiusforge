// Package radius implements the RADIUS protocol (RFC 2865 authentication,
// RFC 2866 accounting, RFC 3579 Message-Authenticator) from scratch using
// only the Go standard library: a strict wire codec, User-Password hiding,
// response/accounting authenticators, a retransmitting client, and a server
// with duplicate-request response caching.
package radius

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

// Packet codes (RFC 2865 §3, RFC 2866 §3).
const (
	CodeAccessRequest      uint8 = 1
	CodeAccessAccept       uint8 = 2
	CodeAccessReject       uint8 = 3
	CodeAccountingRequest  uint8 = 4
	CodeAccountingResponse uint8 = 5
	CodeAccessChallenge    uint8 = 11
	CodeStatusServer       uint8 = 12
	CodeStatusClient       uint8 = 13
)

// Attribute types used by this package (RFC 2865 §5, RFC 2866 §5, RFC 3579).
const (
	AttrUserName             uint8 = 1
	AttrUserPassword         uint8 = 2
	AttrCHAPPassword         uint8 = 3
	AttrNASIPAddress         uint8 = 4
	AttrNASPort              uint8 = 5
	AttrServiceType          uint8 = 6
	AttrFramedProtocol       uint8 = 7
	AttrFramedIPAddress      uint8 = 8
	AttrFramedIPNetmask      uint8 = 9
	AttrFilterID             uint8 = 11
	AttrFramedMTU            uint8 = 12
	AttrReplyMessage         uint8 = 18
	AttrCallbackNumber       uint8 = 19
	AttrClass                uint8 = 25
	AttrVendorSpecific       uint8 = 26
	AttrSessionTimeout       uint8 = 27
	AttrIdleTimeout          uint8 = 28
	AttrCalledStationID      uint8 = 30
	AttrCallingStationID     uint8 = 31
	AttrNASIdentifier        uint8 = 32
	AttrProxyState           uint8 = 33
	AttrAcctStatusType       uint8 = 40
	AttrAcctDelayTime        uint8 = 41
	AttrAcctInputOctets      uint8 = 42
	AttrAcctOutputOctets     uint8 = 43
	AttrAcctSessionID        uint8 = 44
	AttrAcctAuthentic        uint8 = 45
	AttrAcctSessionTime      uint8 = 46
	AttrAcctInputPackets     uint8 = 47
	AttrAcctOutputPackets    uint8 = 48
	AttrAcctTerminateCause   uint8 = 49
	AttrEventTimestamp       uint8 = 55
	AttrNASPortType          uint8 = 61
	AttrMessageAuthenticator uint8 = 80
	AttrNASPortID            uint8 = 87
	AttrFramedIPv6Address    uint8 = 168
)

const (
	headerLen    = 20
	maxPacketLen = 4096
	maxAttrValue = 253 // 255 length byte minus type and length bytes
)

// ErrMalformed wraps every wire-format rejection so callers can distinguish
// a bad datagram (silently discard, per RFC 2865) from other failures.
var ErrMalformed = errors.New("malformed RADIUS packet")

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

// Attribute is one Type-Length-Value triple. Value excludes the type and
// length bytes.
type Attribute struct {
	Type  uint8
	Value []byte
}

// Packet is a decoded RADIUS packet. Authenticator holds the Request
// Authenticator in requests and the Response Authenticator in responses.
type Packet struct {
	Code          uint8
	Identifier    uint8
	Authenticator [16]byte
	Attributes    []Attribute
}

// CodeName returns the RFC name for a packet code, or "Code-N" if unknown.
func CodeName(code uint8) string {
	switch code {
	case CodeAccessRequest:
		return "Access-Request"
	case CodeAccessAccept:
		return "Access-Accept"
	case CodeAccessReject:
		return "Access-Reject"
	case CodeAccountingRequest:
		return "Accounting-Request"
	case CodeAccountingResponse:
		return "Accounting-Response"
	case CodeAccessChallenge:
		return "Access-Challenge"
	case CodeStatusServer:
		return "Status-Server"
	case CodeStatusClient:
		return "Status-Client"
	default:
		return fmt.Sprintf("Code-%d", code)
	}
}

var attributeNames = map[uint8]string{
	AttrUserName: "User-Name", AttrUserPassword: "User-Password",
	AttrCHAPPassword: "CHAP-Password", AttrNASIPAddress: "NAS-IP-Address",
	AttrNASPort: "NAS-Port", AttrServiceType: "Service-Type",
	AttrFramedProtocol: "Framed-Protocol", AttrFramedIPAddress: "Framed-IP-Address",
	AttrFramedIPNetmask: "Framed-IP-Netmask", AttrFilterID: "Filter-Id",
	AttrFramedMTU: "Framed-MTU", AttrReplyMessage: "Reply-Message",
	AttrCallbackNumber: "Callback-Number", AttrClass: "Class",
	AttrVendorSpecific: "Vendor-Specific", AttrSessionTimeout: "Session-Timeout",
	AttrIdleTimeout: "Idle-Timeout", AttrCalledStationID: "Called-Station-Id",
	AttrCallingStationID: "Calling-Station-Id", AttrNASIdentifier: "NAS-Identifier",
	AttrProxyState: "Proxy-State", AttrAcctStatusType: "Acct-Status-Type",
	AttrAcctDelayTime: "Acct-Delay-Time", AttrAcctInputOctets: "Acct-Input-Octets",
	AttrAcctOutputOctets: "Acct-Output-Octets", AttrAcctSessionID: "Acct-Session-Id",
	AttrAcctAuthentic: "Acct-Authentic", AttrAcctSessionTime: "Acct-Session-Time",
	AttrAcctInputPackets: "Acct-Input-Packets", AttrAcctOutputPackets: "Acct-Output-Packets",
	AttrAcctTerminateCause: "Acct-Terminate-Cause", AttrEventTimestamp: "Event-Timestamp",
	AttrNASPortType: "NAS-Port-Type", AttrMessageAuthenticator: "Message-Authenticator",
	AttrNASPortID: "NAS-Port-Id", AttrFramedIPv6Address: "Framed-IPv6-Address",
}

// AttributeName returns the dictionary name for an attribute type, or
// "Attr-N" for types this package does not know.
func AttributeName(t uint8) string {
	if name, ok := attributeNames[t]; ok {
		return name
	}
	return fmt.Sprintf("Attr-%d", t)
}

// Encode serialises the packet. It rejects attribute values longer than
// 253 bytes and packets longer than the 4096-byte RFC maximum.
func (p *Packet) Encode() ([]byte, error) {
	length := headerLen
	for _, a := range p.Attributes {
		if len(a.Value) > maxAttrValue {
			return nil, fmt.Errorf("%s value is %d bytes, maximum is %d",
				AttributeName(a.Type), len(a.Value), maxAttrValue)
		}
		length += 2 + len(a.Value)
	}
	if length > maxPacketLen {
		return nil, fmt.Errorf("packet is %d bytes, maximum is %d", length, maxPacketLen)
	}
	buf := make([]byte, 0, length)
	buf = append(buf, p.Code, p.Identifier, byte(length>>8), byte(length))
	buf = append(buf, p.Authenticator[:]...)
	for _, a := range p.Attributes {
		buf = append(buf, a.Type, byte(len(a.Value)+2))
		buf = append(buf, a.Value...)
	}
	return buf, nil
}

// Decode parses one datagram strictly: the Length field must cover exactly
// the bytes given, every attribute must fit inside it, and no attribute may
// claim a length below the 2-byte TLV header. Anything else is ErrMalformed
// and, on the wire, should be silently discarded.
func Decode(data []byte) (*Packet, error) {
	if len(data) < headerLen {
		return nil, malformed("datagram is %d bytes, header alone is %d", len(data), headerLen)
	}
	length := int(binary.BigEndian.Uint16(data[2:4]))
	if length < headerLen {
		return nil, malformed("length field %d is below the %d-byte header", length, headerLen)
	}
	if length > maxPacketLen {
		return nil, malformed("length field %d exceeds the %d-byte maximum", length, maxPacketLen)
	}
	if length != len(data) {
		return nil, malformed("length field %d does not match datagram size %d", length, len(data))
	}
	p := &Packet{Code: data[0], Identifier: data[1]}
	copy(p.Authenticator[:], data[4:20])
	rest := data[headerLen:]
	for len(rest) > 0 {
		if len(rest) < 2 {
			return nil, malformed("truncated attribute header at offset %d", length-len(rest))
		}
		attrLen := int(rest[1])
		if attrLen < 2 {
			return nil, malformed("%s claims length %d, minimum is 2", AttributeName(rest[0]), attrLen)
		}
		if attrLen > len(rest) {
			return nil, malformed("%s claims length %d with only %d bytes left",
				AttributeName(rest[0]), attrLen, len(rest))
		}
		value := make([]byte, attrLen-2)
		copy(value, rest[2:attrLen])
		p.Attributes = append(p.Attributes, Attribute{Type: rest[0], Value: value})
		rest = rest[attrLen:]
	}
	return p, nil
}

// Get returns the first attribute of the given type, if any.
func (p *Packet) Get(t uint8) (Attribute, bool) {
	for _, a := range p.Attributes {
		if a.Type == t {
			return a, true
		}
	}
	return Attribute{}, false
}

// GetAll returns every attribute of the given type, in wire order.
func (p *Packet) GetAll(t uint8) []Attribute {
	var out []Attribute
	for _, a := range p.Attributes {
		if a.Type == t {
			out = append(out, a)
		}
	}
	return out
}

// Add appends a raw attribute, copying the value.
func (p *Packet) Add(t uint8, value []byte) {
	v := make([]byte, len(value))
	copy(v, value)
	p.Attributes = append(p.Attributes, Attribute{Type: t, Value: v})
}

// AddString appends a text attribute such as User-Name or Reply-Message.
func (p *Packet) AddString(t uint8, s string) { p.Add(t, []byte(s)) }

// AddUint32 appends a 4-byte integer attribute such as NAS-Port.
func (p *Packet) AddUint32(t uint8, n uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	p.Add(t, b[:])
}

// AddIP appends an IPv4 address attribute such as NAS-IP-Address.
func (p *Packet) AddIP(t uint8, ip net.IP) error {
	ip4 := ip.To4()
	if ip4 == nil {
		return fmt.Errorf("%s needs an IPv4 address, got %s", AttributeName(t), ip)
	}
	p.Add(t, ip4)
	return nil
}

// StringAttr reads a text attribute.
func (p *Packet) StringAttr(t uint8) (string, bool) {
	a, ok := p.Get(t)
	if !ok {
		return "", false
	}
	return string(a.Value), true
}

// Uint32Attr reads a 4-byte integer attribute; ok is false if the attribute
// is absent or has any other length.
func (p *Packet) Uint32Attr(t uint8) (uint32, bool) {
	a, ok := p.Get(t)
	if !ok || len(a.Value) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(a.Value), true
}

// IPAttr reads an IPv4 address attribute.
func (p *Packet) IPAttr(t uint8) (net.IP, bool) {
	a, ok := p.Get(t)
	if !ok || len(a.Value) != 4 {
		return nil, false
	}
	return net.IPv4(a.Value[0], a.Value[1], a.Value[2], a.Value[3]), true
}

// VendorAttribute is one sub-TLV inside a Vendor-Specific attribute
// (RFC 2865 §5.26): a 4-byte vendor enterprise number followed by
// vendor-defined Type-Length-Value triples.
type VendorAttribute struct {
	VendorID uint32
	Type     uint8
	Value    []byte
}

// VendorAttributes parses every Vendor-Specific attribute in the packet.
func (p *Packet) VendorAttributes() ([]VendorAttribute, error) {
	var out []VendorAttribute
	for _, a := range p.GetAll(AttrVendorSpecific) {
		if len(a.Value) < 4 {
			return nil, malformed("Vendor-Specific value is %d bytes, vendor id alone is 4", len(a.Value))
		}
		vendorID := binary.BigEndian.Uint32(a.Value[:4])
		rest := a.Value[4:]
		for len(rest) > 0 {
			if len(rest) < 2 || int(rest[1]) < 2 || int(rest[1]) > len(rest) {
				return nil, malformed("vendor %d sub-attribute overruns its Vendor-Specific value", vendorID)
			}
			n := int(rest[1])
			value := make([]byte, n-2)
			copy(value, rest[2:n])
			out = append(out, VendorAttribute{VendorID: vendorID, Type: rest[0], Value: value})
			rest = rest[n:]
		}
	}
	return out, nil
}

// AddVendor appends one Vendor-Specific attribute carrying a single
// sub-attribute.
func (p *Packet) AddVendor(vendorID uint32, subType uint8, value []byte) error {
	if len(value) > maxAttrValue-6 {
		return fmt.Errorf("vendor sub-attribute value is %d bytes, maximum is %d", len(value), maxAttrValue-6)
	}
	v := make([]byte, 0, 6+len(value))
	var id [4]byte
	binary.BigEndian.PutUint32(id[:], vendorID)
	v = append(v, id[:]...)
	v = append(v, subType, byte(len(value)+2))
	v = append(v, value...)
	p.Add(AttrVendorSpecific, v)
	return nil
}
