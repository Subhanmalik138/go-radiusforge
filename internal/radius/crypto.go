package radius

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

// The shared secret never travels on the wire. Three MD5 constructions in
// RFC 2865/2866 depend on it, plus the HMAC-MD5 Message-Authenticator from
// RFC 3579. MD5 is broken as a general hash; these constructions are kept
// because the protocol mandates them, and the Message-Authenticator exists
// precisely to harden the parts that matter. Do not reuse this pattern in
// new protocols.

// HidePassword encrypts a password for the User-Password attribute
// (RFC 2865 §5.2): pad with zero bytes to a multiple of 16, then XOR each
// block with MD5(secret + previous ciphertext block), seeding the chain
// with the Request Authenticator.
func HidePassword(password, secret string, requestAuth [16]byte) ([]byte, error) {
	if len(password) > 128 {
		return nil, fmt.Errorf("password is %d bytes, maximum is 128", len(password))
	}
	padded := make([]byte, ((len(password)+15)/16)*16)
	if len(padded) == 0 {
		padded = make([]byte, 16)
	}
	copy(padded, password)
	out := make([]byte, len(padded))
	prev := requestAuth[:]
	for i := 0; i < len(padded); i += 16 {
		h := md5.New()
		h.Write([]byte(secret))
		h.Write(prev)
		mask := h.Sum(nil)
		for j := 0; j < 16; j++ {
			out[i+j] = padded[i+j] ^ mask[j]
		}
		prev = out[i : i+16]
	}
	return out, nil
}

// UnhidePassword reverses HidePassword. The ciphertext must be 16..128
// bytes in whole blocks; the plaintext ends at the first zero pad byte.
func UnhidePassword(ciphertext []byte, secret string, requestAuth [16]byte) (string, error) {
	if len(ciphertext) == 0 || len(ciphertext)%16 != 0 || len(ciphertext) > 128 {
		return "", malformed("User-Password is %d bytes, must be a multiple of 16 up to 128", len(ciphertext))
	}
	plain := make([]byte, len(ciphertext))
	prev := requestAuth[:]
	for i := 0; i < len(ciphertext); i += 16 {
		h := md5.New()
		h.Write([]byte(secret))
		h.Write(prev)
		mask := h.Sum(nil)
		for j := 0; j < 16; j++ {
			plain[i+j] = ciphertext[i+j] ^ mask[j]
		}
		prev = ciphertext[i : i+16]
	}
	end := len(plain)
	for i, b := range plain {
		if b == 0 {
			end = i
			break
		}
	}
	return string(plain[:end]), nil
}

func (p *Packet) encodedAttributes() ([]byte, error) {
	full, err := p.Encode()
	if err != nil {
		return nil, err
	}
	return full[headerLen:], nil
}

func (p *Packet) length() int {
	n := headerLen
	for _, a := range p.Attributes {
		n += 2 + len(a.Value)
	}
	return n
}

// SignResponse sets the Response Authenticator (RFC 2865 §3):
// MD5(Code + Identifier + Length + RequestAuth + Attributes + Secret).
// Call it after every attribute — including Message-Authenticator — is in
// place, because the attribute bytes are part of the digest.
func (p *Packet) SignResponse(requestAuth [16]byte, secret string) error {
	attrs, err := p.encodedAttributes()
	if err != nil {
		return err
	}
	h := md5.New()
	h.Write([]byte{p.Code, p.Identifier, byte(p.length() >> 8), byte(p.length())})
	h.Write(requestAuth[:])
	h.Write(attrs)
	h.Write([]byte(secret))
	copy(p.Authenticator[:], h.Sum(nil))
	return nil
}

// VerifyResponse checks the Response Authenticator against the Request
// Authenticator of the request that prompted this packet. A response that
// fails must be silently discarded — it is either forged or from a server
// that does not know the secret.
func (p *Packet) VerifyResponse(requestAuth [16]byte, secret string) bool {
	clone := *p
	if err := clone.SignResponse(requestAuth, secret); err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(clone.Authenticator[:], p.Authenticator[:]) == 1
}

// SignAccountingRequest sets the Accounting Request Authenticator
// (RFC 2866 §3): MD5 over the packet with 16 zero bytes where the
// authenticator will sit, plus the secret. Unlike authentication, the
// accounting authenticator is derived, not random.
func (p *Packet) SignAccountingRequest(secret string) error {
	attrs, err := p.encodedAttributes()
	if err != nil {
		return err
	}
	h := md5.New()
	h.Write([]byte{p.Code, p.Identifier, byte(p.length() >> 8), byte(p.length())})
	h.Write(make([]byte, 16))
	h.Write(attrs)
	h.Write([]byte(secret))
	copy(p.Authenticator[:], h.Sum(nil))
	return nil
}

// VerifyAccountingRequest checks an Accounting-Request authenticator.
func (p *Packet) VerifyAccountingRequest(secret string) bool {
	clone := *p
	if err := clone.SignAccountingRequest(secret); err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(clone.Authenticator[:], p.Authenticator[:]) == 1
}

// ErrNoMessageAuthenticator is returned when a packet carries no
// Message-Authenticator attribute to verify.
var ErrNoMessageAuthenticator = errors.New("packet has no Message-Authenticator attribute")

// messageAuthenticator computes HMAC-MD5(secret) over the whole packet with
// the Message-Authenticator value zeroed and the header Authenticator field
// set to authField (RFC 3579 §3.2). For requests authField is the Request
// Authenticator already in the header; for responses it is the Request
// Authenticator of the original Access-Request, not the Response
// Authenticator the packet will finally carry.
func (p *Packet) messageAuthenticator(secret string, authField [16]byte) ([]byte, error) {
	clone := &Packet{Code: p.Code, Identifier: p.Identifier, Authenticator: authField}
	for _, a := range p.Attributes {
		if a.Type == AttrMessageAuthenticator {
			clone.Add(a.Type, make([]byte, 16))
		} else {
			clone.Add(a.Type, a.Value)
		}
	}
	encoded, err := clone.Encode()
	if err != nil {
		return nil, err
	}
	mac := hmac.New(md5.New, []byte(secret))
	mac.Write(encoded)
	return mac.Sum(nil), nil
}

// AddMessageAuthenticator appends a Message-Authenticator attribute and
// fills it in. authField follows the rule documented on
// messageAuthenticator: pass the packet's own Request Authenticator for a
// request, or the original request's authenticator for a response.
func (p *Packet) AddMessageAuthenticator(secret string, authField [16]byte) error {
	if _, present := p.Get(AttrMessageAuthenticator); present {
		return errors.New("packet already has a Message-Authenticator attribute")
	}
	p.Add(AttrMessageAuthenticator, make([]byte, 16))
	value, err := p.messageAuthenticator(secret, authField)
	if err != nil {
		p.Attributes = p.Attributes[:len(p.Attributes)-1]
		return err
	}
	copy(p.Attributes[len(p.Attributes)-1].Value, value)
	return nil
}

// VerifyMessageAuthenticator checks the Message-Authenticator attribute.
// RFC 3579 requires silently discarding a packet whose value does not
// verify; the BlastRADIUS attack (CVE-2024-3596) is why modern deployments
// insist on this attribute at all.
func (p *Packet) VerifyMessageAuthenticator(secret string, authField [16]byte) error {
	attr, present := p.Get(AttrMessageAuthenticator)
	if !present {
		return ErrNoMessageAuthenticator
	}
	if len(attr.Value) != 16 {
		return malformed("Message-Authenticator is %d bytes, must be 16", len(attr.Value))
	}
	expected, err := p.messageAuthenticator(secret, authField)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(expected, attr.Value) != 1 {
		return errors.New("Message-Authenticator verification failed")
	}
	return nil
}

// HasMessageAuthenticator reports whether the attribute is present.
func (p *Packet) HasMessageAuthenticator() bool {
	_, present := p.Get(AttrMessageAuthenticator)
	return present
}

// AcctStatusType names for the Acct-Status-Type attribute (RFC 2866 §5.1).
const (
	AcctStart         uint32 = 1
	AcctStop          uint32 = 2
	AcctInterimUpdate uint32 = 3
	AcctAccountingOn  uint32 = 7
	AcctAccountingOff uint32 = 8
)

// EnumName renders well-known enumerated attribute values by name for
// display; unknown values render as their number. It returns "" for
// attributes that are not enumerations this package knows.
func EnumName(attrType uint8, value uint32) string {
	names := map[uint8]map[uint32]string{
		AttrServiceType: {
			1: "Login", 2: "Framed", 3: "Callback-Login", 4: "Callback-Framed",
			5: "Outbound", 6: "Administrative", 7: "NAS-Prompt",
			8: "Authenticate-Only", 9: "Callback-NAS-Prompt", 10: "Call-Check",
			11: "Callback-Administrative",
		},
		AttrFramedProtocol: {
			1: "PPP", 2: "SLIP", 3: "ARAP", 4: "Gandalf", 5: "Xylogics",
			6: "X.75-Sync", 7: "GPRS-PDP-Context",
		},
		AttrAcctStatusType: {
			1: "Start", 2: "Stop", 3: "Interim-Update", 7: "Accounting-On",
			8: "Accounting-Off", 9: "Tunnel-Start", 10: "Tunnel-Stop",
			11: "Tunnel-Reject", 12: "Tunnel-Link-Start", 13: "Tunnel-Link-Stop",
			14: "Tunnel-Link-Reject", 15: "Failed",
		},
		AttrNASPortType: {
			0: "Async", 1: "Sync", 2: "ISDN-Sync", 3: "ISDN-Async-V.120",
			4: "ISDN-Async-V.110", 5: "Virtual", 6: "PIAFS", 7: "HDLC-Clear-Channel",
			8: "X.25", 9: "X.75", 10: "G.3-Fax", 11: "SDSL", 12: "ADSL-CAP",
			13: "ADSL-DMT", 14: "IDSL", 15: "Ethernet", 16: "xDSL", 17: "Cable",
			18: "Wireless-Other", 19: "Wireless-802.11",
		},
		AttrAcctTerminateCause: {
			1: "User-Request", 2: "Lost-Carrier", 3: "Lost-Service",
			4: "Idle-Timeout", 5: "Session-Timeout", 6: "Admin-Reset",
			7: "Admin-Reboot", 8: "Port-Error", 9: "NAS-Error", 10: "NAS-Request",
			11: "NAS-Reboot", 12: "Port-Unneeded", 13: "Port-Preempted",
			14: "Port-Suspended", 15: "Service-Unavailable", 16: "Callback",
			17: "User-Error", 18: "Host-Request",
		},
	}
	byValue, ok := names[attrType]
	if !ok {
		return ""
	}
	if name, ok := byValue[value]; ok {
		return name
	}
	return ""
}

// Describe renders one attribute as "Name = value" using the dictionary:
// text for string attributes, dotted quad for IPv4, enum names where known,
// and hex for everything else. User-Password and Message-Authenticator are
// shown as lengths only, never as recoverable bytes.
func Describe(a Attribute) string {
	name := AttributeName(a.Type)
	switch a.Type {
	case AttrUserPassword, AttrMessageAuthenticator, AttrCHAPPassword:
		return fmt.Sprintf("%s = <%d bytes, hidden>", name, len(a.Value))
	case AttrNASIPAddress, AttrFramedIPAddress, AttrFramedIPNetmask:
		if len(a.Value) == 4 {
			return fmt.Sprintf("%s = %d.%d.%d.%d", name, a.Value[0], a.Value[1], a.Value[2], a.Value[3])
		}
	case AttrUserName, AttrReplyMessage, AttrFilterID, AttrNASIdentifier,
		AttrCalledStationID, AttrCallingStationID, AttrAcctSessionID,
		AttrCallbackNumber, AttrNASPortID:
		return fmt.Sprintf("%s = %q", name, string(a.Value))
	case AttrVendorSpecific:
		if len(a.Value) >= 4 {
			return fmt.Sprintf("%s = vendor %d, %d bytes of sub-attributes",
				name, binary.BigEndian.Uint32(a.Value[:4]), len(a.Value)-4)
		}
	}
	if len(a.Value) == 4 {
		n := binary.BigEndian.Uint32(a.Value)
		if enum := EnumName(a.Type, n); enum != "" {
			return fmt.Sprintf("%s = %s (%d)", name, enum, n)
		}
		return fmt.Sprintf("%s = %d", name, n)
	}
	return fmt.Sprintf("%s = 0x%x", name, a.Value)
}
