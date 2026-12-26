package soar

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
)

// Probe tests whether a resolver carries the tunnel, for a caller that picks the resolvers itself
// (a pool the client sees as one resolver): it is the client's own handshake, so only a resolver
// that forwards the zone's queries to the server and brings its signed answer back passes. One that
// hijacks DNS answers ordinary names, and the tunnel's with nothing.
type Probe struct {
	z     zone
	key   ed25519.PublicKey
	eph   *ecdh.PrivateKey
	hello []byte
}

// NewProbe makes a probe for the server of zone. Every query of one probe is the same handshake,
// which the server answers alike, so testing many resolvers takes one session of the server.
func NewProbe(zoneName string, serverKey ed25519.PublicKey) (*Probe, error) {
	z, err := parseZone(zoneName)
	if err != nil {
		return nil, err
	}
	if len(serverKey) != ed25519.PublicKeySize {
		return nil, errors.New("soar: bad server key")
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Probe{z: z, key: serverKey, eph: eph, hello: append(make([]byte, 2, 2+pubLen), eph.PublicKey().Bytes()...)}, nil
}

// Query is the DNS query to send, asking for TXT records, or for AAAA records, which the client
// uses where a resolver refuses TXT.
func (p *Probe) Query(aaaa bool) []byte {
	qtype := uint16(typeTXT)
	if aaaa {
		qtype = typeAAAA
	}
	var txn [2]byte
	rand.Read(txn[:])
	return appendQuery(nil, uint16(txn[0])<<8|uint16(txn[1]), p.hello, p.z, qtype, 1232)
}

// Check is nil when answer is the server's to query.
func (p *Probe) Check(query, answer []byte) error {
	a, err := parseAnswer(answer)
	if err != nil {
		return err
	}
	end, err := skipName(query, hdrLen)
	if err != nil || !bytes.EqualFold(a.question, query[hdrLen:end+4]) {
		return errDNS
	}
	if a.rcode != rcodeOK || a.tc || !a.hasTXT {
		return errors.New("soar: the resolver did not bring an answer of the server")
	}
	_, _, _, err = clientFinish(p.key, p.eph, a.txt)
	return err
}
