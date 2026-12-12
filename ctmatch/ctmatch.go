// Package ctmatch follows Certificate Transparency logs directly: it reads
// Static CT API data tiles (and the optional names tiles), extracts the
// names on each certificate and precertificate, and keeps the entries whose
// names fall under a monitored supplier's registered domains.
package ctmatch

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Entry is one TileLeaf, reduced to what matching needs.
type Entry struct {
	Index     uint64 // position in the log
	Timestamp uint64
	Precert   bool
	Cert      []byte // the certificate, or the precertificate for precert entries
	Chain     int    // issuer fingerprints listed
}

func u24(b []byte) int { return int(b[0])<<16 | int(b[1])<<8 | int(b[2]) }

// ParseDataTile reads a data tile: TileLeaf entries back to back. start is
// the index of its first entry (tile number x 256); width is 256 for a full
// tile or W for a partial tile .p/W. The width must come from the path: a
// full tile cut at an entry boundary parses cleanly as a shorter one.
func ParseDataTile(b []byte, start uint64, width int) ([]Entry, error) {
	var out []Entry
	for len(b) > 0 {
		e := Entry{Index: start + uint64(len(out))}
		if len(b) < 10 {
			return out, errors.New("tile: truncated entry header")
		}
		e.Timestamp = binary.BigEndian.Uint64(b)
		typ := binary.BigEndian.Uint16(b[8:])
		b = b[10:]
		switch typ {
		case 0: // x509_entry: ASN.1Cert
			if len(b) < 3 || len(b) < 3+u24(b) {
				return out, errors.New("tile: truncated certificate")
			}
			n := u24(b)
			e.Cert, b = b[3:3+n], b[3+n:]
		case 1: // precert_entry: issuer_key_hash[32], TBSCertificate
			if len(b) < 35 || len(b) < 35+u24(b[32:]) {
				return out, errors.New("tile: truncated precert")
			}
			n := u24(b[32:])
			b = b[35+n:]
			e.Precert = true
		default:
			return out, errors.New("tile: unknown entry type")
		}
		if len(b) < 2 || len(b) < 2+int(binary.BigEndian.Uint16(b)) { // CtExtensions
			return out, errors.New("tile: truncated extensions")
		}
		b = b[2+int(binary.BigEndian.Uint16(b)):]
		if e.Precert { // pre_certificate
			if len(b) < 3 || len(b) < 3+u24(b) {
				return out, errors.New("tile: truncated pre_certificate")
			}
			n := u24(b)
			e.Cert, b = b[3:3+n], b[3+n:]
		}
		if len(b) < 2 { // certificate_chain: fingerprints
			return out, errors.New("tile: truncated chain")
		}
		n := int(binary.BigEndian.Uint16(b))
		if n%32 != 0 || len(b) < 2+n {
			return out, errors.New("tile: bad chain")
		}
		e.Chain, b = n/32, b[2+n:]
		out = append(out, e)
		if len(out) > width {
			return out, errors.New("tile: more entries than its width")
		}
	}
	if len(out) != width {
		return out, fmt.Errorf("tile: %d entries, width %d", len(out), width)
	}
	return out, nil
}

// Names returns the DNS names on a certificate or precertificate.
func Names(der []byte) ([]string, error) {
	c, err := x509.ParseCertificate(der) // a precertificate's poison extension is recorded, not fatal
	if err != nil {
		return nil, err
	}
	names := c.DNSNames
	if len(names) == 0 && c.Subject.CommonName != "" {
		names = []string{c.Subject.CommonName}
	}
	return names, nil
}

// NamesTile reads a names tile: gzip-compressed JSON lines with the SANs of
// each entry in the corresponding data tile.
func NamesTile(r io.Reader) ([][]string, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	var out [][]string
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var t struct{ DNS []string }
		if err := json.Unmarshal(sc.Bytes(), &t); err != nil {
			return out, err
		}
		out = append(out, t.DNS)
	}
	return out, sc.Err()
}

// Matcher holds the registered domains of the monitored suppliers.
type Matcher struct{ owner map[string]string }

func NewMatcher(domains map[string]string) *Matcher {
	m := &Matcher{owner: make(map[string]string, len(domains))}
	for d, s := range domains {
		m.owner[strings.ToLower(strings.TrimSuffix(d, "."))] = s
	}
	return m
}

// Match returns the supplier owning a name, walking its suffixes; a
// wildcard matches as its base name.
func (m *Matcher) Match(name string) (string, bool) {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(name, "*."), "."))
	for {
		if s, ok := m.owner[n]; ok {
			return s, true
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			return "", false
		}
		n = n[i+1:]
	}
}

// Hit is a matched entry.
type Hit struct {
	Index    uint64
	Supplier string
	Name     string
}

// MatchTile parses a data tile and matches every entry.
func (m *Matcher) MatchTile(tile []byte, start uint64, width int) ([]Hit, int, error) {
	es, err := ParseDataTile(tile, start, width)
	if err != nil {
		return nil, 0, err
	}
	var hits []Hit
	bad := 0
	for _, e := range es {
		names, err := Names(e.Cert)
		if err != nil {
			bad++
			continue
		}
		for _, n := range names {
			if s, ok := m.Match(n); ok {
				hits = append(hits, Hit{e.Index, s, n})
				break
			}
		}
	}
	return hits, bad, nil
}

// Marshal builds a data tile from entries (tests and the replay tool).
func Marshal(es []Entry, tbs func(Entry) []byte) []byte {
	var b bytes.Buffer
	p24 := func(n int) { b.Write([]byte{byte(n >> 16), byte(n >> 8), byte(n)}) }
	for _, e := range es {
		binary.Write(&b, binary.BigEndian, e.Timestamp)
		if e.Precert {
			binary.Write(&b, binary.BigEndian, uint16(1))
			b.Write(make([]byte, 32))
			t := tbs(e)
			p24(len(t))
			b.Write(t)
		} else {
			binary.Write(&b, binary.BigEndian, uint16(0))
			p24(len(e.Cert))
			b.Write(e.Cert)
		}
		b.Write([]byte{0, 8, 0, 0, 5, 0, 0, 0, 0, 0}) // leaf_index extension: 8 bytes
		if e.Precert {
			p24(len(e.Cert))
			b.Write(e.Cert)
		}
		binary.Write(&b, binary.BigEndian, uint16(32*e.Chain))
		b.Write(make([]byte, 32*e.Chain))
	}
	return b.Bytes()
}
