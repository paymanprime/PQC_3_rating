// Package swsig reads the signature algorithms suppliers use on what they
// publish: OpenPGP signatures on package repositories and release files,
// X.509 code-signing certificates, Sigstore bundles and Notary Project
// signatures on container images, and the Go checksum database's key. It
// reads algorithms and sizes only; it does not verify signatures, which is
// the publisher's verifier's job, not the rating's.
package swsig

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/paymanprime/rating_pqc/score"
)

// Sig is one signature found, mapped to the rating's key vocabulary.
type Sig struct {
	Format     string    `json:"format"`         // openpgp-v4, openpgp-v6, x509, sigstore-bundle, notation-jws, cosign-tag, go-note
	Alg        int       `json:"alg,omitempty"`  // OpenPGP public-key algorithm ID, when OpenPGP
	Hash       int       `json:"hash,omitempty"` // OpenPGP hash algorithm ID
	Key        score.Key `json:"key"`
	Estimated  bool      `json:"estimated,omitempty"` // key size or curve inferred from the signature's own size
	Confidence float64   `json:"confidence"`
	Detail     string    `json:"detail,omitempty"`
}

// Public-key algorithm IDs: RFC 9580, and RFC 9980 for post-quantum.
var pgpAlg = map[int]string{1: "RSA", 2: "RSA (encrypt)", 3: "RSA (sign)", 16: "Elgamal", 17: "DSA", 18: "ECDH", 19: "ECDSA",
	22: "EdDSALegacy", 25: "X25519", 26: "X448", 27: "Ed25519", 28: "Ed448",
	30: "ML-DSA-65+Ed25519", 31: "ML-DSA-87+Ed448", 32: "SLH-DSA-SHAKE-128s", 33: "SLH-DSA-SHAKE-128f", 34: "SLH-DSA-SHAKE-256s",
	35: "ML-KEM-768+X25519", 36: "ML-KEM-1024+X448"}

var pgpHash = map[int]string{1: "MD5", 2: "SHA-1", 3: "RIPEMD-160", 8: "SHA-256", 9: "SHA-384", 10: "SHA-512", 11: "SHA-224", 12: "SHA3-256", 14: "SHA3-512"}

func AlgName(id int) string {
	if n, ok := pgpAlg[id]; ok {
		return n
	}
	return fmt.Sprintf("unknown(%d)", id)
}

// Dearmor returns the binary content of every ASCII-armored block of the
// given type (for example "PGP SIGNATURE"), checking the CRC-24 when present.
func Dearmor(b []byte, typ string) ([][]byte, error) {
	var out [][]byte
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) != "-----BEGIN "+typ+"-----" {
			continue
		}
		i++
		for i < len(lines) && strings.TrimSpace(lines[i]) != "" && strings.Contains(lines[i], ":") { // armor headers
			i++
		}
		var body strings.Builder
		crc := ""
		for ; i < len(lines); i++ {
			l := strings.TrimSpace(lines[i])
			if l == "-----END "+typ+"-----" {
				break
			}
			if strings.HasPrefix(l, "=") && len(l) == 5 {
				crc = l[1:]
				continue
			}
			body.WriteString(l)
		}
		d, err := base64.StdEncoding.DecodeString(body.String())
		if err != nil {
			return nil, fmt.Errorf("armor: %w", err)
		}
		if crc != "" {
			want, err := base64.StdEncoding.DecodeString(crc)
			if err != nil || len(want) != 3 {
				return nil, errors.New("armor: bad checksum line")
			}
			c := crc24(d)
			if byte(c>>16) != want[0] || byte(c>>8) != want[1] || byte(c) != want[2] {
				return nil, errors.New("armor: checksum mismatch")
			}
		}
		out = append(out, d)
	}
	return out, nil
}

func crc24(d []byte) uint32 {
	c := uint32(0xB704CE)
	for _, x := range d {
		c ^= uint32(x) << 16
		for i := 0; i < 8; i++ {
			c <<= 1
			if c&0x1000000 != 0 {
				c ^= 0x1864CFB
			}
		}
	}
	return c & 0xFFFFFF
}

type packet struct {
	tag  int
	body []byte
}

// packets splits an OpenPGP stream into packets (old and new formats,
// including partial body lengths). Every length is checked.
func packets(b []byte) ([]packet, error) {
	var ps []packet
	for len(b) > 0 {
		h := b[0]
		if h&0x80 == 0 {
			return ps, errors.New("openpgp: not a packet header")
		}
		var tag int
		var body []byte
		if h&0x40 != 0 { // new format
			tag = int(h & 0x3f)
			b = b[1:]
			for {
				if len(b) < 1 {
					return ps, errors.New("openpgp: truncated length")
				}
				var n, hl int
				partial := false
				switch o := int(b[0]); {
				case o < 192:
					n, hl = o, 1
				case o < 224:
					if len(b) < 2 {
						return ps, errors.New("openpgp: truncated length")
					}
					n, hl = (o-192)<<8+int(b[1])+192, 2
				case o == 255:
					if len(b) < 5 {
						return ps, errors.New("openpgp: truncated length")
					}
					n, hl = int(b[1])<<24|int(b[2])<<16|int(b[3])<<8|int(b[4]), 5
				default:
					n, hl, partial = 1<<(o&0x1f), 1, true
				}
				if n < 0 || len(b) < hl+n {
					return ps, errors.New("openpgp: packet longer than input")
				}
				body = append(body, b[hl:hl+n]...)
				b = b[hl+n:]
				if !partial {
					break
				}
			}
		} else { // old format
			tag = int(h>>2) & 0xf
			lt := h & 3
			if lt == 3 {
				body, b = b[1:], nil
			} else {
				ll := 1 << lt
				if len(b) < 1+ll {
					return ps, errors.New("openpgp: truncated length")
				}
				n := 0
				for i := 0; i < ll; i++ {
					n = n<<8 | int(b[1+i])
				}
				if len(b) < 1+ll+n {
					return ps, errors.New("openpgp: packet longer than input")
				}
				body, b = b[1+ll:1+ll+n], b[1+ll+n:]
			}
		}
		ps = append(ps, packet{tag, body})
	}
	return ps, nil
}

func mpiBits(b []byte) (bits int, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, errors.New("openpgp: truncated MPI")
	}
	bits = int(b[0])<<8 | int(b[1])
	n := (bits + 7) / 8
	if len(b) < 2+n {
		return 0, nil, errors.New("openpgp: truncated MPI")
	}
	return bits, b[2+n:], nil
}

func roundRSA(bits int) int { return (bits + 1023) / 1024 * 1024 }

func curveFor(bits int) string {
	switch {
	case bits <= 256:
		return "P-256"
	case bits <= 384:
		return "P-384"
	}
	return "P-521"
}

// keyFor maps an OpenPGP algorithm and its signature fields to a key.
func keyFor(alg, hash int, fields []byte) (score.Key, bool, error) {
	k := score.Key{SHA1: hash == 2}
	switch alg {
	case 1, 3:
		bits, _, err := mpiBits(fields)
		if err != nil {
			return k, false, err
		}
		k.Alg, k.Bits = "rsa", roundRSA(bits)
		return k, true, nil
	case 17:
		k.Alg = "dsa"
	case 19:
		r, rest, err := mpiBits(fields)
		if err != nil {
			return k, false, err
		}
		s, _, err := mpiBits(rest)
		if err != nil {
			return k, false, err
		}
		k.Alg, k.Param = "ecdsa", curveFor(max(r, s))
		return k, true, nil
	case 22: // EdDSALegacy carries either curve; the field sizes tell which
		r, rest, err := mpiBits(fields)
		if err != nil {
			return k, false, err
		}
		s, _, err := mpiBits(rest)
		if err != nil {
			return k, false, err
		}
		k.Alg = "ed25519"
		if max(r, s) > 256 {
			k.Alg = "ed448"
		}
	case 27:
		k.Alg = "ed25519"
	case 28:
		k.Alg = "ed448"
	case 30:
		k.Alg, k.Param = "composite", "ML-DSA-65+Ed25519"
	case 31:
		k.Alg, k.Param = "composite", "ML-DSA-87+Ed448"
	case 32, 33, 34:
		k.Alg, k.Param = "slh-dsa", pgpAlg[alg]
	default:
		return k, false, fmt.Errorf("openpgp: algorithm %s does not sign", AlgName(alg))
	}
	return k, false, nil
}

// ParseSignatures reads every signature packet in an OpenPGP stream.
func ParseSignatures(b []byte) ([]Sig, error) {
	ps, err := packets(b)
	if err != nil {
		return nil, err
	}
	var out []Sig
	for _, p := range ps {
		if p.tag != 2 {
			continue
		}
		s, err := parseSig(p.body)
		if err != nil {
			return out, err
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, errors.New("openpgp: no signature packet")
	}
	return out, nil
}

func parseSig(b []byte) (Sig, error) {
	if len(b) < 1 {
		return Sig{}, errors.New("openpgp: empty signature")
	}
	var alg, hash int
	var fields []byte
	switch v := b[0]; v {
	case 3:
		if len(b) < 19 {
			return Sig{}, errors.New("openpgp: short v3 signature")
		}
		alg, hash, fields = int(b[15]), int(b[16]), b[19:]
	case 4, 5, 6:
		w := 2 // subpacket length width
		if v == 6 {
			w = 4
		}
		if len(b) < 4+w {
			return Sig{}, errors.New("openpgp: short signature")
		}
		alg, hash = int(b[2]), int(b[3])
		r := b[4:]
		for i := 0; i < 2; i++ { // hashed, then unhashed subpackets
			if len(r) < w {
				return Sig{}, errors.New("openpgp: short signature")
			}
			n := 0
			for j := 0; j < w; j++ {
				n = n<<8 | int(r[j])
			}
			if n < 0 || len(r) < w+n {
				return Sig{}, errors.New("openpgp: subpackets longer than signature")
			}
			r = r[w+n:]
		}
		if len(r) < 2 {
			return Sig{}, errors.New("openpgp: short signature")
		}
		r = r[2:] // left 16 bits of the hash
		if v == 6 {
			if len(r) < 1 || len(r) < 1+int(r[0]) {
				return Sig{}, errors.New("openpgp: short salt")
			}
			r = r[1+int(r[0]):]
		}
		fields = r
	default:
		return Sig{}, fmt.Errorf("openpgp: signature version %d", v)
	}
	k, est, err := keyFor(alg, hash, fields)
	if err != nil {
		return Sig{}, err
	}
	f := "openpgp-v4"
	if b[0] == 6 {
		f = "openpgp-v6"
	} else if b[0] == 5 {
		f = "openpgp-v5"
	} else if b[0] == 3 {
		f = "openpgp-v3"
	}
	conf := 1.0
	if est {
		conf = 0.9
	}
	return Sig{Format: f, Alg: alg, Hash: hash, Key: k, Estimated: est, Confidence: conf,
		Detail: AlgName(alg) + " with " + pgpHash[hash]}, nil
}

// ParseKeys reads the public keys and subkeys in a keyring, for the key
// sizes and curves a signature alone cannot show.
func ParseKeys(b []byte) ([]Sig, error) {
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("-----BEGIN")) {
		bs, err := Dearmor(b, "PGP PUBLIC KEY BLOCK")
		if err != nil || len(bs) == 0 {
			return nil, errors.New("openpgp: no armored key block")
		}
		b = bytes.Join(bs, nil)
	}
	ps, err := packets(b)
	if err != nil {
		return nil, err
	}
	var out []Sig
	for _, p := range ps {
		if p.tag != 6 && p.tag != 14 || len(p.body) < 6 {
			continue
		}
		v := p.body[0]
		off := 6 // version, created(4), algorithm
		if v == 5 || v == 6 {
			off = 10 // plus a four-octet key-material length
		}
		if len(p.body) < off {
			continue
		}
		alg := int(p.body[5])
		k := score.Key{}
		switch alg {
		case 1, 3:
			bits, _, err := mpiBits(p.body[off:])
			if err != nil {
				return out, err
			}
			k.Alg, k.Bits = "rsa", bits
		case 17:
			bits, _, _ := mpiBits(p.body[off:])
			k.Alg, k.Bits = "dsa", bits
		case 19: // a curve OID follows
			k.Alg, k.Param = "ecdsa", curveOID(p.body[off:])
		case 22: // EdDSALegacy: the curve OID says which
			k.Alg = "ed25519"
			if curveOID(p.body[off:]) == "Ed448" {
				k.Alg = "ed448"
			}
		default:
			kk, _, err := keyFor(alg, 0, nil)
			if err != nil {
				continue
			}
			k = kk
		}
		out = append(out, Sig{Format: fmt.Sprintf("openpgp-key-v%d", v), Alg: alg, Key: k, Confidence: 1, Detail: AlgName(alg)})
	}
	return out, nil
}

func curveOID(b []byte) string {
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return "unknown"
	}
	switch fmt.Sprintf("%x", b[1:1+int(b[0])]) {
	case "2a8648ce3d030107":
		return "P-256"
	case "2b81040022":
		return "P-384"
	case "2b81040023":
		return "P-521"
	case "2b06010401da470f01":
		return "Ed25519"
	case "2b6570", "2b6571":
		return "Ed448"
	}
	return "other"
}
