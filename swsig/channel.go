package swsig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/paymanprime/rating_pqc/score"
)

// Channel kinds: where a supplier publishes from, and what is read there
// (Stage 7 plan, "Software signatures", table "What each reader takes").
const (
	KindOpenPGP     = "openpgp"      // a signature: apt InRelease or Release.gpg, a detached .asc or .sig, an RPM repository's repomd.xml.asc
	KindOpenPGPKeys = "openpgp-keys" // a published signing keyring
	KindX509        = "x509"         // a code-signing certificate, PEM or DER
	KindSigstore    = "sigstore"     // a Sigstore bundle published beside a release
	KindOCI         = "oci"          // a container image: registry/repository:tag or @digest
	KindGoSumDB     = "gosumdb"      // a Go checksum database's verifier key
)

// Kinds in display order.
var Kinds = []string{KindOpenPGP, KindOpenPGPKeys, KindX509, KindSigstore, KindOCI, KindGoSumDB}

// KindName is a kind as a reader of the page knows it.
func KindName(k string) string {
	return map[string]string{KindOpenPGP: "OpenPGP signature (package repository or release file)", KindOpenPGPKeys: "OpenPGP signing keyring",
		KindX509: "Code-signing certificate", KindSigstore: "Sigstore bundle", KindOCI: "Container image", KindGoSumDB: "Go checksum database key"}[k]
}

var (
	hostRE  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	ociRepo = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*$`)
	ociTag  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	ociDig  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// publicName: a host name, not an address, with a top-level label that is
// not all digits.
func publicName(h string) bool {
	if !hostRE.MatchString(h) {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	tld := h[strings.LastIndexByte(h, '.')+1:]
	return strings.Trim(tld, "0123456789") != ""
}

// Target is where a channel is read: a host, a path (an HTTPS URL's path
// and query; an image's repository and reference; a verifier key), and
// the kind. It is what monitoring plans and the probe hosts read.
type Target struct {
	Kind string
	Host string
	Path string
}

// ParseChannel checks what someone declared and gives the target to read.
// URL kinds take an https:// URL; an image takes registry/repository:tag
// or @sha256:digest (a bare repository is on Docker Hub); a checksum
// database takes its verifier key, name+hash+key.
func ParseChannel(kind, ref string) (Target, error) {
	ref = strings.TrimSpace(ref)
	if len(ref) == 0 || strings.ContainsFunc(ref, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return Target{}, errors.New("give one URL, image or key, without spaces")
	}
	if max := MaxRef(kind); len(ref) > max {
		return Target{}, fmt.Errorf("at most %d characters", max)
	}
	switch kind {
	case KindOpenPGP, KindOpenPGPKeys, KindX509, KindSigstore:
		u, err := url.Parse(ref)
		if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Port() != "" {
			return Target{}, errors.New("give an https:// URL on the standard port")
		}
		h := strings.ToLower(u.Hostname())
		if !publicName(h) {
			return Target{}, errors.New("the URL's host is not a public name")
		}
		p := u.EscapedPath()
		if p == "" {
			p = "/"
		}
		if u.RawQuery != "" {
			p += "?" + u.RawQuery
		}
		return Target{kind, h, p}, nil
	case KindOCI:
		host, rest := "docker.io", ref
		if i := strings.IndexByte(ref, '/'); i > 0 && (strings.ContainsAny(ref[:i], ".:") || ref[:i] == "localhost") {
			host, rest = strings.ToLower(ref[:i]), ref[i+1:]
		}
		if !publicName(host) {
			return Target{}, errors.New("the image's registry is not a public name")
		}
		repo, tag := rest, "latest"
		if i := strings.LastIndexByte(rest, '@'); i > 0 {
			repo, tag = rest[:i], rest[i+1:]
			if !ociDig.MatchString(tag) {
				return Target{}, errors.New("the image's digest must be sha256:<64 hex>")
			}
		} else if i := strings.LastIndexByte(rest, ':'); i > strings.LastIndexByte(rest, '/') {
			repo, tag = rest[:i], rest[i+1:]
			if !ociTag.MatchString(tag) {
				return Target{}, errors.New("the image's tag is not valid")
			}
		}
		if host == "docker.io" && !strings.Contains(repo, "/") {
			repo = "library/" + repo
		}
		if !ociRepo.MatchString(repo) {
			return Target{}, errors.New("the image's repository is not valid")
		}
		sep := ":"
		if strings.HasPrefix(tag, "sha256:") {
			sep = "@"
		}
		return Target{kind, host, "/" + repo + sep + tag}, nil
	case KindGoSumDB:
		if _, err := GoNoteKey(ref); err != nil {
			return Target{}, err
		}
		name := strings.ToLower(strings.SplitN(ref, "+", 2)[0])
		if !publicName(name) {
			return Target{}, errors.New("the key's name is not a host name")
		}
		return Target{kind, name, "/" + ref}, nil
	}
	return Target{}, fmt.Errorf("kind %q", kind)
}

// MaxRef is the longest reference a channel of the kind may have: a URL or
// an image 500 characters, a checksum-database key 2,048, since an ML-DSA-44
// key (signed-note type 0x06) is about 1,760 characters in base64. The
// database's limits match (migrations 0018 and 0022).
func MaxRef(kind string) int {
	if kind == KindGoSumDB {
		return 2048
	}
	return 500
}

// ParseTarget checks a target as monitoring stores it (the probe hosts check
// every group they are sent): a known kind, a public host name, and a path
// that parses back to the same target.
func ParseTarget(kind, host, path string) (Target, error) {
	if !publicName(host) || !strings.HasPrefix(path, "/") {
		return Target{}, errors.New("not a channel target")
	}
	var ref string
	switch kind {
	case KindOCI:
		ref = host + path
	case KindGoSumDB:
		ref = strings.TrimPrefix(path, "/")
	default:
		ref = "https://" + host + path
	}
	t, err := ParseChannel(kind, ref)
	if err != nil {
		return Target{}, err
	}
	if t.Host != host || t.Path != path {
		return Target{}, errors.New("target does not round-trip")
	}
	return t, nil
}

// Result is one read of a channel.
type Result struct {
	Kind     string `json:"kind"`
	Digest   string `json:"digest,omitempty"` // the image's manifest digest, or the SHA-256 of the file read
	Sigs     []Sig  `json:"sigs,omitempty"`
	Unsigned bool   `json:"unsigned,omitempty"` // read, and nothing signs it
	Note     string `json:"note,omitempty"`
}

// Keys are the keys a rating can score, each once: the channel is as weak
// as the weakest of them. A signature whose key we could not read (a COSE
// envelope, an unknown algorithm) adds none.
func (r Result) Keys() []score.Key {
	seen := map[score.Key]bool{}
	var out []score.Key
	for _, s := range r.Sigs {
		if s.Key.Alg == "" || seen[s.Key] {
			continue
		}
		seen[s.Key] = true
		out = append(out, s.Key)
	}
	return out
}

// Inferred reports whether any key was inferred from a signature's encoding
// rather than read from a key or certificate.
func (r Result) Inferred() bool {
	for _, s := range r.Sigs {
		if s.Estimated {
			return true
		}
	}
	return false
}

// MaxFile is the largest file a channel read takes: signatures, keyrings,
// certificates and bundles are small; an InRelease file is under 1 MB.
const MaxFile = 4 << 20

// Read reads one channel with client, whose transport does the checks the
// probe hosts make before connecting. Redirects are followed, at most
// three, over HTTPS only. Nothing is verified: the reader takes algorithms
// and sizes, as the plan says, and leaves verification to the publisher's
// own tools.
func Read(ctx context.Context, client *http.Client, t Target) (Result, error) {
	res := Result{Kind: t.Kind}
	switch t.Kind {
	case KindGoSumDB:
		s, err := GoNoteKey(strings.TrimPrefix(t.Path, "/"))
		if err != nil {
			return res, err
		}
		res.Sigs = []Sig{s}
		return res, nil
	case KindOCI:
		repo, ref := splitImage(strings.TrimPrefix(t.Path, "/"))
		base := "https://" + t.Host
		if t.Host == "docker.io" {
			base = "https://registry-1.docker.io"
		}
		reg := &Registry{Base: base, Client: client, Limit: MaxFile, Ctx: ctx}
		dg, sigs, err := reg.ImageSignatures(repo, ref)
		res.Digest, res.Sigs = dg, sigs
		if err != nil {
			return res, err
		}
		res.Unsigned = len(sigs) == 0
		return res, nil
	}
	reg := &Registry{Client: client, Limit: MaxFile, Ctx: ctx}
	b, _, code, err := reg.fetch("https://"+t.Host+t.Path, false)
	if err != nil {
		return res, err
	}
	if code != http.StatusOK {
		return res, fmt.Errorf("HTTP %d", code)
	}
	sum := sha256.Sum256(b)
	res.Digest = "sha256:" + hex.EncodeToString(sum[:])
	switch t.Kind {
	case KindOpenPGP:
		res.Sigs, err = openPGPSigs(b)
		res.Unsigned = err == nil && len(res.Sigs) == 0
	case KindOpenPGPKeys:
		blocks := [][]byte{b}
		if bytes.Contains(b, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
			if blocks, err = Dearmor(b, "PGP PUBLIC KEY BLOCK"); err != nil {
				return res, err
			}
		}
		for _, blk := range blocks {
			ks, err := ParseKeys(blk)
			if err != nil {
				return res, err
			}
			res.Sigs = append(res.Sigs, ks...)
		}
		if len(res.Sigs) == 0 {
			return res, errors.New("no keys in the keyring")
		}
	case KindX509:
		der := b
		if blk, _ := pem.Decode(b); blk != nil {
			der = blk.Bytes
		}
		k, kerr := certKey(der)
		if kerr != nil {
			return res, kerr
		}
		res.Sigs = []Sig{{Format: "x509", Key: k, Confidence: 1, Detail: "certificate"}}
	case KindSigstore:
		s, serr := SigstoreBundle(b)
		if serr != nil {
			return res, serr
		}
		res.Sigs = []Sig{s}
	default:
		return res, fmt.Errorf("kind %q", t.Kind)
	}
	return res, err
}

// openPGPSigs reads an armored or clear-signed file, or binary packets.
func openPGPSigs(b []byte) ([]Sig, error) {
	if bytes.Contains(b, []byte("-----BEGIN PGP SIGNATURE-----")) {
		blocks, err := Dearmor(b, "PGP SIGNATURE")
		if err != nil {
			return nil, err
		}
		var out []Sig
		for _, blk := range blocks {
			ss, err := ParseSignatures(blk)
			if err != nil {
				return nil, err
			}
			out = append(out, ss...)
		}
		return out, nil
	}
	if bytes.HasPrefix(b, []byte("-----BEGIN PGP SIGNED MESSAGE-----")) {
		return nil, nil // clear-signed with no signature block
	}
	return ParseSignatures(b)
}

func splitImage(s string) (repo, ref string) {
	if i := strings.LastIndexByte(s, '@'); i > 0 {
		return s[:i], s[i+1:]
	}
	if i := strings.LastIndexByte(s, ':'); i > strings.LastIndexByte(s, '/') {
		return s[:i], s[i+1:]
	}
	return s, "latest"
}
