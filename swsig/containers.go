package swsig

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/paymanprime/rating_pqc/score"
)

// ML-DSA in X.509: RFC 9881.
var mldsaOID = map[string]string{"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}

// SPKIKey maps a SubjectPublicKeyInfo to a key, including algorithms the
// toolchain's x509 package cannot parse yet.
func SPKIKey(spki []byte) (score.Key, error) {
	if pub, err := x509.ParsePKIXPublicKey(spki); err == nil {
		switch p := pub.(type) {
		case *rsa.PublicKey:
			return score.Key{Alg: "rsa", Bits: p.N.BitLen()}, nil
		case *ecdsa.PublicKey:
			return score.Key{Alg: "ecdsa", Param: p.Curve.Params().Name}, nil
		case ed25519.PublicKey:
			return score.Key{Alg: "ed25519"}, nil
		}
	}
	var s struct {
		Alg struct {
			OID asn1.ObjectIdentifier
		}
		Key asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &s); err != nil {
		return score.Key{}, err
	}
	if p, ok := mldsaOID[s.Alg.OID.String()]; ok {
		return score.Key{Alg: "ml-dsa", Param: p}, nil
	}
	return score.Key{}, fmt.Errorf("x509: public key algorithm %s", s.Alg.OID)
}

func certKey(der []byte) (score.Key, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return score.Key{}, err
	}
	return SPKIKey(c.RawSubjectPublicKeyInfo)
}

// SigstoreBundle reads the signer's key from a Sigstore bundle (v0.1 to v0.3).
func SigstoreBundle(b []byte) (Sig, error) {
	var bun struct {
		MediaType string `json:"mediaType"`
		VM        struct {
			Cert  *struct{ RawBytes string } `json:"certificate"`
			Chain *struct {
				Certificates []struct{ RawBytes string } `json:"certificates"`
			} `json:"x509CertificateChain"`
			PublicKey *struct{ Hint string } `json:"publicKey"`
		} `json:"verificationMaterial"`
		MsgSig json.RawMessage `json:"messageSignature"`
		DSSE   json.RawMessage `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(b, &bun); err != nil {
		return Sig{}, err
	}
	if !strings.HasPrefix(bun.MediaType, "application/vnd.dev.sigstore.bundle") {
		return Sig{}, errors.New("sigstore: not a bundle")
	}
	raw := ""
	if bun.VM.Cert != nil {
		raw = bun.VM.Cert.RawBytes
	} else if bun.VM.Chain != nil && len(bun.VM.Chain.Certificates) > 0 {
		raw = bun.VM.Chain.Certificates[0].RawBytes
	}
	if raw == "" {
		hint := ""
		if bun.VM.PublicKey != nil {
			hint = bun.VM.PublicKey.Hint
		}
		return Sig{Format: "sigstore-bundle", Confidence: 0, Detail: "key named by hint " + hint + "; algorithm needs the publisher's key"}, nil
	}
	der, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return Sig{}, err
	}
	k, err := certKey(der)
	if err != nil {
		return Sig{}, err
	}
	return Sig{Format: "sigstore-bundle", Key: k, Confidence: 1, Detail: "signing certificate"}, nil
}

// NotationJWS reads the leaf of the x5c chain in a Notary Project JWS envelope.
func NotationJWS(b []byte) (Sig, error) {
	var env struct {
		Header struct {
			X5C []string `json:"x5c"`
		} `json:"header"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		return Sig{}, err
	}
	if len(env.Header.X5C) == 0 {
		return Sig{}, errors.New("notation: no x5c chain")
	}
	der, err := base64.StdEncoding.DecodeString(env.Header.X5C[0])
	if err != nil {
		return Sig{}, err
	}
	k, err := certKey(der)
	if err != nil {
		return Sig{}, err
	}
	return Sig{Format: "notation-jws", Key: k, Confidence: 1, Detail: "x5c leaf"}, nil
}

// rawSigKey infers an algorithm from a bare signature when no key or
// certificate is published beside it (cosign with a private key).
func rawSigKey(sig []byte) (score.Key, bool) {
	var es struct{ R, S asn1.RawValue }
	if rest, err := asn1.Unmarshal(sig, &es); err == nil && len(rest) == 0 {
		n := max(len(strings.TrimLeft(string(es.R.Bytes), "\x00")), len(strings.TrimLeft(string(es.S.Bytes), "\x00")))
		return score.Key{Alg: "ecdsa", Param: curveFor(n * 8)}, true
	}
	switch len(sig) {
	case 64:
		return score.Key{Alg: "ed25519"}, true
	case 256, 384, 512:
		return score.Key{Alg: "rsa", Bits: len(sig) * 8}, true
	}
	return score.Key{}, false
}

// GoNoteKey reads a Go checksum-database verifier key (name+hash+key), or
// any C2SP signed-note verifier key: the key's first byte is its signature
// type (c2sp.org/signed-note).
//
//	0x01  Ed25519 (the checksum database's own key)
//	0x02  ECDSA, the key as DER SPKI (transparency-dev witnesses)
//	0x04  timestamped Ed25519 checkpoint cosignatures (c2sp.org/tlog-cosignature)
//	0x05  RFC 6962 tree-head signatures, the key as DER SPKI (c2sp.org/static-ct-api)
//	0x06  timestamped ML-DSA-44 checkpoint cosignatures (c2sp.org/tlog-cosignature)
//
// Go 1.27's key list carries a 0x06 key beside the Ed25519 one.
func GoNoteKey(vkey string) (Sig, error) {
	parts := strings.SplitN(vkey, "+", 3) // the key's base64 may itself contain '+'
	if len(parts) != 3 {
		return Sig{}, errors.New("note: malformed verifier key")
	}
	k, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(k) < 1 {
		return Sig{}, errors.New("note: malformed key")
	}
	sig := func(key score.Key, kind string) (Sig, error) {
		d := parts[0]
		if kind != "" {
			d += " (" + kind + ")"
		}
		return Sig{Format: "go-note", Key: key, Confidence: 1, Detail: d}, nil
	}
	switch t, pub := k[0], k[1:]; {
	case t == 0x01 && len(pub) == 32:
		return sig(score.Key{Alg: "ed25519"}, "")
	case t == 0x04 && len(pub) == 32:
		return sig(score.Key{Alg: "ed25519"}, "cosignature")
	case t == 0x06 && len(pub) == 1312: // FIPS 204: an ML-DSA-44 public key is 1,312 bytes
		return sig(score.Key{Alg: "ml-dsa", Param: "ML-DSA-44"}, "cosignature")
	case t == 0x02 || t == 0x05:
		key, err := SPKIKey(pub)
		if err != nil {
			return Sig{}, fmt.Errorf("note: type %d: %w", t, err)
		}
		if t == 0x02 && key.Alg != "ecdsa" {
			return Sig{}, fmt.Errorf("note: type 2 holds a %s key, not ECDSA", key.Alg)
		}
		kind := "witness"
		if t == 0x05 {
			kind = "RFC 6962 tree head"
		}
		return sig(key, kind)
	}
	return Sig{}, fmt.Errorf("note: algorithm %d with a %d-byte key", k[0], len(k)-1)
}

// --- Container images ---------------------------------------------------

type descriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

type manifest struct {
	MediaType    string       `json:"mediaType"`
	ArtifactType string       `json:"artifactType,omitempty"`
	Config       descriptor   `json:"config"`
	Layers       []descriptor `json:"layers"`
	Manifests    []descriptor `json:"manifests"`
}

const (
	TypeSigstoreBundle = "application/vnd.dev.sigstore.bundle.v0.3+json"
	TypeNotation       = "application/vnd.cncf.notary.signature"
	accept             = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
)

// Registry reads images from an OCI distribution registry. A registry that
// answers 401 with a Bearer challenge (Docker Hub, GitHub, most others) is
// asked for an anonymous pull token for the repository, once. Redirects
// (registries send blobs to storage hosts) are followed, at most three, over
// HTTPS only, each through the client's own transport and its checks.
type Registry struct {
	Base   string // https://registry.example
	Client *http.Client
	Limit  int64 // largest blob read; signatures are small
	Ctx    context.Context

	token string
}

func (r *Registry) ctx() context.Context {
	if r.Ctx != nil {
		return r.Ctx
	}
	return context.Background()
}

func (r *Registry) get(path string) ([]byte, http.Header, int, error) {
	b, h, code, err := r.fetch(r.Base+path, true)
	if err == nil && code == http.StatusUnauthorized && r.token == "" {
		if t, terr := r.anonymousToken(h.Get("WWW-Authenticate")); terr == nil && t != "" {
			r.token = t
			return r.fetch(r.Base+path, true)
		}
	}
	return b, h, code, err
}

func (r *Registry) fetch(u string, auth bool) ([]byte, http.Header, int, error) {
	lim := r.Limit
	if lim == 0 {
		lim = 4 << 20
	}
	for hops := 0; ; hops++ {
		req, err := http.NewRequestWithContext(r.ctx(), "GET", u, nil)
		if err != nil {
			return nil, nil, 0, err
		}
		req.Header.Set("Accept", accept)
		if auth && r.token != "" && strings.HasPrefix(u, r.Base+"/") {
			req.Header.Set("Authorization", "Bearer "+r.token)
		}
		resp, err := r.Client.Do(req)
		if err != nil {
			return nil, nil, 0, err
		}
		if loc := resp.Header.Get("Location"); resp.StatusCode >= 300 && resp.StatusCode < 400 && loc != "" {
			resp.Body.Close()
			next, err := req.URL.Parse(loc)
			if err != nil || next.Scheme != "https" || hops >= 3 {
				return nil, nil, resp.StatusCode, errors.New("registry: redirect refused")
			}
			u = next.String()
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, lim+1))
		resp.Body.Close()
		if err != nil {
			return nil, nil, resp.StatusCode, err
		}
		if int64(len(b)) > lim {
			return nil, nil, resp.StatusCode, errors.New("registry: response too large")
		}
		return b, resp.Header, resp.StatusCode, nil
	}
}

// anonymousToken answers a Bearer challenge: realm, service and scope, as
// the distribution token specification gives them. The realm must be HTTPS.
func (r *Registry) anonymousToken(challenge string) (string, error) {
	if !strings.HasPrefix(strings.ToLower(challenge), "bearer ") {
		return "", errors.New("registry: no bearer challenge")
	}
	params := map[string]string{}
	for _, part := range splitChallenge(challenge[len("bearer "):]) {
		k, v, ok := strings.Cut(part, "=")
		if ok {
			params[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || realm.Scheme != "https" || realm.Host == "" {
		return "", errors.New("registry: token realm must be HTTPS")
	}
	q := realm.Query()
	if params["service"] != "" {
		q.Set("service", params["service"])
	}
	if params["scope"] != "" {
		q.Set("scope", params["scope"])
	}
	realm.RawQuery = q.Encode()
	b, _, code, err := r.fetch(realm.String(), false)
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("registry: token: %d %v", code, err)
	}
	var t struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return "", err
	}
	if t.Token != "" {
		return t.Token, nil
	}
	return t.AccessToken, nil
}

// splitChallenge splits a challenge's parameters on commas outside quotes.
func splitChallenge(s string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	for _, c := range s {
		switch {
		case c == '"':
			quoted = !quoted
			cur.WriteRune(c)
		case c == ',' && !quoted:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(c)
		}
	}
	return append(out, cur.String())
}

func digestOf(b []byte) string { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }

// ImageSignatures finds every signature on repo:ref, through the referrers
// API, then the referrers tag schema, then cosign's tag convention.
func (r *Registry) ImageSignatures(repo, ref string) (string, []Sig, error) {
	mb, _, code, err := r.get("/v2/" + repo + "/manifests/" + ref)
	if err != nil || code != 200 {
		return "", nil, fmt.Errorf("registry: manifest %s:%s: %d %v", repo, ref, code, err)
	}
	dg := digestOf(mb) // our own hash, not the registry's header
	var refs []descriptor
	if b, _, code, err := r.get("/v2/" + repo + "/referrers/" + dg); err == nil && code == 200 {
		var idx manifest
		if json.Unmarshal(b, &idx) == nil {
			refs = idx.Manifests
		}
	} else if b, _, code, err := r.get("/v2/" + repo + "/manifests/" + strings.Replace(dg, ":", "-", 1)); err == nil && code == 200 {
		var idx manifest
		if json.Unmarshal(b, &idx) == nil {
			refs = idx.Manifests
		}
	}
	var out []Sig
	for _, d := range refs {
		if d.ArtifactType != TypeSigstoreBundle && d.ArtifactType != TypeNotation {
			continue
		}
		b, _, code, err := r.get("/v2/" + repo + "/manifests/" + d.Digest)
		if err != nil || code != 200 || digestOf(b) != d.Digest {
			return dg, out, fmt.Errorf("registry: referrer %s unreadable or altered", d.Digest)
		}
		var m manifest
		if err := json.Unmarshal(b, &m); err != nil || len(m.Layers) == 0 {
			continue
		}
		blob, _, code, err := r.get("/v2/" + repo + "/blobs/" + m.Layers[0].Digest)
		if err != nil || code != 200 || digestOf(blob) != m.Layers[0].Digest {
			return dg, out, fmt.Errorf("registry: blob %s unreadable or altered", m.Layers[0].Digest)
		}
		var s Sig
		if d.ArtifactType == TypeSigstoreBundle {
			s, err = SigstoreBundle(blob)
		} else if m.Layers[0].MediaType == "application/jose+json" {
			s, err = NotationJWS(blob)
		} else {
			s, err = Sig{Format: "notation-cose", Detail: "COSE envelope: x5chain not read by this core"}, nil
		}
		if err != nil {
			return dg, out, err
		}
		out = append(out, s)
	}
	// cosign's older convention: a tag named after the digest, with ".sig".
	if b, _, code, err := r.get("/v2/" + repo + "/manifests/" + strings.Replace(dg, ":", "-", 1) + ".sig"); err == nil && code == 200 {
		var m manifest
		if json.Unmarshal(b, &m) == nil {
			for _, l := range m.Layers {
				sigB64 := l.Annotations["dev.cosignproject.cosign/signature"]
				if sigB64 == "" {
					continue
				}
				if c := l.Annotations["dev.sigstore.cosign/certificate"]; c != "" {
					if blk, _ := pem.Decode([]byte(c)); blk != nil {
						if k, err := certKey(blk.Bytes); err == nil {
							out = append(out, Sig{Format: "cosign-tag", Key: k, Confidence: 1, Detail: "keyless certificate"})
							continue
						}
					}
				}
				sig, err := base64.StdEncoding.DecodeString(sigB64)
				if err != nil {
					continue
				}
				if k, ok := rawSigKey(sig); ok {
					out = append(out, Sig{Format: "cosign-tag", Key: k, Estimated: true, Confidence: 0.7, Detail: "inferred from the signature's encoding"})
				}
			}
		}
	}
	return dg, out, nil
}
