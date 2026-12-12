package swsig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func keyString(s Sig) string {
	k := s.Key
	out := k.Alg
	if k.Param != "" {
		out += " " + k.Param
	}
	if k.Bits > 0 {
		out += fmt.Sprint("-", k.Bits)
	}
	if k.SHA1 {
		out += " sha1"
	}
	return out
}

// TestGnuPG signs with keys GnuPG 2.4 generates and reads them back.
func TestGnuPG(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not installed")
	}
	home := t.TempDir()
	os.Chmod(home, 0700)
	msg := filepath.Join(home, "msg")
	os.WriteFile(msg, []byte("release 1.2.3\n"), 0644)
	gpg := func(args ...string) []byte {
		cmd := exec.Command("gpg", append([]string{"--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("gpg %v: %v\n%s", args, err, out)
		}
		return out
	}
	cases := []struct{ algo, digest, want string }{
		{"rsa2048", "SHA256", "rsa-2048"}, {"rsa3072", "SHA512", "rsa-3072"}, {"rsa4096", "SHA512", "rsa-4096"},
		{"rsa3072", "SHA1", "rsa-3072 sha1"}, {"dsa2048", "SHA256", "dsa"}, {"nistp256", "SHA256", "ecdsa P-256"},
		{"nistp384", "SHA384", "ecdsa P-384"}, {"ed25519", "SHA512", "ed25519"}, {"ed448", "SHA512", "ed448"},
	}
	for i, c := range cases {
		uid := fmt.Sprintf("k%d@example.test", i)
		gpg("--quick-gen-key", "T <"+uid+">", c.algo, "sign", "never")
		sig := filepath.Join(home, fmt.Sprint(i, ".asc"))
		gpg("-u", uid, "--digest-algo", c.digest, "--armor", "--detach-sign", "-o", sig, msg)
		b, _ := os.ReadFile(sig)
		bins, err := Dearmor(b, "PGP SIGNATURE")
		if err != nil || len(bins) != 1 {
			t.Fatalf("%s: %v", c.algo, err)
		}
		ss, err := ParseSignatures(bins[0])
		if err != nil {
			t.Fatalf("%s: %v", c.algo, err)
		}
		got := keyString(ss[0])
		t.Logf("%-9s %-6s -> %-14s %s (%s)", c.algo, c.digest, got, ss[0].Format, ss[0].Detail)
		if got != c.want {
			t.Errorf("%s: got %s, want %s", c.algo, got, c.want)
		}
	}
	keys, err := ParseKeys(gpg("--export"))
	if err != nil {
		t.Fatal(err)
	}
	var ks []string
	for _, k := range keys {
		ks = append(ks, keyString(k))
	}
	t.Logf("exported keys: %s", strings.Join(ks, ", "))
}

// TestUbuntuArchive reads the signatures on this machine's apt indexes and
// the archive keyrings: real data from a real publisher.
func TestUbuntuArchive(t *testing.T) {
	fs, _ := filepath.Glob("/var/lib/apt/lists/*InRelease")
	if len(fs) == 0 {
		t.Skip("no apt InRelease files")
	}
	for _, f := range fs {
		b, _ := os.ReadFile(f)
		bins, err := Dearmor(b, "PGP SIGNATURE")
		if err != nil || len(bins) == 0 {
			t.Fatalf("%s: %v", f, err)
		}
		for _, bin := range bins {
			ss, err := ParseSignatures(bin)
			if err != nil {
				t.Fatal(f, err)
			}
			for _, s := range ss {
				t.Logf("%-62s %s, %s", filepath.Base(f), keyString(s), s.Detail)
			}
		}
	}
	ks, _ := filepath.Glob("/usr/share/keyrings/ubuntu-*keyring.gpg")
	for _, f := range ks {
		b, _ := os.ReadFile(f)
		keys, err := ParseKeys(b)
		if err != nil {
			t.Fatal(f, err)
		}
		var names []string
		for _, k := range keys {
			names = append(names, keyString(k))
		}
		t.Logf("%-42s %s", filepath.Base(f), strings.Join(names, ", "))
	}
}

// v6 builds an RFC 9580 v6 signature packet with empty subpacket areas.
func v6(alg int, sigLen int) []byte {
	body := []byte{6, 0x00, byte(alg), 10, 0, 0, 0, 0, 0, 0, 0, 0, 0xab, 0xcd, 32}
	body = append(body, make([]byte, 32)...)
	body = append(body, make([]byte, sigLen)...)
	n := len(body)
	hdr := []byte{0xc2, 255, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	return append(hdr, body...)
}

// TestRFC9980 reads post-quantum signature packets of the sizes RFC 9980
// defines. No tool here makes them, so they are built by hand.
func TestRFC9980(t *testing.T) {
	for _, c := range []struct {
		alg, n int
		want   string
	}{{30, 64 + 3309, "composite ML-DSA-65+Ed25519"}, {31, 114 + 4627, "composite ML-DSA-87+Ed448"}, {32, 7856, "slh-dsa SLH-DSA-SHAKE-128s"}, {27, 64, "ed25519"}} {
		ss, err := ParseSignatures(v6(c.alg, c.n))
		if err != nil || keyString(ss[0]) != c.want || ss[0].Format != "openpgp-v6" {
			t.Errorf("alg %d: %v %v", c.alg, ss, err)
		}
	}
	if _, err := ParseSignatures(v6(35, 10)); err == nil {
		t.Error("an encryption algorithm was accepted as a signature")
	}
}

// TestGoChecksumDB reads the verifier key compiled into the go command.
func TestGoChecksumDB(t *testing.T) {
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Skip("no go command to ask for GOROOT")
	}
	b, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(root)), "src/cmd/go/internal/modfetch/key.go"))
	if err != nil {
		t.Skip("Go source not installed")
	}
	// Every checksum-database key the toolchain knows: Ed25519 always, and
	// from Go 1.27 an ML-DSA-44 cosignature key (type 0x06) as well.
	ks := regexp.MustCompile(`"(sum\.golang\.org\+[0-9a-f]+\+[A-Za-z0-9+/=]+)"`).FindAllSubmatch(b, -1)
	if len(ks) == 0 {
		t.Fatal("no key in key.go")
	}
	ed := false
	for _, k := range ks {
		s, err := GoNoteKey(string(k[1]))
		if err != nil {
			t.Fatalf("%.40s...: %v", k[1], err)
		}
		ed = ed || s.Key.Alg == "ed25519"
		t.Logf("go %s: checksum database key %s is %s %s", runtime.Version(), s.Detail, s.Key.Alg, s.Key.Param)
	}
	if !ed {
		t.Error("no Ed25519 key for sum.golang.org")
	}
}

// TestNoteKeyTypes: each C2SP signed-note key type the reader knows, and
// the ones it refuses.
func TestNoteKeyTypes(t *testing.T) {
	vkey := func(typ byte, pub []byte) string {
		return "log.example+01234567+" + base64.StdEncoding.EncodeToString(append([]byte{typ}, pub...))
	}
	edpub, _, _ := ed25519.GenerateKey(rand.Reader)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&ek.PublicKey)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	rspki, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	for _, c := range []struct {
		vkey, want, detail string
	}{
		{vkey(0x01, edpub), "ed25519", "log.example"},
		{vkey(0x04, edpub), "ed25519", "log.example (cosignature)"},
		{vkey(0x06, make([]byte, 1312)), "ml-dsa ML-DSA-44", "log.example (cosignature)"},
		{vkey(0x02, spki), "ecdsa P-256", "log.example (witness)"},
		{vkey(0x05, rspki), "rsa-2048", "log.example (RFC 6962 tree head)"},
	} {
		s, err := GoNoteKey(c.vkey)
		if err != nil || strings.TrimSpace(s.Key.Alg+" "+s.Key.Param) != c.want && keyString(s) != c.want || s.Detail != c.detail {
			t.Errorf("%s: %+v %v", c.want, s, err)
		}
	}
	// A cosignature key is a channel like any other, named by its host.
	if tg, err := ParseChannel(KindGoSumDB, "sum.golang.org+01234567+"+base64.StdEncoding.EncodeToString(append([]byte{0x06}, make([]byte, 1312)...))); err != nil || tg.Host != "sum.golang.org" {
		t.Errorf("an ML-DSA-44 key as a channel: %+v %v", tg, err)
	}
	if _, err := ParseChannel(KindX509, "https://x.example/"+strings.Repeat("a", 500)); err == nil {
		t.Error("a 518-character URL")
	}
	for _, bad := range []string{vkey(0x01, edpub[:31]), vkey(0x06, make([]byte, 1311)), vkey(0x02, rspki), vkey(0x03, edpub), vkey(0x02, []byte("x")), "log.example+01"} {
		if s, err := GoNoteKey(bad); err == nil {
			t.Errorf("accepted %.60s: %+v", bad, s)
		}
	}
}

func selfCert(t testing.TB, pub, priv any) []byte {
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "signer"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestSPKI(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 3072)
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	edpub, _, _ := ed25519.GenerateKey(rand.Reader)
	for want, pub := range map[string]any{"rsa-3072": &rk.PublicKey, "ecdsa P-384": &ek.PublicKey, "ed25519": edpub} {
		der, _ := x509.MarshalPKIXPublicKey(pub)
		k, err := SPKIKey(der)
		if err != nil || keyString(Sig{Key: k}) != want {
			t.Errorf("%s: %v %v", want, k, err)
		}
	}
	type alg struct{ OID asn1.ObjectIdentifier }
	spki, _ := asn1.Marshal(struct {
		Alg alg
		Key asn1.BitString
	}{alg{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}}, asn1.BitString{Bytes: make([]byte, 1952), BitLength: 1952 * 8}})
	if k, err := SPKIKey(spki); err != nil || k.Param != "ML-DSA-65" {
		t.Errorf("ML-DSA-65 SPKI: %v %v", k, err)
	}
}

// fakeRegistry serves manifests, blobs and (optionally) the referrers API.
type fakeRegistry struct {
	blobs     map[string][]byte // digest -> content (manifests too)
	tags      map[string]string // repo:tag -> digest
	referrers map[string][]descriptor
	noRefAPI  bool
}

func (f *fakeRegistry) put(b []byte) string { d := digestOf(b); f.blobs[d] = b; return d }

func (f *fakeRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Path, "/v2/")
	for _, kind := range []string{"/manifests/", "/blobs/", "/referrers/"} {
		i := strings.Index(p, kind)
		if i < 0 {
			continue
		}
		repo, ref := p[:i], p[i+len(kind):]
		switch kind {
		case "/referrers/":
			if f.noRefAPI {
				http.NotFound(w, r)
				return
			}
			idx, _ := json.Marshal(manifest{MediaType: "application/vnd.oci.image.index.v1+json", Manifests: f.referrers[ref]})
			w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
			w.Write(idx)
			return
		default:
			d := ref
			if !strings.HasPrefix(ref, "sha256:") {
				d = f.tags[repo+":"+ref]
			}
			b, ok := f.blobs[d]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Docker-Content-Digest", d)
			w.Write(b)
			return
		}
	}
	http.NotFound(w, r)
}

func TestRegistry(t *testing.T) {
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 3072)
	edpub, edpriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = edpub
	f := &fakeRegistry{blobs: map[string][]byte{}, tags: map[string]string{}, referrers: map[string][]descriptor{}}
	image := func(repo string) string {
		cfg := f.put([]byte(`{"architecture":"amd64","os":"linux","n":"` + repo + `"}`))
		m, _ := json.Marshal(manifest{MediaType: "application/vnd.oci.image.manifest.v1+json", Config: descriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: cfg}})
		d := f.put(m)
		f.tags[repo+":v1"] = d
		return d
	}
	attach := func(subject, artifactType, layerType string, blob []byte) descriptor {
		ld := f.put(blob)
		m, _ := json.Marshal(manifest{MediaType: "application/vnd.oci.image.manifest.v1+json", ArtifactType: artifactType,
			Config: descriptor{MediaType: "application/vnd.oci.empty.v1+json", Digest: f.put([]byte("{}"))},
			Layers: []descriptor{{MediaType: layerType, Digest: ld, Size: int64(len(blob))}}})
		d := descriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: f.put(m), Size: int64(len(m)), ArtifactType: artifactType}
		f.referrers[subject] = append(f.referrers[subject], d)
		return d
	}
	// 1. A Sigstore bundle with a short-lived ECDSA P-256 certificate.
	d1 := image("acme/bundle")
	bun, _ := json.Marshal(map[string]any{"mediaType": TypeSigstoreBundle,
		"verificationMaterial": map[string]any{"certificate": map[string]string{"rawBytes": base64.StdEncoding.EncodeToString(selfCert(t, &ek.PublicKey, ek))}},
		"dsseEnvelope":         map[string]any{"payloadType": "application/vnd.in-toto+json"}})
	attach(d1, TypeSigstoreBundle, "application/vnd.dev.sigstore.bundle.v0.3+json", bun)
	// 2. A Notary Project JWS signature with an RSA-3072 leaf.
	d2 := image("acme/notation")
	jws, _ := json.Marshal(map[string]any{"payload": "e30", "protected": "e30", "signature": "AA",
		"header": map[string]any{"x5c": []string{base64.StdEncoding.EncodeToString(selfCert(t, &rk.PublicKey, rk))}}})
	attach(d2, TypeNotation, "application/jose+json", jws)
	// 3. An older registry without the referrers API: cosign's .sig tag, two key-based signatures.
	d3 := image("acme/legacy")
	h := []byte("payload")
	esig, _ := ecdsa.SignASN1(rand.Reader, ek, h[:])
	sigm, _ := json.Marshal(manifest{MediaType: "application/vnd.oci.image.manifest.v1+json", Layers: []descriptor{
		{MediaType: "application/vnd.dev.cosign.simplesigning.v1+json", Digest: f.put([]byte("{}")), Annotations: map[string]string{"dev.cosignproject.cosign/signature": base64.StdEncoding.EncodeToString(esig)}},
		{MediaType: "application/vnd.dev.cosign.simplesigning.v1+json", Digest: f.put([]byte("{ }")), Annotations: map[string]string{"dev.cosignproject.cosign/signature": base64.StdEncoding.EncodeToString(ed25519.Sign(edpriv, h))}},
		{MediaType: "application/vnd.dev.cosign.simplesigning.v1+json", Digest: f.put([]byte("{  }")), Annotations: map[string]string{
			"dev.cosignproject.cosign/signature": "AA==",
			"dev.sigstore.cosign/certificate":    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selfCert(t, &ek.PublicKey, ek)}))}}}})
	f.tags["acme/legacy:"+strings.Replace(d3, ":", "-", 1)+".sig"] = f.put(sigm)
	// 4. Unsigned. 5. A referrer whose manifest was altered after it was listed.
	image("acme/unsigned")
	d5 := image("acme/tampered")
	bun2 := bytes.Replace(bun, []byte("in-toto"), []byte("in-totx"), 1) // its own content, so its own digest
	td := attach(d5, TypeSigstoreBundle, "application/vnd.dev.sigstore.bundle.v0.3+json", bun2)
	f.blobs[td.Digest] = append(bytes.Clone(f.blobs[td.Digest]), ' ')

	srv := httptest.NewServer(f)
	defer srv.Close()
	reg := &Registry{Base: srv.URL, Client: srv.Client()}
	cases := []struct{ repo, want string }{
		{"acme/bundle", "sigstore-bundle:ecdsa P-256"},
		{"acme/notation", "notation-jws:rsa-3072"},
		{"acme/unsigned", ""},
	}
	for _, c := range cases {
		_, ss, err := reg.ImageSignatures(c.repo, "v1")
		var got []string
		for _, s := range ss {
			got = append(got, s.Format+":"+keyString(s))
		}
		if err != nil || strings.Join(got, ",") != c.want {
			t.Errorf("%s: %v %v", c.repo, got, err)
		}
		t.Logf("%-14s -> %v", c.repo, got)
	}
	f.noRefAPI = true
	_, ss, err := reg.ImageSignatures("acme/legacy", "v1")
	var got []string
	for _, s := range ss {
		got = append(got, fmt.Sprintf("%s:%s(%.1f)", s.Format, keyString(s), s.Confidence))
	}
	t.Logf("%-14s -> %v (no referrers API)", "acme/legacy", got)
	if err != nil || strings.Join(got, ",") != "cosign-tag:ecdsa P-256(0.7),cosign-tag:ed25519(0.7),cosign-tag:ecdsa P-256(1.0)" {
		t.Errorf("legacy: %v %v", got, err)
	}
	f.noRefAPI = false
	if _, _, err := reg.ImageSignatures("acme/tampered", "v1"); err == nil || !strings.Contains(err.Error(), "altered") {
		t.Errorf("tampered referrer: %v", err)
	} else {
		t.Logf("%-14s -> rejected: %v", "acme/tampered", err)
	}
}

func FuzzParseSignatures(f *testing.F) {
	f.Add(v6(30, 64+3309))
	f.Add([]byte{0x88, 0x05, 0x04, 0x00, 0x16, 0x0a, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseSignatures(b)
		ParseKeys(b)
		Dearmor(b, "PGP SIGNATURE")
	})
}
