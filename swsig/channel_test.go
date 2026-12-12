package swsig

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestParseChannel(t *testing.T) {
	const vkey = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"
	for _, c := range []struct{ kind, ref, want string }{
		{KindOpenPGP, "https://Packages.Acme.example/debian/dists/stable/InRelease", "packages.acme.example /debian/dists/stable/InRelease"},
		{KindOpenPGP, "https://acme.example/r/x.tar.gz.asc?dl=1", "acme.example /r/x.tar.gz.asc?dl=1"},
		{KindX509, "https://acme.example/codesign.pem", "acme.example /codesign.pem"},
		{KindOCI, "ghcr.io/acme/agent:1.4", "ghcr.io /acme/agent:1.4"},
		{KindOCI, "acme/agent", "docker.io /acme/agent:latest"},
		{KindOCI, "nginx", "docker.io /library/nginx:latest"},
		{KindOCI, "registry.acme.example/team/app@sha256:" + strings.Repeat("ab", 32), "registry.acme.example /team/app@sha256:" + strings.Repeat("ab", 32)},
		{KindGoSumDB, vkey, "sum.golang.org /" + vkey},
	} {
		tg, err := ParseChannel(c.kind, c.ref)
		if err != nil || tg.Host+" "+tg.Path != c.want || tg.Kind != c.kind {
			t.Errorf("%s %s: %+v %v", c.kind, c.ref, tg, err)
		}
	}
	for _, c := range []struct{ kind, ref string }{
		{KindOpenPGP, "http://acme.example/InRelease"},          // not HTTPS
		{KindOpenPGP, "https://10.0.0.5/InRelease"},             // an address, not a name
		{KindOpenPGP, "https://acme.example:8443/InRelease"},    // another port
		{KindOpenPGP, "https://user:pw@acme.example/InRelease"}, // credentials
		{KindOpenPGP, "https://intranet/InRelease"},             // not a public name
		{KindOpenPGP, "https://acme.example/a b"},
		{KindOCI, "ghcr.io/Acme/Agent:1"},
		{KindOCI, "ghcr.io/acme/agent@sha256:xyz"},
		{KindGoSumDB, "not a key"},
		{"ftp", "https://acme.example/x"},
	} {
		if tg, err := ParseChannel(c.kind, c.ref); err == nil {
			t.Errorf("accepted %s %q: %+v", c.kind, c.ref, tg)
		}
	}
}

// TestRead reads each kind of channel from a server: a detached armored
// signature, a keyring, a certificate, a bundle, an image on a registry that
// wants an anonymous token and redirects blobs to storage, and a checksum
// database's key with no fetch at all.
func TestRead(t *testing.T) {
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	cert := selfCert(t, &ek.PublicKey, ek)
	f := &fakeRegistry{blobs: map[string][]byte{}, tags: map[string]string{}, referrers: map[string][]descriptor{}}
	cfg := f.put([]byte(`{"n":"img"}`))
	m, _ := json.Marshal(manifest{MediaType: "application/vnd.oci.image.manifest.v1+json", Config: descriptor{Digest: cfg}})
	img := f.put(m)
	f.tags["acme/agent:1.4"] = img
	bun, _ := json.Marshal(map[string]any{"mediaType": TypeSigstoreBundle,
		"verificationMaterial": map[string]any{"certificate": map[string]string{"rawBytes": base64.StdEncoding.EncodeToString(cert)}}})
	ld := f.put(bun)
	rm, _ := json.Marshal(manifest{MediaType: "application/vnd.oci.image.manifest.v1+json", ArtifactType: TypeSigstoreBundle,
		Config: descriptor{Digest: f.put([]byte("{}"))}, Layers: []descriptor{{MediaType: TypeSigstoreBundle, Digest: ld}}})
	f.referrers[img] = []descriptor{{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: f.put(rm), ArtifactType: TypeSigstoreBundle}}

	var srv *httptest.Server
	tokens := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("scope") != "repository:acme/agent:pull" {
			http.Error(w, "scope", 400)
			return
		}
		tokens++
		w.Write([]byte(`{"token":"anon-token"}`))
	})
	mux.HandleFunc("/storage/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			http.Error(w, "the token went to storage", 400)
			return
		}
		w.Write(f.blobs[strings.TrimPrefix(r.URL.Path, "/storage/")])
	})
	mux.HandleFunc("/v2/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer anon-token" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+srv.URL+`/token",service="registry.test",scope="repository:acme/agent:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if i := strings.Index(r.URL.Path, "/blobs/"); i > 0 {
			http.Redirect(w, r, srv.URL+"/storage/"+r.URL.Path[i+len("/blobs/"):], http.StatusTemporaryRedirect)
			return
		}
		f.ServeHTTP(w, r)
	})
	files := map[string]string{
		"/sig.asc":   string(armor("PGP SIGNATURE", v6(30, 64+3309))),
		"/keys.asc":  "",
		"/cert.pem":  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})),
		"/b.json":    string(bun),
		"/plain.txt": "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nno signature here\n",
	}
	mux.HandleFunc("/f/", func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[strings.TrimPrefix(r.URL.Path, "/f")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(b))
	})
	srv = httptest.NewTLSServer(mux)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	host := u.Host
	client := srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	// The probe hosts' client does not follow redirects itself; Read does.
	rewrite := &hostRewrite{host: host, next: client.Transport}
	client.Transport = rewrite
	ctx := context.Background()
	read := func(kind, path string) Result {
		t.Helper()
		r, err := Read(ctx, client, Target{Kind: kind, Host: "files.acme.example", Path: path})
		if err != nil {
			t.Fatalf("%s %s: %v", kind, path, err)
		}
		return r
	}
	if r := read(KindOpenPGP, "/f/sig.asc"); len(r.Keys()) != 1 || r.Keys()[0].Alg != "composite" || !strings.HasPrefix(r.Digest, "sha256:") {
		t.Errorf("signature: %+v", r)
	}
	if r := read(KindOpenPGP, "/f/plain.txt"); !r.Unsigned {
		t.Errorf("a clear-signed file without its signature: %+v", r)
	}
	if r := read(KindX509, "/f/cert.pem"); len(r.Keys()) != 1 || r.Keys()[0].Param != "P-384" {
		t.Errorf("certificate: %+v", r)
	}
	if r := read(KindSigstore, "/f/b.json"); len(r.Keys()) != 1 || r.Keys()[0].Param != "P-384" {
		t.Errorf("bundle: %+v", r)
	}
	if _, err := Read(ctx, client, Target{Kind: KindOpenPGP, Host: "files.acme.example", Path: "/f/missing"}); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("a missing file: %v", err)
	}
	r, err := Read(ctx, client, Target{Kind: KindOCI, Host: "registry.acme.example", Path: "/acme/agent:1.4"})
	if err != nil || r.Digest != img || len(r.Keys()) != 1 || r.Keys()[0].Param != "P-384" || tokens != 1 {
		t.Fatalf("image: %+v %v (tokens %d)", r, err, tokens)
	}
	const vkey = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"
	tg, _ := ParseChannel(KindGoSumDB, vkey)
	if r, err := Read(ctx, nil, tg); err != nil || len(r.Keys()) != 1 || r.Keys()[0].Alg != "ed25519" {
		t.Errorf("checksum database: %+v %v", r, err)
	}
	// A redirect to plain HTTP is refused.
	mux.HandleFunc("/f/away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://elsewhere.example/x", http.StatusFound)
	})
	if _, err := Read(ctx, client, Target{Kind: KindOpenPGP, Host: "files.acme.example", Path: "/f/away"}); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("an HTTP redirect: %v", err)
	}
}

// hostRewrite sends every request to the test server, as if the names in
// the URLs resolved to it.
type hostRewrite struct {
	host string
	next http.RoundTripper
}

func (h *hostRewrite) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.URL.Host = h.host
	return h.next.RoundTrip(r2)
}

func armor(typ string, b []byte) []byte {
	return []byte("-----BEGIN " + typ + "-----\n\n" + base64.StdEncoding.EncodeToString(b) + "\n-----END " + typ + "-----\n")
}

// FuzzParseChannel: whatever is declared, a channel that parses round-trips
// through the target monitoring stores, and nothing panics.
func FuzzParseChannel(f *testing.F) {
	for _, s := range []string{"https://apt.example.com/dists/x/InRelease", "ghcr.io/acme/app:1", "acme/app@sha256:" + strings.Repeat("0", 64),
		"sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8", "https://a.example/?q=1"} {
		f.Add("openpgp", s)
		f.Add("oci", s)
		f.Add("gosumdb", s)
	}
	f.Fuzz(func(t *testing.T, kind, ref string) {
		tg, err := ParseChannel(kind, ref)
		if err != nil {
			return
		}
		back, err := ParseTarget(tg.Kind, tg.Host, tg.Path)
		if err != nil || back != tg {
			t.Fatalf("%q %q: %+v does not round-trip: %+v %v", kind, ref, tg, back, err)
		}
	})
}
