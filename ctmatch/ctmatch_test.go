package ctmatch

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"math/big"
	mrand "math/rand/v2"
	"runtime"
	"sync"
	"testing"
	"time"
)

var poison = pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}, Critical: true, Value: []byte{5, 0}}

type corpus struct {
	entries []Entry
	tbs     map[int][]byte
	domains map[string]string
	planted int // entries with a name under a supplier domain
}

// makeCorpus issues n leaf certificates and precertificates under one CA,
// with 1 to 4 names each; one entry in 200 carries a supplier's name.
func makeCorpus(t testing.TB, n, suppliers int) *corpus {
	rg := mrand.New(mrand.NewPCG(1, 7))
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now(), NotAfter: time.Now().Add(90 * 24 * time.Hour), KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &corpus{tbs: map[int][]byte{}, domains: map[string]string{}}
	for i := 0; i < suppliers; i++ {
		for j := 0; j < 1+i%3; j++ { // 1 to 3 registered domains each
			c.domains[fmt.Sprintf("supplier%05d-%d.example", i, j)] = fmt.Sprintf("s%05d", i)
		}
	}
	word := func() string {
		const a = "abcdefghijklmnopqrstuvwxyz"
		b := make([]byte, 5+rg.IntN(8))
		for i := range b {
			b[i] = a[rg.IntN(26)]
		}
		return string(b)
	}
	tlds := []string{"com", "net", "org", "io", "co.uk", "de"}
	for i := 0; i < n; i++ {
		var names []string
		for k := 0; k < 1+rg.IntN(4); k++ {
			nm := word() + "." + word() + "." + tlds[rg.IntN(len(tlds))]
			if k == 0 && rg.IntN(10) == 0 {
				nm = "*." + nm
			}
			names = append(names, nm)
		}
		if rg.IntN(200) == 0 {
			names[len(names)-1] = fmt.Sprintf("api.supplier%05d-0.example", rg.IntN(suppliers))
			c.planted++
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
			NotBefore: time.Now(), NotAfter: time.Now().Add(47 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		pre := i%2 == 0
		if pre {
			tpl.ExtraExtensions = []pkix.Extension{poison}
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &leafKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		e := Entry{Timestamp: uint64(time.Now().UnixMilli()), Precert: pre, Cert: der, Chain: 2}
		if pre {
			pc, _ := x509.ParseCertificate(der)
			c.tbs[i] = pc.RawTBSCertificate
		}
		c.entries = append(c.entries, e)
	}
	return c
}

func (c *corpus) tiles() [][]byte {
	var out [][]byte
	for i := 0; i+256 <= len(c.entries); i += 256 {
		out = append(out, Marshal(c.entries[i:i+256], func(e Entry) []byte {
			for j := i; j < i+256; j++ {
				if &c.entries[j] == &e || bytes.Equal(c.entries[j].Cert, e.Cert) {
					return c.tbs[j]
				}
			}
			return nil
		}))
	}
	return out
}

func TestTileRoundTrip(t *testing.T) {
	c := makeCorpus(t, 512, 9000)
	tiles := c.tiles()
	es, err := ParseDataTile(tiles[0], 0, 256)
	if err != nil || len(es) != 256 {
		t.Fatalf("%d entries, %v", len(es), err)
	}
	for i, e := range es {
		if e.Precert != (i%2 == 0) || !bytes.Equal(e.Cert, c.entries[i].Cert) || e.Chain != 2 {
			t.Fatalf("entry %d differs", i)
		}
	}
	names, err := Names(es[0].Cert)
	if err != nil || len(names) == 0 {
		t.Fatalf("precertificate names: %v %v", names, err)
	}
	// Truncation anywhere is an error, never a panic or a silent short read,
	// including a cut at an entry boundary, which only the width can reveal.
	for cut := 1; cut < len(tiles[0]); cut += 97 {
		if _, err := ParseDataTile(tiles[0][:cut], 0, 256); err == nil {
			t.Fatalf("truncated tile at %d accepted", cut)
		}
	}
	m := NewMatcher(map[string]string{"bank.example": "s1"})
	for n, want := range map[string]bool{"bank.example": true, "api.bank.example": true, "*.bank.example": true, "API.Bank.Example.": true,
		"notbank.example": false, "bank.example.evil.test": false, "bank": false} {
		if _, ok := m.Match(n); ok != want {
			t.Errorf("%s: %v", n, ok)
		}
	}
}

func TestThroughput(t *testing.T) {
	c := makeCorpus(t, 8192, 9000)
	tiles := c.tiles()
	m := NewMatcher(c.domains)
	size := 0
	for _, tl := range tiles {
		size += len(tl)
	}
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	zw.Write(tiles[0])
	zw.Close()
	run := func(workers, rounds int) (float64, int) {
		start := time.Now()
		var mu sync.Mutex
		hits := 0
		var wg sync.WaitGroup
		ch := make(chan int)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range ch {
					h, bad, err := m.MatchTile(tiles[i%len(tiles)], uint64(i)*256, 256)
					if err != nil || bad > 0 {
						t.Error(err, bad)
					}
					mu.Lock()
					hits += len(h)
					mu.Unlock()
				}
			}()
		}
		for i := 0; i < rounds*len(tiles); i++ {
			ch <- i
		}
		close(ch)
		wg.Wait()
		return float64(rounds*len(tiles)*256) / time.Since(start).Seconds(), hits / rounds
	}
	r1, hits := run(1, 3)
	r2, _ := run(runtime.NumCPU(), 3)
	t.Logf("data tiles: %d entries, %d bytes each on average (%.0f%% after gzip; synthetic certificates are smaller and compress differently from real ones)",
		len(c.entries), size/len(c.entries), 100*float64(zb.Len())/float64(len(tiles[0])))
	t.Logf("parse and match against %d registered domains: %.0f entries a second on 1 core, %.0f on %d; %d of %d planted matches found",
		len(c.domains), r1, r2, runtime.NumCPU(), hits, c.planted)
	if hits != c.planted {
		t.Errorf("found %d of %d planted names", hits, c.planted)
	}
	// Names tiles: the same names, as gzip JSON lines.
	var nb bytes.Buffer
	nz := gzip.NewWriter(&nb)
	for _, e := range c.entries[:256] {
		ns, _ := Names(e.Cert)
		j, _ := json.Marshal(map[string][]string{"DNS": ns})
		nz.Write(append(j, '\n'))
	}
	nz.Close()
	start := time.Now()
	n := 0
	for i := 0; i < 400; i++ {
		lines, err := NamesTile(bytes.NewReader(nb.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range lines {
			for _, x := range l {
				m.Match(x)
			}
			n++
		}
	}
	t.Logf("names tiles: %d bytes for 256 entries (%.0f bytes an entry), %.0f entries a second on 1 core",
		nb.Len(), float64(nb.Len())/256, float64(n)/time.Since(start).Seconds())
}

func FuzzParseDataTile(f *testing.F) {
	f.Add(Marshal([]Entry{{Timestamp: 1, Cert: []byte{0x30, 0}, Chain: 1}}, nil))
	f.Fuzz(func(t *testing.T, b []byte) { ParseDataTile(b, 0, 256) })
}
