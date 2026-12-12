package ctmatch

import (
	"testing"
)

func TestTilePath(t *testing.T) {
	for _, c := range []struct {
		n     uint64
		width int
		want  string
	}{{0, 256, "tile/data/000"}, {7, 0, "tile/data/007"}, {1234, 256, "tile/data/x001/234"}, {1234067, 256, "tile/data/x001/x234/067"},
		{1234067, 13, "tile/data/x001/x234/067.p/13"}} {
		if got := TilePath("data", c.n, c.width); got != c.want {
			t.Errorf("%d/%d: %s, want %s", c.n, c.width, got, c.want)
		}
	}
	if got := TilePath("names", 5, 256); got != "tile/names/005" {
		t.Error(got)
	}
}

func TestParseCheckpoint(t *testing.T) {
	good := "log.example/2026h1\n123456\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n— log.example/2026h1 Az3gzQAAAZYBAgMEBQ==\n"
	c, err := ParseCheckpoint([]byte(good))
	if err != nil || c.Origin != "log.example/2026h1" || c.Size != 123456 || len(c.Root) != 32 || len(c.Sigs) != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []string{"", "o\n12\n", "o\n012\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n— o x\n", "o\nx\nAAAA\n\n— o x\n",
		"o\n12\nAAAA\n\n— o x\n", "o\n12\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n"} {
		if _, err := ParseCheckpoint([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func FuzzParseCheckpoint(f *testing.F) {
	f.Add([]byte("log.example/2026h1\n123456\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n— log.example/2026h1 Az3gzQ==\n"))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ParseCheckpoint(b) })
}
