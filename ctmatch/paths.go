package ctmatch

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// TileWidth is the number of entries in a full data tile.
const TileWidth = 256

// TilePath encodes a tile index as the tlog-tiles specification does:
// groups of three digits, every group but the last prefixed with "x", so
// 1234067 is x001/x234/067. width below TileWidth names a partial tile.
func TilePath(kind string, n uint64, width int) string {
	s := fmt.Sprintf("%d", n)
	for len(s)%3 != 0 {
		s = "0" + s
	}
	var parts []string
	for i := 0; i < len(s); i += 3 {
		parts = append(parts, s[i:i+3])
	}
	for i := 0; i < len(parts)-1; i++ {
		parts[i] = "x" + parts[i]
	}
	p := "tile/" + kind + "/" + strings.Join(parts, "/")
	if width > 0 && width < TileWidth {
		p += ".p/" + strconv.Itoa(width)
	}
	return p
}

// Checkpoint is a log's signed tree head, as a Static CT API log serves it
// at <prefix>/checkpoint: the origin line, the tree size and the root hash.
// The note's signatures are kept, not verified here.
type Checkpoint struct {
	Origin string
	Size   uint64
	Root   []byte
	Sigs   []string
}

// ParseCheckpoint reads a checkpoint note.
func ParseCheckpoint(b []byte) (Checkpoint, error) {
	var c Checkpoint
	body, sigs, ok := bytes.Cut(b, []byte("\n\n"))
	if !ok {
		return c, errors.New("checkpoint: no signature block")
	}
	lines := strings.Split(string(body), "\n")
	if len(lines) < 3 || lines[0] == "" {
		return c, errors.New("checkpoint: needs origin, size and root hash")
	}
	c.Origin = lines[0]
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil || (len(lines[1]) > 1 && lines[1][0] == '0') {
		return c, errors.New("checkpoint: bad tree size")
	}
	c.Size = size
	if c.Root, err = base64.StdEncoding.DecodeString(lines[2]); err != nil || len(c.Root) != 32 {
		return c, errors.New("checkpoint: bad root hash")
	}
	for _, l := range strings.Split(strings.TrimRight(string(sigs), "\n"), "\n") {
		if strings.HasPrefix(l, "— ") {
			c.Sigs = append(c.Sigs, l)
		}
	}
	if len(c.Sigs) == 0 {
		return c, errors.New("checkpoint: no signature line")
	}
	return c, nil
}
