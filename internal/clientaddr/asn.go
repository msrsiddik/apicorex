package clientaddr

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Table maps addresses to the network (ASN) announcing them, from an
// iptoasn.com-format file (ip2asn-combined.tsv, gzipped or not):
//
//	range_start  range_end  AS_number  country_code  AS_description
//
// The data is public domain (PDDL) and refreshed daily upstream; Table re-reads
// the file when it changes (Watch), so updating it is replacing the file.
type Table struct {
	cur atomic.Pointer[asnData]
	// mod is the file's modification time when it was last read, so Watch
	// compares against what is loaded, not against when it started looking.
	mod atomic.Int64
}

type v4Range struct{ start, end, asn uint32 }

type v6Range struct {
	start, end [16]byte
	asn        uint32
}

type asnData struct {
	v4    []v4Range
	v6    []v6Range
	names map[uint32]string
}

// Load reads path into a new Table.
func Load(path string) (*Table, error) {
	t := &Table{}
	if err := t.reload(path); err != nil {
		return nil, err
	}
	return t, nil
}

// Size is how many ranges are loaded (v4, v6).
func (t *Table) Size() (int, int) {
	d := t.cur.Load()
	if d == nil {
		return 0, 0
	}
	return len(d.v4), len(d.v6)
}

// Lookup returns the ASN announcing ip and its name; 0 when none does (or the
// range is marked not routed).
func (t *Table) Lookup(ip string) (uint32, string) {
	if t == nil {
		return 0, ""
	}
	d := t.cur.Load()
	p := net.ParseIP(ip)
	if d == nil || p == nil {
		return 0, ""
	}
	if v4 := p.To4(); v4 != nil {
		x := binary.BigEndian.Uint32(v4)
		i := sort.Search(len(d.v4), func(i int) bool { return d.v4[i].start > x }) - 1
		if i >= 0 && x <= d.v4[i].end {
			return d.v4[i].asn, d.names[d.v4[i].asn]
		}
		return 0, ""
	}
	var x [16]byte
	copy(x[:], p.To16())
	i := sort.Search(len(d.v6), func(i int) bool { return bytes.Compare(d.v6[i].start[:], x[:]) > 0 }) - 1
	if i >= 0 && bytes.Compare(x[:], d.v6[i].end[:]) <= 0 {
		return d.v6[i].asn, d.names[d.v6[i].asn]
	}
	return 0, ""
}

// Watch re-reads path whenever its modification time changes, until ctx
// ends. A file that fails to parse leaves the loaded table in place.
func (t *Table) Watch(ctx context.Context, path string, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			m := modTime(path)
			if m.IsZero() || m.UnixNano() == t.mod.Load() {
				continue
			}
			if err := t.reload(path); err != nil {
				t.mod.Store(m.UnixNano()) // not again until it changes again
				log.Printf("[clientaddr] ASN data %s: %v — keeping the loaded table", path, err)
				continue
			}
			n4, n6 := t.Size()
			log.Printf("[clientaddr] ASN data reloaded: %d IPv4 + %d IPv6 ranges", n4, n6)
		}
	}
}

func modTime(path string) time.Time {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}

func (t *Table) reload(path string) error {
	mod := modTime(path)
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gz.Close()
		r = gz
	}
	d, err := parse(r)
	if err != nil {
		return err
	}
	t.cur.Store(d)
	t.mod.Store(mod.UnixNano())
	return nil
}

func parse(r io.Reader) (*asnData, error) {
	d := &asnData{names: map[uint32]string{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	line := 0
	for sc.Scan() {
		line++
		f := strings.SplitN(sc.Text(), "\t", 5)
		if len(f) < 3 {
			continue
		}
		asn64, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("line %d: AS number %q", line, f[2])
		}
		asn := uint32(asn64)
		if asn == 0 {
			continue // not routed
		}
		a, b := net.ParseIP(f[0]), net.ParseIP(f[1])
		if a == nil || b == nil {
			return nil, fmt.Errorf("line %d: range %q–%q", line, f[0], f[1])
		}
		if len(f) == 5 {
			if _, ok := d.names[asn]; !ok {
				d.names[asn] = f[4]
			}
		}
		if a4, b4 := a.To4(), b.To4(); a4 != nil && b4 != nil {
			d.v4 = append(d.v4, v4Range{binary.BigEndian.Uint32(a4), binary.BigEndian.Uint32(b4), asn})
			continue
		}
		var s, e [16]byte
		copy(s[:], a.To16())
		copy(e[:], b.To16())
		d.v6 = append(d.v6, v6Range{s, e, asn})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(d.v4) == 0 {
		return nil, fmt.Errorf("no IPv4 ranges — not an ip2asn file?")
	}
	sort.Slice(d.v4, func(i, j int) bool { return d.v4[i].start < d.v4[j].start })
	sort.Slice(d.v6, func(i, j int) bool { return bytes.Compare(d.v6[i].start[:], d.v6[j].start[:]) < 0 })
	return d, nil
}
