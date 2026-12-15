// Copyright 2016 Paul Stuart. All rights reserved.
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file.

package snmputil

import (
	"bufio"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/golangsnmp/gomib"
	gomibmib "github.com/golangsnmp/gomib/mib"
	radix "github.com/hashicorp/go-immutable-radix"
)

// OIDIndexFile is the name of the OID index within the MIB directory.
const OIDIndexFile = "oidindex.tsv.gz"

// OIDEntry is a named node of the OID tree.
type OIDEntry struct {
	OID    string // dotted, with a leading dot
	Kind   string // "table", "scalar", or another gomib node kind
	Module string
	Name   string
}

// String returns the entry as MODULE::name.
func (e OIDEntry) String() string { return e.Module + "::" + e.Name }

// OIDIndex maps OIDs to the MIB modules that define them, across every
// downloaded MIB collection. Compiling all of the collections takes
// several seconds and gigabytes of memory, so the index is built once
// (BuildOIDIndex) and saved, and loaded from that file (LoadOIDIndex).
//
// It holds every table and scalar, which is what an agent returns data
// under, and every other named node that is not an object (product IDs,
// module identities, groups, compliances), which is what sysObjectID
// and sysORTable entries point at. Table rows and columns are left out:
// they are found through their table.
type OIDIndex struct {
	units *radix.Tree         // tables and scalars, keyed by oid + "."
	names map[string]OIDEntry // every entry, keyed by oid
}

// Unit returns the table or scalar containing oid, e.g. ifTable for
// .1.3.6.1.2.1.2.2.1.10.5 (ifInOctets.5).
func (ix *OIDIndex) Unit(oid string) (OIDEntry, bool) {
	_, v, ok := ix.units.Root().LongestPrefix([]byte(normalOID(oid) + "."))
	if !ok {
		return OIDEntry{}, false
	}
	return v.(OIDEntry), true
}

// Name returns the entry for oid exactly, if it is a named node.
func (ix *OIDIndex) Name(oid string) (OIDEntry, bool) {
	e, ok := ix.names[normalOID(oid)]
	return e, ok
}

// Len returns the number of entries in the index.
func (ix *OIDIndex) Len() int { return len(ix.names) }

func normalOID(oid string) string {
	if !strings.HasPrefix(oid, ".") {
		return "." + oid
	}
	return oid
}

func (ix *OIDIndex) add(e OIDEntry) {
	if _, ok := ix.names[e.OID]; ok {
		return // first definition wins
	}
	ix.names[e.OID] = e
	if e.Kind == "table" || e.Kind == "scalar" {
		ix.units, _, _ = ix.units.Insert([]byte(e.OID+"."), e)
	}
}

func newOIDIndex() *OIDIndex {
	return &OIDIndex{units: radix.New(), names: make(map[string]OIDEntry)}
}

// BuildOIDIndex compiles every MIB collection under root, and then the
// system MIB paths, and writes the resulting index to w. When an OID is
// defined by more than one module, the collection searched first (see
// MIBSources) wins.
func BuildOIDIndex(ctx context.Context, root string, w io.Writer) error {
	colls, err := collectionSources(root)
	if err != nil {
		return err
	}
	if len(colls) == 0 {
		return fmt.Errorf("no MIB collections found in %s", root)
	}
	system := systemSources()

	ix := newOIDIndex()
	// One collection at a time, which roughly halves peak memory
	// compared with compiling them all at once.
	loads := make([][]gomib.Source, 0, len(colls)+1)
	for _, c := range colls {
		loads = append(loads, append([]gomib.Source{c.src}, system...))
	}
	loads = append(loads, system)
	for _, srcs := range loads {
		if len(srcs) == 0 {
			continue
		}
		mb, err := gomib.Load(ctx, gomib.WithSource(srcs...))
		if err != nil {
			return err
		}
		for n := range mb.Nodes() {
			if e, ok := indexEntry(n); ok {
				ix.add(e)
			}
		}
		mb = nil
		runtime.GC()
	}

	keys := make([]string, 0, len(ix.names))
	for k := range ix.names {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	gz := gzip.NewWriter(w)
	bw := bufio.NewWriter(gz)
	for _, k := range keys {
		e := ix.names[k]
		fmt.Fprintf(bw, "%s\t%s\t%s\t%s\n", e.OID, e.Kind, e.Module, e.Name)
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	return gz.Close()
}

// indexEntry returns the index entry for n, if it belongs in the index.
func indexEntry(n *gomibmib.Node) (OIDEntry, bool) {
	if n.Name() == "" || n.Module() == nil {
		return OIDEntry{}, false
	}
	switch n.Kind() {
	case gomibmib.KindRow, gomibmib.KindColumn, gomibmib.KindNotification:
		return OIDEntry{}, false
	}
	return OIDEntry{
		OID:    "." + n.OID().String(),
		Kind:   n.Kind().String(),
		Module: n.Module().Name(),
		Name:   n.Name(),
	}, true
}

// WriteOIDIndex builds the index of the MIB collections under root and
// saves it as root/OIDIndexFile, replacing any earlier one.
func WriteOIDIndex(ctx context.Context, root string) error {
	f, err := os.CreateTemp(root, OIDIndexFile+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op once renamed
	if err := BuildOIDIndex(ctx, root, f); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(f.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(f.Name(), path.Join(root, OIDIndexFile))
}

// ReadOIDIndex reads an index written by BuildOIDIndex.
func ReadOIDIndex(r io.Reader) (*OIDIndex, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	ix := newOIDIndex()
	txn := ix.units.Txn()
	sc := bufio.NewScanner(gz)
	line := 0
	for sc.Scan() {
		line++
		f := strings.Split(sc.Text(), "\t")
		if len(f) != 4 {
			return nil, fmt.Errorf("OID index line %d: want 4 fields, got %d", line, len(f))
		}
		e := OIDEntry{OID: f[0], Kind: f[1], Module: f[2], Name: f[3]}
		ix.names[e.OID] = e
		if e.Kind == "table" || e.Kind == "scalar" {
			txn.Insert([]byte(e.OID+"."), e)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	ix.units = txn.Commit()
	return ix, nil
}

var (
	indexMu    sync.Mutex
	indexCache = map[string]*OIDIndex{}
)

// LoadOIDIndex loads root/OIDIndexFile, caching it for later calls.
func LoadOIDIndex(root string) (*OIDIndex, error) {
	indexMu.Lock()
	defer indexMu.Unlock()
	if ix, ok := indexCache[root]; ok {
		return ix, nil
	}
	name := path.Join(root, OIDIndexFile)
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("opening OID index (build it with WriteOIDIndex or `mibinfo index`): %w", err)
	}
	defer f.Close()
	ix, err := ReadOIDIndex(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	indexCache[root] = ix
	return ix, nil
}
