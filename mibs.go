// Copyright 2016 Paul Stuart. All rights reserved.
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file.

package snmputil

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/golangsnmp/gomib"
	gomibmib "github.com/golangsnmp/gomib/mib"
	radix "github.com/hashicorp/go-immutable-radix"
	"github.com/gosnmp/gosnmp"
)

// MibInfo contains all the details of a MIB entry
type MibInfo struct {
	Name        string
	OID         string
	Syntax      string
	Default     string
	Hint        string
	Index       string
	Units       string
	Access      string
	Augments    string
	Status      string
	Description string
	// Enums maps the values of an enumerated INTEGER to their labels.
	Enums map[int]string `json:",omitempty"`
	// Bits maps the bit positions of a BITS value to their labels.
	Bits map[int]string `json:",omitempty"`
}

type oidInfo struct {
	Name  string
	Index int
	Fn    pduReader
}

type mibFunc func(MibInfo)
type pduReader func(gosnmp.SnmpPDU) (any, error)

var (
	oidBase   = make(map[string]oidInfo)
	dupeNames = make(map[string]string)

	// oidLookup is a lookup table to find the dotted form of a symbolic name
	lookupOID = make(map[string]string)

	look = regexp.MustCompile(`([a-zA-Z0-9]+)\(([0-9]+)\)`)
	list = regexp.MustCompile(`([a-zA-Z]+)\s+{(.*)}`)


	mu sync.Mutex
)

func (o oidInfo) String() string {
	return o.Name[o.Index:]
}

// rootOID when given a map of names and their OIDs
// returns a function that returns the root OID
// of a full OID with index
func rootOID(m map[string]string) func(string) string {
	tree := radix.New()
	for name, oid := range m {
		tree, _, _ = tree.Insert([]byte(oid), name)
	}

	return func(oid string) string {
		if sub, _, ok := tree.Root().LongestPrefix([]byte(oid)); ok {
			return string(sub)
		}
		return ""
	}
}

// oidReader adds MibInfo to a database of OIDs and their handlers
func oidReader(m MibInfo) {
	index := strings.Index(m.Name, "::")
	if index > 0 {
		index += 2
	}
	oid := m.OID
	if oid[0] != '.' {
		oid = "." + oid
	}
	name := m.Name[index:]
	mu.Lock()
	if o, ok := lookupOID[name]; ok {
		index = 0
		dupeNames[name] = o
		name = m.Name
	} else {
		lookupOID[name] = oid
	}
	mu.Unlock()
	oidBase[oid] = oidInfo{Name: m.Name, Index: index, Fn: pduFunc(m)}
	rtree, _, _ = rtree.Insert([]byte(oid), name)
}

// pduFunc returns a pduReader based upon the OID type and hints
// TODO: add other hinted formats functions here
func pduFunc(m MibInfo) pduReader {
	if m.Hint == "2d-1d-1d,1d:1d:1d.1d,1a1d:1d" {
		return dateTime
	}
	if len(m.Bits) > 0 {
		return bitFormatter(m.Bits)
	}
	if len(m.Enums) > 0 {
		return intFormatter(m.Enums)
	}
	// Caches written before Enums/Bits existed carry the labels in
	// Syntax, e.g. "INTEGER {up(1), down(2)}".
	if fn := numberType(m.Syntax); fn != nil {
		return fn
	}
	return pduType
}

// mibFile decodes a stream
func mibFile(r io.Reader, fn mibFunc) error {
	dec := json.NewDecoder(r)
	for {
		var m MibInfo
		if err := dec.Decode(&m); err == io.EOF {
			break
		} else if err != nil {
			return err
		}
		fn(m)
	}
	return nil
}

const (
	// ObserviumURL is the location of the Observium community edition tarball.
	ObserviumURL = "http://www.observium.org/observium-community-latest.tar.gz"

	// CiscoURL is a tarball of the main branch of https://github.com/cisco/cisco-mibs,
	// the official home of Cisco's MIBs since ftp.cisco.com was retired.
	CiscoURL = "https://codeload.github.com/cisco/cisco-mibs/tar.gz/refs/heads/main"

	// LibreNMSURL is a tarball of the master branch of https://github.com/librenms/librenms,
	// whose mibs/ directory is the collection browsable at https://mibs.librenms.org/.
	LibreNMSURL = "https://codeload.github.com/librenms/librenms/tar.gz/refs/heads/master"

	// DefaultMIBDir is the root MIB directory. Each source unpacks into
	// its own subdirectory of it, named for the source (see MIBSources).
	DefaultMIBDir = "mibs"

	observiumMIBPrefix = "observium/mibs/"
	ciscoMIBPrefix     = "cisco-mibs-main/v2/"
	libreNMSMIBPrefix  = "librenms-master/mibs/"
)

// MIBSource is a downloadable MIB collection.
type MIBSource struct {
	// Name is the source's name, and its subdirectory of the MIB directory.
	Name string
	// Fetch downloads the collection into dest ("" for its default).
	Fetch func(ctx context.Context, dest string) error
}

// MIBSources lists the MIB collections in search order: when a module
// is found in more than one, the first source listed wins. Vendor-official
// collections come first, then the broader community ones.
var MIBSources = []MIBSource{
	{"cisco", CiscoMIBs},
	{"librenms", LibreNMSMIBs},
	{"observium", ObserviumMIBs},
}

// MIBDir is the root directory searched for downloaded MIB collections
// (see MIBSources). Set it before loading MIBs to use another location.
var MIBDir = DefaultMIBDir

// ObserviumMIBs downloads the Observium community tarball and unpacks its
// MIB collection (observium/mibs/...) into dest, which defaults to
// DefaultMIBDir/observium. It is the equivalent of:
//
//	curl -sL http://www.observium.org/observium-community-latest.tar.gz \
//	  | tar -xz -C mibs/observium --strip-components=2 observium/mibs
func ObserviumMIBs(ctx context.Context, dest string) error {
	if dest == "" {
		dest = path.Join(DefaultMIBDir, "observium")
	}
	return fetchMIBs(ctx, ObserviumURL, dest, observiumMIBPrefix, nil)
}

// CiscoMIBs downloads Cisco's MIB repository and unpacks its SNMPv2 MIBs
// (the repo's v2/ directory) into dest, which defaults to DefaultMIBDir/cisco.
// The v2.tar.gz and old.v2.tar.gz bundles in that directory are skipped,
// since they only repackage the same MIBs. It is the equivalent of:
//
//	curl -sL https://codeload.github.com/cisco/cisco-mibs/tar.gz/refs/heads/main \
//	  | tar -xz -C mibs/cisco --strip-components=2 --exclude='*.tar.gz' cisco-mibs-main/v2
func CiscoMIBs(ctx context.Context, dest string) error {
	if dest == "" {
		dest = path.Join(DefaultMIBDir, "cisco")
	}
	skip := func(rel string) bool { return strings.HasSuffix(rel, ".tar.gz") }
	return fetchMIBs(ctx, CiscoURL, dest, ciscoMIBPrefix, skip)
}

// LibreNMSMIBs downloads the LibreNMS repository and unpacks its MIB
// collection (the repo's mibs/ directory) into dest, which defaults to
// DefaultMIBDir/librenms. The rest of the repository is discarded.
// It is the equivalent of:
//
//	curl -sL https://codeload.github.com/librenms/librenms/tar.gz/refs/heads/master \
//	  | tar -xz -C mibs/librenms --strip-components=2 librenms-master/mibs
func LibreNMSMIBs(ctx context.Context, dest string) error {
	if dest == "" {
		dest = path.Join(DefaultMIBDir, "librenms")
	}
	return fetchMIBs(ctx, LibreNMSURL, dest, libreNMSMIBPrefix, nil)
}

// fetchMIBs downloads the gzipped tarball at url and extracts the entries
// under prefix into dest (created if missing, parents included), with
// prefix stripped. Entries for which skip returns true are ignored.
func fetchMIBs(ctx context.Context, url, dest, prefix string, skip func(rel string) bool) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetching %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetching %s: %s", url, resp.Status)
	}

	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	// os.Root confines all writes to dest, rejecting ../ and symlink escapes.
	root, err := os.OpenRoot(dest)
	if err != nil {
		return err
	}
	defer root.Close()

	return untarMIBs(resp.Body, root, prefix, skip)
}

// untarMIBs extracts entries under prefix from a gzipped tar stream
// into root, with that prefix stripped. Entries for which skip
// (if non-nil) returns true are ignored.
func untarMIBs(r io.Reader, root *os.Root, prefix string, skip func(rel string) bool) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	found := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		rel, ok := strings.CutPrefix(path.Clean(hdr.Name)+"/", prefix)
		if !ok {
			continue
		}
		found = true
		rel = strings.TrimSuffix(rel, "/")
		if rel == "" {
			continue // the prefix directory itself
		}
		if skip != nil && skip(rel) {
			continue
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(rel, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := root.MkdirAll(path.Dir(rel), 0o755); err != nil {
				return err
			}
			if err := writeRootFile(root, rel, hdr.FileInfo().Mode().Perm(), tr); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := root.MkdirAll(path.Dir(rel), 0o755); err != nil {
				return err
			}
			_ = root.Remove(rel)
			if err := root.Symlink(hdr.Linkname, rel); err != nil {
				return err
			}
		}
	}
	if !found {
		return fmt.Errorf("no %s entries found in archive", prefix)
	}
	return nil
}

func writeRootFile(root *os.Root, name string, perm os.FileMode, r io.Reader) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm|0o200)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// LoadMIBs loads saved mib data or creates it
// if the file does not exist
func LoadMIBs(filename, mibs string) error {
	f, err := os.Open(filename)
	if err != nil {
		if f, err = os.Create(filename); err != nil {
			return err
		}
		if err = OIDList(mibs, nil, f); err != nil {
			f.Close()
			return err
		}
		f.Seek(0, 0)
	}
	defer f.Close()
	return mibFile(f, oidReader)
}

// printMibInfo returns a prettyprint handler
func printMibInfo(w io.Writer) mibFunc {
	return func(m MibInfo) {
		if m.Status != "obsolete" {
			b, err := json.MarshalIndent(m, " ", "  ")
			if err != nil {
				log.Println("error:", err)
			}
			fmt.Fprintln(w, string(b))
		}
	}
}

// OIDList generates a list of OIDs and their details
func OIDList(mib string, oids []string, w io.Writer) error {
	if w == nil {
		w = os.Stdout
	}
	if len(oids) > 0 {
		return oidTranslate(mib, oids, printMibInfo(w))
	}
	return mibTranslate(mib, printMibInfo(w))
}

// oidNames returns a map of symbolic name → dotted OID for the given MIB module(s).
func oidNames(mibName string) (map[string]string, error) {
	mb, err := loadMIBModule(mibName)
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(mb.Objects()))
	for _, obj := range mb.Objects() {
		if oid := obj.OID(); oid != nil {
			m[obj.Name()] = "." + oid.String()
		}
	}
	return m, nil
}

// loadMIBModule loads MIB data via gomib. mibName can be a colon-separated
// list of module names, "ALL", or empty (both meaning all available modules).
// Modules are searched for in each MIBSources subdirectory of MIBDir that
// exists, in order, and then in the system (net-snmp/libsmi) MIB paths.
func loadMIBModule(mibName string) (*gomibmib.Mib, error) {
	sources, err := mibSources(MIBDir)
	if err != nil {
		return nil, err
	}
	opts := []gomib.LoadOption{gomib.WithSource(sources...)}
	if mibName != "" && mibName != "ALL" {
		names := strings.Split(mibName, ":")
		opts = append(opts, gomib.WithModules(names...))
	}
	return gomib.Load(context.Background(), opts...)
}

var (
	sourceMu    sync.Mutex
	sourceCache = map[string][]gomib.Source{}
)

// mibSources returns a gomib source for each MIBSources collection found
// under root, in search order, followed by the system MIB paths.
// Indexing walks every file, so the result is cached per root; a
// collection downloaded later in the life of the process is not seen.
func mibSources(root string) ([]gomib.Source, error) {
	sourceMu.Lock()
	defer sourceMu.Unlock()
	if srcs, ok := sourceCache[root]; ok {
		return srcs, nil
	}
	colls, err := collectionSources(root)
	if err != nil {
		return nil, err
	}
	var srcs []gomib.Source
	for _, c := range colls {
		srcs = append(srcs, c.src)
	}
	srcs = append(srcs, systemSources()...)
	sourceCache[root] = srcs
	return srcs, nil
}

type collection struct {
	name string
	src  gomib.Source
}

// collectionSources returns a gomib source for each MIBSources collection
// found under root, in search order.
func collectionSources(root string) ([]collection, error) {
	var colls []collection
	for _, ms := range MIBSources {
		dir := path.Join(root, ms.Name)
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			continue
		}
		src, err := gomib.DirTree(dir)
		if err != nil {
			return nil, fmt.Errorf("indexing %s: %w", dir, err)
		}
		colls = append(colls, collection{ms.Name, src})
	}
	return colls, nil
}

// systemSources returns sources for the system (net-snmp/libsmi) MIB paths.
// gomib.WithSystemPaths would add these, but its Dir sources list a
// symlink to a directory (e.g. Debian's /usr/share/snmp/mibs/iana) as a
// module, which makes loading all modules fail.
func systemSources() []gomib.Source {
	var srcs []gomib.Source
	for _, dir := range gomib.DiscoverSystemPaths() {
		src, err := gomib.Dir(dir)
		if err != nil {
			continue
		}
		srcs = append(srcs, filesOnly{Source: src, dir: dir})
	}
	return srcs
}

// filesOnly is a gomib.Source for a single directory that leaves
// directories out of its module list.
type filesOnly struct {
	gomib.Source
	dir string
}

func (s filesOnly) ListModules() ([]string, error) {
	names, err := s.Source.ListModules()
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(names, func(name string) bool {
		fi, err := os.Stat(path.Join(s.dir, name))
		return err == nil && fi.IsDir()
	}), nil
}

// objectToMibInfo converts a gomib Object into a MibInfo.
func objectToMibInfo(obj *gomibmib.Object) MibInfo {
	m := MibInfo{
		Name:        obj.Module().Name() + "::" + obj.Name(),
		Status:      obj.Status().String(),
		Description: obj.Description(),
		Units:       obj.Units(),
		Access:      obj.Access().String(),
		Hint:        obj.EffectiveDisplayHint(),
	}
	if oid := obj.OID(); oid != nil {
		m.OID = "." + oid.String()
	}
	if t := obj.Type(); t != nil {
		m.Syntax = t.Name()
	}
	if aug := obj.Augments(); aug != nil {
		m.Augments = aug.Name()
	}
	m.Enums = namedValues(obj.EffectiveEnums())
	m.Bits = namedValues(obj.EffectiveBits())
	if dv := obj.DefaultValue(); !dv.IsZero() {
		m.Default = dv.String()
	}
	if idx := obj.Index(); len(idx) > 0 {
		names := make([]string, len(idx))
		for i, e := range idx {
			if e.Object != nil {
				names[i] = e.Object.Name()
			} else {
				names[i] = e.TypeName
			}
		}
		m.Index = strings.Join(names, ", ")
	}
	return m
}

// namedValues converts gomib enum or bit definitions to a value → label map.
func namedValues(nvs []gomibmib.NamedValue) map[int]string {
	if len(nvs) == 0 {
		return nil
	}
	m := make(map[int]string, len(nvs))
	for _, nv := range nvs {
		m[int(nv.Value)] = nv.Label
	}
	return m
}

// mibTranslate applies detailed OID info to fn for all objects in the MIB.
func mibTranslate(mibName string, fn mibFunc) error {
	mb, err := loadMIBModule(mibName)
	if err != nil {
		return err
	}
	for _, obj := range mb.Objects() {
		fn(objectToMibInfo(obj))
	}
	return nil
}

// oidTranslate applies detailed OID info to fn for the specified OIDs.
func oidTranslate(mibName string, oids []string, fn mibFunc) error {
	mb, err := loadMIBModule(mibName)
	if err != nil {
		return err
	}
	for _, oidStr := range oids {
		parsed, err := parseOID(oidStr)
		if err != nil {
			return fmt.Errorf("parsing OID %s: %w", oidStr, err)
		}
		node := mb.NodeByOID(parsed)
		if node == nil {
			log.Printf("OID not found: %s", oidStr)
			continue
		}
		obj := node.Object()
		if obj == nil {
			log.Printf("no object at OID: %s", oidStr)
			continue
		}
		fn(objectToMibInfo(obj))
	}
	return nil
}

// parseOID converts a dotted OID string (with optional leading dot) to a gomib OID.
func parseOID(s string) (gomibmib.OID, error) {
	s = strings.TrimPrefix(s, ".")
	parts := strings.Split(s, ".")
	oid := make(gomibmib.OID, len(parts))
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, err
		}
		oid[i] = uint32(v)
	}
	return oid, nil
}

// looker parses mib SYNTAX, e.g.,
// "BITS {sunday(0), monday(1), tuesday(2), wednesday(3), thursday(4), friday(5), saturday(6)}"
func looker(s string) (kind string, m map[int]string) {
	a := list.FindStringSubmatch(s)
	if len(a) == 3 {
		m = make(map[int]string)
		kind = a[1]
		s := look.FindAllStringSubmatch(a[2], -1)
		for _, x := range s {
			i, _ := strconv.Atoi(x[2])
			m[i] = x[1]
		}
	}
	return
}

func numberType(s string) pduReader {
	if len(s) == 0 {
		return nil
	}
	kind, m := looker(s)
	switch kind {
	case "BITS":
		return bitFormatter(m)
	case "INTEGER":
		return intFormatter(m)
	}
	return nil
}

func bitFormatter(m map[int]string) pduReader {
	return func(pdu gosnmp.SnmpPDU) (any, error) {
		data, ok := pdu.Value.([]byte)
		if !ok {
			return pdu.Value, fmt.Errorf("BITS value is %T, not []byte", pdu.Value)
		}
		names := make([]string, 0, len(data)*8)
		cnt := 0
		for _, d := range data {
			for range 8 {
				if (d & 0x80) == 0x80 {
					if name, ok := m[cnt]; ok {
						names = append(names, name)
					} else {
						return pdu.Value, fmt.Errorf("no label found for index:%d", cnt)
					}
				}
				d <<= 1
				cnt++
			}
		}
		return strings.Join(names, ","), nil
	}
}

func intFormatter(m map[int]string) pduReader {
	return func(pdu gosnmp.SnmpPDU) (any, error) {
		v, ok := pdu.Value.(int)
		if !ok {
			return pdu.Value, fmt.Errorf("enumerated value is %T, not int", pdu.Value)
		}
		if name, ok := m[v]; ok {
			return name, nil
		}
		return pdu.Value, fmt.Errorf("no label found for index:%d", v)
	}
}
