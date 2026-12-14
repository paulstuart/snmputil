// Copyright 2016 Paul Stuart. All rights reserved.
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file.

package snmputil

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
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
func loadMIBModule(mibName string) (*gomibmib.Mib, error) {
	opts := []gomib.LoadOption{gomib.WithSystemPaths()}
	if mibName != "" && mibName != "ALL" {
		names := strings.Split(mibName, ":")
		opts = append(opts, gomib.WithModules(names...))
	}
	return gomib.Load(context.Background(), opts...)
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
		data := pdu.Value.([]byte)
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
		v := pdu.Value.(int)
		if name, ok := m[v]; ok {
			return name, nil
		}
		return pdu.Value, fmt.Errorf("no label found for index:%d", v)
	}
}
