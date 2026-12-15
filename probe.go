// Copyright 2016 Paul Stuart. All rights reserved.
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file.

package snmputil

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
)

const (
	oidSysDescr    = ".1.3.6.1.2.1.1.1.0"
	oidSysObjectID = ".1.3.6.1.2.1.1.2.0"
	oidSysUpTime   = ".1.3.6.1.2.1.1.3.0"
	oidSysContact  = ".1.3.6.1.2.1.1.4.0"
	oidSysName     = ".1.3.6.1.2.1.1.5.0"
	oidSysLocation = ".1.3.6.1.2.1.1.6.0"
	oidSysOREntry  = ".1.3.6.1.2.1.1.9.1"
	oidEnterprises = ".1.3.6.1.4.1"
)

// Credentials are the SNMP settings to try when probing a device.
// A Profile's Host is ignored: the probed host is used instead.
type Credentials struct {
	// Hosts lists the settings for individually configured devices,
	// by host name or address. They are tried before Defaults.
	Hosts map[string][]Profile
	// Defaults are tried, in order, for every device.
	Defaults []Profile
}

// candidates returns the profiles to try for host, in order.
func (c Credentials) candidates(host string) []Profile {
	all := slices.Concat(c.Hosts[host], c.Defaults)
	for i := range all {
		all[i].Host = host
	}
	return all
}

// ProbeOptions tunes Probe. The zero value gives the defaults.
type ProbeOptions struct {
	// Timeout per request while probing (default 2s). Wrong SNMPv1/v2c
	// communities go unanswered, so each one costs a full timeout.
	Timeout time.Duration
	// Retries per request while probing (default 0).
	Retries int
	// MaxRequests caps the GETNEXT requests made to find the device's
	// MIB modules (default 5000). DeviceInfo.Truncated reports hitting it.
	MaxRequests int
	// Root is the subtree searched for MIB modules (default .1.3.6.1).
	Root string
	// Index maps OIDs to modules. Default: LoadOIDIndex(MIBDir).
	Index *OIDIndex
	// Topology also collects the device's interfaces and its LLDP and
	// CDP neighbors.
	Topology bool
}

func (o *ProbeOptions) setDefaults() error {
	if o.Timeout <= 0 {
		o.Timeout = 2 * time.Second
	}
	if o.MaxRequests <= 0 {
		o.MaxRequests = 5000
	}
	if o.Root == "" {
		o.Root = ".1.3.6.1"
	}
	o.Root = normalOID(o.Root)
	if o.Index == nil {
		ix, err := LoadOIDIndex(MIBDir)
		if err != nil {
			return err
		}
		o.Index = ix
	}
	return nil
}

// DeviceInfo describes a probed device.
type DeviceInfo struct {
	Host string
	// Profile holds the settings that worked, secrets included, so it
	// is left out of JSON. Credential describes it without secrets.
	Profile    Profile `json:"-"`
	Credential string

	SysObjectID   string
	SysObjectName string `json:",omitempty"` // e.g. CISCO-PRODUCTS-MIB::catalyst9300
	Enterprise    int    `json:",omitempty"` // IANA enterprise number from SysObjectID
	Vendor        string `json:",omitempty"` // the enterprise's MIB name, e.g. cisco
	SysDescr      string
	SysName       string
	SysContact    string `json:",omitempty"`
	SysLocation   string `json:",omitempty"`
	SysUpTime     time.Duration

	// Capabilities is the agent's own list of what it implements (sysORTable).
	Capabilities []Capability `json:",omitempty"`
	// Modules are the MIB modules the agent returned data for.
	Modules []ModuleData
	// Unknown lists subtrees with data that no indexed MIB defines.
	Unknown []string `json:",omitempty"`
	// Requests is the number of GETNEXT requests used to find Modules.
	Requests int
	// Truncated is set if MaxRequests stopped the search early.
	Truncated bool `json:",omitempty"`

	// The rest is collected if ProbeOptions.Topology is set.
	Interfaces []Interface `json:",omitempty"`
	Neighbors  []Neighbor  `json:",omitempty"`
	// ChassisID is the device's own LLDP chassis ID, which its
	// neighbors report as theirs (Neighbor.ChassisID).
	ChassisID     string `json:",omitempty"`
	ChassisIDType string `json:",omitempty"`
}

// Capability is an entry of the agent's sysORTable.
type Capability struct {
	OID   string
	Name  string `json:",omitempty"` // MODULE::name, if indexed
	Descr string `json:",omitempty"`
}

// ModuleData is a MIB module the agent returned data for.
type ModuleData struct {
	Name    string
	Objects []string // the tables and scalars that had data
}

// Probe finds working credentials for host, identifies the device, and
// finds the MIB modules it has data for.
//
// Modules are found with a sparse walk: a GETNEXT returns the next OID
// that has data, the index names the table or scalar containing it, and
// the walk then jumps past that whole table. That takes one request per
// implemented table or scalar rather than one per row.
func Probe(ctx context.Context, host string, creds Credentials, opts ProbeOptions) (*DeviceInfo, error) {
	if err := opts.setDefaults(); err != nil {
		return nil, err
	}
	client, p, err := findClient(ctx, host, creds, opts)
	if err != nil {
		return nil, err
	}
	defer client.Conn.Close()

	info := &DeviceInfo{Host: host, Profile: p, Credential: describeProfile(p)}
	if err := identify(client, info, opts.Index); err != nil {
		return info, err
	}
	if err := capabilities(client, info, opts.Index); err != nil {
		return info, err
	}
	if err := sparseWalk(ctx, client, info, opts); err != nil {
		return info, err
	}
	if opts.Topology {
		if info.Interfaces, err = readInterfaces(client); err != nil {
			return info, err
		}
		if info.Neighbors, err = readNeighbors(client, info.Interfaces); err != nil {
			return info, err
		}
		if info.ChassisIDType, info.ChassisID, _, err = readLocalChassis(client); err != nil {
			return info, err
		}
	}
	return info, nil
}

// FindProfile returns the first of the candidate credentials for host
// that the device answers.
func FindProfile(ctx context.Context, host string, creds Credentials, opts ProbeOptions) (Profile, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 2 * time.Second
	}
	client, p, err := findClient(ctx, host, creds, opts)
	if err != nil {
		return Profile{}, err
	}
	client.Conn.Close()
	return p, nil
}

// findClient tries each candidate profile with a GET of sysObjectID.0,
// returning a connected client for the first that answers.
func findClient(ctx context.Context, host string, creds Credentials, opts ProbeOptions) (*gosnmp.GoSNMP, Profile, error) {
	cands := creds.candidates(host)
	if len(cands) == 0 {
		return nil, Profile{}, fmt.Errorf("%s: no credentials to try", host)
	}
	var errs []error
	for _, p := range cands {
		if err := ctx.Err(); err != nil {
			return nil, Profile{}, err
		}
		client, err := newClient(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", describeProfile(p), err))
			continue
		}
		client.Context = ctx
		client.Timeout = opts.Timeout
		client.Retries = opts.Retries
		pkt, err := client.Get([]string{oidSysObjectID})
		if err == nil && pkt.Error != gosnmp.NoError {
			err = fmt.Errorf("agent error %v", pkt.Error)
		}
		if err != nil {
			client.Conn.Close()
			errs = append(errs, fmt.Errorf("%s: %w", describeProfile(p), err))
			continue
		}
		// Keep the probe's timing for the rest of the probe; the
		// returned Profile keeps the caller's settings for polling.
		return client, p, nil
	}
	return nil, Profile{}, fmt.Errorf("%s: no working credentials: %w", host, errors.Join(errs...))
}

// describeProfile identifies p without revealing its secrets.
func describeProfile(p Profile) string {
	switch p.Version {
	case "3":
		return fmt.Sprintf("v3 user %q (%s)", p.AuthUser, p.SecLevel)
	case "1":
		return "v1 community"
	default:
		return "v2c community"
	}
}

// identify reads the system group.
func identify(client *gosnmp.GoSNMP, info *DeviceInfo, ix *OIDIndex) error {
	pkt, err := client.Get([]string{oidSysDescr, oidSysObjectID, oidSysUpTime, oidSysContact, oidSysName, oidSysLocation})
	if err != nil {
		return fmt.Errorf("reading system group: %w", err)
	}
	for _, v := range pkt.Variables {
		switch normalOID(v.Name) {
		case oidSysDescr:
			info.SysDescr = pduString(v)
		case oidSysObjectID:
			info.SysObjectID = pduString(v)
		case oidSysUpTime:
			if t, ok := v.Value.(uint32); ok {
				info.SysUpTime = time.Duration(t) * 10 * time.Millisecond
			}
		case oidSysContact:
			info.SysContact = pduString(v)
		case oidSysName:
			info.SysName = pduString(v)
		case oidSysLocation:
			info.SysLocation = pduString(v)
		}
	}
	if info.SysObjectID == "" {
		return nil
	}
	info.SysObjectID = normalOID(info.SysObjectID)
	if e, ok := ix.Name(info.SysObjectID); ok {
		info.SysObjectName = e.String()
	}
	if rest, ok := strings.CutPrefix(info.SysObjectID, oidEnterprises+"."); ok {
		arc, _, _ := strings.Cut(rest, ".")
		if n, err := strconv.Atoi(arc); err == nil {
			info.Enterprise = n
			if e, ok := ix.Name(oidEnterprises + "." + arc); ok {
				info.Vendor = e.Name
			}
		}
	}
	return nil
}

// pduString returns an OctetString or ObjectIdentifier value as a string.
func pduString(v gosnmp.SnmpPDU) string {
	switch x := v.Value.(type) {
	case []byte:
		return cleanString(x)
	case string:
		return x
	}
	return ""
}

// capabilities reads the agent's sysORTable.
func capabilities(client *gosnmp.GoSNMP, info *DeviceInfo, ix *OIDIndex) error {
	ids := map[string]string{}   // row index → sysORID
	descr := map[string]string{} // row index → sysORDescr
	var order []string
	err := bulkWalker(client, oidSysOREntry, func(v gosnmp.SnmpPDU) error {
		rest, ok := strings.CutPrefix(normalOID(v.Name), oidSysOREntry+".")
		if !ok {
			return nil
		}
		col, idx, _ := strings.Cut(rest, ".")
		switch col {
		case "2":
			ids[idx] = normalOID(pduString(v))
			order = append(order, idx)
		case "3":
			descr[idx] = pduString(v)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("reading sysORTable: %w", err)
	}
	for _, idx := range order {
		c := Capability{OID: ids[idx], Descr: descr[idx]}
		if e, ok := ix.Name(c.OID); ok {
			c.Name = e.String()
		}
		info.Capabilities = append(info.Capabilities, c)
	}
	return nil
}

// unknownDepth is how many arcs of an OID that no indexed MIB defines
// are kept as the subtree to report and skip, e.g. enterprises.N.a.b.
const unknownDepth = 9

// sparseWalk finds the modules the agent has data for: see Probe.
func sparseWalk(ctx context.Context, client *gosnmp.GoSNMP, info *DeviceInfo, opts ProbeOptions) error {
	objects := map[string][]string{} // module → tables and scalars
	unknown := map[string]bool{}
	defer func() {
		for _, name := range slices.Sorted(maps.Keys(objects)) {
			info.Modules = append(info.Modules, ModuleData{Name: name, Objects: objects[name]})
		}
		info.Unknown = slices.Sorted(maps.Keys(unknown))
	}()

	cur := opts.Root
	for {
		if info.Requests >= opts.MaxRequests {
			info.Truncated = true
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		pkt, err := client.GetNext([]string{cur})
		info.Requests++
		if err != nil {
			return fmt.Errorf("walking from %s: %w", cur, err)
		}
		if pkt.Error != gosnmp.NoError || len(pkt.Variables) == 0 {
			return nil // SNMPv1 signals the end with noSuchName
		}
		v := pkt.Variables[0]
		switch v.Type {
		case gosnmp.EndOfMibView, gosnmp.NoSuchObject, gosnmp.NoSuchInstance:
			return nil
		}
		name := normalOID(v.Name)
		if !strings.HasPrefix(name+".", opts.Root+".") {
			return nil
		}
		if compareOIDs(name, cur) <= 0 {
			return fmt.Errorf("agent returned %s after %s: OIDs not increasing", name, cur)
		}

		var skip string
		if u, ok := opts.Index.Unit(name); ok {
			objects[u.Module] = append(objects[u.Module], u.Name)
			skip = u.OID
		} else {
			skip = truncateOID(name, unknownDepth)
			unknown[skip] = true
		}
		cur = nextSibling(skip)
		if cur == "" {
			return nil
		}
	}
}

// oidArcs splits a dotted OID into its arcs.
func oidArcs(oid string) []uint64 {
	parts := strings.Split(strings.TrimPrefix(oid, "."), ".")
	arcs := make([]uint64, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return arcs
		}
		arcs = append(arcs, n)
	}
	return arcs
}

func joinArcs(arcs []uint64) string {
	var b strings.Builder
	for _, a := range arcs {
		b.WriteByte('.')
		b.WriteString(strconv.FormatUint(a, 10))
	}
	return b.String()
}

// compareOIDs orders OIDs arc by arc, as an agent does.
func compareOIDs(a, b string) int {
	return slices.Compare(oidArcs(a), oidArcs(b))
}

// truncateOID keeps at most n arcs of oid, and never all of them, so the
// result is a subtree containing oid.
func truncateOID(oid string, n int) string {
	arcs := oidArcs(oid)
	n = min(n, len(arcs)-1)
	return joinArcs(arcs[:max(n, 1)])
}

// nextSibling returns the OID just past the subtree at oid: a GETNEXT
// from it returns the first OID after that subtree. It is "" if there is
// nothing after it.
func nextSibling(oid string) string {
	arcs := oidArcs(oid)
	for len(arcs) > 0 {
		last := len(arcs) - 1
		if arcs[last] < 1<<32-1 {
			arcs[last]++
			return joinArcs(arcs)
		}
		arcs = arcs[:last]
	}
	return ""
}
