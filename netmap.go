// Copyright 2016 Paul Stuart. All rights reserved.
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file.

package snmputil

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// NetworkMap is the devices of a network and the links between them,
// assembled from the LLDP and CDP neighbors that probed devices report.
type NetworkMap struct {
	Devices []MapDevice
	Links   []Link
}

// MapDevice is a device on the map: one that was probed (Scanned), or
// one known only because a probed device reported it as a neighbor.
type MapDevice struct {
	// ID is the device's key in Link ends: the probed host, or for an
	// unscanned device "mac:<chassis MAC>" or "name:<system name>".
	ID      string
	Name    string
	Scanned bool

	SysObjectName string   `json:",omitempty"`
	Vendor        string   `json:",omitempty"`
	Platform      string   `json:",omitempty"`
	SysDescr      string   `json:",omitempty"`
	ChassisID     string   `json:",omitempty"`
	Addrs         []string `json:",omitempty"`
	Capabilities  []string `json:",omitempty"`
}

// Link is a connection between ports of two devices.
type Link struct {
	A, B LinkEnd
	// Reports are the devices that reported the link, and how.
	Reports []LinkReport
	// Confirmed is set when both ends reported the link.
	Confirmed bool
}

// LinkEnd is one end of a link.
type LinkEnd struct {
	Device string // MapDevice.ID
	Port   string // interface name, or the port ID its neighbor reported
}

// LinkReport records that a device reported a link with a protocol.
type LinkReport struct {
	Protocol string // "lldp" or "cdp"
	From     string // MapDevice.ID of the reporting device
}

// BuildMap assembles a network map from probed devices, which should
// have been probed with ProbeOptions.Topology set.
//
// A reported neighbor is matched to a probed device by, in order: its
// LLDP chassis ID (the probed device's own, or one of its interface
// MACs), one of its management addresses, or its system name with any
// domain left off. A name shared by several probed devices is not used.
// Neighbors that match no probed device are added as unscanned devices,
// merged across reports by chassis MAC or name.
func BuildMap(devices []*DeviceInfo) *NetworkMap {
	b := mapBuilder{
		devs:      map[string]*MapDevice{},
		byChassis: map[string]string{},
		byAddr:    map[string]string{},
		byName:    map[string]string{},
		ifaces:    map[string][]Interface{},
		links:     map[[2]LinkEnd]*Link{},
	}
	for _, d := range devices {
		if d != nil {
			b.addScanned(d)
		}
	}
	for _, d := range devices {
		if d == nil {
			continue
		}
		for _, n := range d.Neighbors {
			b.addReport(d.Host, n)
		}
	}
	return b.result()
}

type mapBuilder struct {
	devs      map[string]*MapDevice
	byChassis map[string]string // normalized chassis ID or MAC → device ID
	byAddr    map[string]string // IP address → device ID, "" if ambiguous
	byName    map[string]string // short name → device ID, "" if ambiguous
	ifaces    map[string][]Interface
	links     map[[2]LinkEnd]*Link
	order     [][2]LinkEnd
}

func (b *mapBuilder) addScanned(d *DeviceInfo) {
	id := d.Host
	md := &MapDevice{
		ID: id, Name: cmp.Or(d.SysName, d.Host), Scanned: true,
		SysObjectName: d.SysObjectName, Vendor: d.Vendor, SysDescr: d.SysDescr,
		ChassisID: d.ChassisID,
	}
	b.devs[id] = md
	b.ifaces[id] = d.Interfaces

	if d.ChassisID != "" {
		b.byChassis[normalID(d.ChassisID)] = id
	}
	if a, err := netip.ParseAddr(d.Host); err == nil {
		b.addAddr(a, id)
		md.Addrs = append(md.Addrs, a.String())
	}
	for _, ifc := range d.Interfaces {
		// Many devices use a port's MAC as their LLDP chassis ID;
		// the device's own chassis ID, set above, still wins.
		if ifc.MAC != "" {
			if _, ok := b.byChassis[ifc.MAC]; !ok {
				b.byChassis[ifc.MAC] = id
			}
		}
		for _, a := range ifc.Addrs {
			if ip, err := netip.ParseAddr(a); err == nil && identifying(ip) {
				b.addAddr(ip, id)
				if !slices.Contains(md.Addrs, a) {
					md.Addrs = append(md.Addrs, a)
				}
			}
		}
	}
	b.addName(shortName(md.Name), id)
}

// identifying reports whether an address can tell devices apart:
// loopback and link-local addresses repeat from device to device.
func identifying(ip netip.Addr) bool {
	return !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified()
}

// addAddr records an address for a device, marking it ambiguous if
// another device has it too, as with the default Docker bridge address.
func (b *mapBuilder) addAddr(ip netip.Addr, id string) {
	a := ip.String()
	if prev, ok := b.byAddr[a]; ok && prev != id {
		b.byAddr[a] = ""
		return
	}
	b.byAddr[a] = id
}

// addName records a short name for a device, marking it ambiguous if
// another device already has it.
func (b *mapBuilder) addName(name, id string) {
	if name == "" {
		return
	}
	if prev, ok := b.byName[name]; ok && prev != id {
		b.byName[name] = ""
		return
	}
	b.byName[name] = id
}

// resolve finds the device a neighbor report refers to.
func (b *mapBuilder) resolve(n Neighbor) (string, bool) {
	if n.ChassisID != "" {
		if id, ok := b.byChassis[normalID(n.ChassisID)]; ok {
			return id, true
		}
	}
	for _, a := range n.MgmtAddrs {
		if id := b.byAddr[a]; id != "" {
			return id, true
		}
	}
	if id := b.byName[shortName(neighborName(n))]; id != "" {
		return id, true
	}
	return "", false
}

func (b *mapBuilder) addReport(from string, n Neighbor) {
	remote, ok := b.resolve(n)
	if !ok {
		remote = b.addUnscanned(n)
	}
	if remote == from {
		return // a device hearing itself, e.g. through a loop
	}
	local := LinkEnd{Device: from, Port: cmp.Or(n.LocalPort, localPortFallback(n))}
	far := LinkEnd{Device: remote, Port: b.remotePort(remote, n)}

	key := [2]LinkEnd{local, far}
	if compareEnds(far, local) < 0 {
		key = [2]LinkEnd{far, local}
	}
	l := b.links[key]
	if l == nil {
		l = &Link{A: key[0], B: key[1]}
		b.links[key] = l
		b.order = append(b.order, key)
	}
	r := LinkReport{Protocol: n.Protocol, From: from}
	if !slices.Contains(l.Reports, r) {
		l.Reports = append(l.Reports, r)
	}
}

func localPortFallback(n Neighbor) string {
	if n.LocalIfIndex != 0 {
		return "ifIndex " + strconv.Itoa(n.LocalIfIndex)
	}
	return "unknown"
}

// addUnscanned adds, or finds, the device for a neighbor that matches no
// probed device.
func (b *mapBuilder) addUnscanned(n Neighbor) string {
	name := neighborName(n)
	var id string
	if n.ChassisIDType == "mac" && n.ChassisID != "" {
		id = "mac:" + n.ChassisID
	} else {
		id = "name:" + cmp.Or(shortName(name), normalID(n.ChassisID))
	}
	md := b.devs[id]
	if md == nil {
		md = &MapDevice{ID: id, Name: cmp.Or(name, n.ChassisID), ChassisID: n.ChassisID}
		b.devs[id] = md
		if n.ChassisID != "" {
			b.byChassis[normalID(n.ChassisID)] = id
		}
		b.addName(shortName(name), id)
	}
	// Fill in what this report adds.
	md.Platform = cmp.Or(md.Platform, n.Platform)
	md.SysDescr = cmp.Or(md.SysDescr, n.SysDescr)
	for _, a := range n.MgmtAddrs {
		if !slices.Contains(md.Addrs, a) {
			md.Addrs = append(md.Addrs, a)
			if ip, err := netip.ParseAddr(a); err == nil && identifying(ip) {
				b.addAddr(ip, id)
			}
		}
	}
	for _, c := range n.Capabilities {
		if !slices.Contains(md.Capabilities, c) {
			md.Capabilities = append(md.Capabilities, c)
		}
	}
	return id
}

// remotePort names the neighbor's port. For a probed device it is matched
// to that device's interface name, so both ends' reports of a link agree.
func (b *mapBuilder) remotePort(remote string, n Neighbor) string {
	for _, ifc := range b.ifaces[remote] {
		switch {
		case n.PortIDType == "mac" && ifc.MAC != "" && ifc.MAC == n.PortID:
		case n.PortIDType == "local" && n.PortID == strconv.Itoa(ifc.Index):
		case n.PortID != "" && slices.Contains([]string{ifc.Name, ifc.Descr, ifc.Alias}, n.PortID):
		case n.PortDescr != "" && (n.PortDescr == ifc.Name || n.PortDescr == ifc.Descr):
		default:
			continue
		}
		return cmp.Or(ifc.Name, ifc.Descr)
	}
	return cmp.Or(n.PortID, n.PortDescr, "unknown")
}

func (b *mapBuilder) result() *NetworkMap {
	m := &NetworkMap{Devices: []MapDevice{}, Links: []Link{}}
	for _, d := range b.devs {
		m.Devices = append(m.Devices, *d)
	}
	slices.SortFunc(m.Devices, func(x, y MapDevice) int { return strings.Compare(x.ID, y.ID) })
	for _, k := range b.order {
		l := b.links[k]
		from := map[string]bool{}
		for _, r := range l.Reports {
			from[r.From] = true
		}
		l.Confirmed = from[l.A.Device] && from[l.B.Device]
		m.Links = append(m.Links, *l)
	}
	slices.SortFunc(m.Links, func(x, y Link) int {
		return cmp.Or(compareEnds(x.A, y.A), compareEnds(x.B, y.B))
	})
	return m
}

func compareEnds(x, y LinkEnd) int {
	return cmp.Or(strings.Compare(x.Device, y.Device), strings.Compare(x.Port, y.Port))
}

// neighborName is the best name a report gives for the remote device.
// A CDP device ID may carry a serial number in parentheses.
func neighborName(n Neighbor) string {
	name := cmp.Or(n.SysName, n.ChassisID)
	if i := strings.IndexByte(name, '('); i > 0 {
		name = name[:i]
	}
	return strings.TrimSpace(name)
}

// shortName lowercases a host name and leaves off its domain; an IP
// address is kept whole.
func shortName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if _, err := netip.ParseAddr(name); err == nil {
		return name
	}
	host, _, _ := strings.Cut(name, ".")
	return host
}

// normalID normalizes a chassis ID for matching: MACs in any common
// notation (00:1C:73:.., 001c.73.., 00-1c-73-..) become 00:1c:73:..;
// anything else is lowercased.
func normalID(id string) string {
	hex := strings.Map(func(r rune) rune {
		switch {
		case r == ':' || r == '-' || r == '.':
			return -1
		case '0' <= r && r <= '9', 'a' <= r && r <= 'f':
			return r
		case 'A' <= r && r <= 'F':
			return r + ('a' - 'A')
		}
		return 'x'
	}, id)
	if len(hex) == 12 && !strings.ContainsRune(hex, 'x') {
		var parts []string
		for i := 0; i < 12; i += 2 {
			parts = append(parts, hex[i:i+2])
		}
		return strings.Join(parts, ":")
	}
	return strings.ToLower(id)
}

// WriteDOT writes the map in Graphviz DOT format, e.g. for
// `dot -Tsvg map.dot > map.svg`. Unscanned devices are dashed boxes;
// links reported from only one end are dashed lines.
func (m *NetworkMap) WriteDOT(w io.Writer) error {
	bw := bufio.NewWriter(w)
	fmt.Fprintln(bw, "graph network {")
	fmt.Fprintln(bw, "  node [shape=box, fontname=Helvetica, fontsize=10];")
	fmt.Fprintln(bw, "  edge [fontname=Helvetica, fontsize=8];")
	for _, d := range m.Devices {
		label := d.Name
		if detail := cmp.Or(d.Platform, productName(d.SysObjectName)); detail != "" {
			label += "\n" + detail
		}
		style := ""
		if !d.Scanned {
			style = ", style=dashed"
		}
		fmt.Fprintf(bw, "  %s [label=%s%s];\n", strconv.Quote(d.ID), strconv.Quote(label), style)
	}
	for _, l := range m.Links {
		style := ""
		if !l.Confirmed {
			style = ", style=dashed"
		}
		fmt.Fprintf(bw, "  %s -- %s [taillabel=%s, headlabel=%s%s];\n",
			strconv.Quote(l.A.Device), strconv.Quote(l.B.Device),
			strconv.Quote(l.A.Port), strconv.Quote(l.B.Port), style)
	}
	fmt.Fprintln(bw, "}")
	return bw.Flush()
}

// productName drops the module from a MODULE::name product name.
func productName(s string) string {
	if _, name, ok := strings.Cut(s, "::"); ok {
		return name
	}
	return s
}
