// Copyright 2016 Paul Stuart. All rights reserved.
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file.

package snmputil

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"
)

// Interface is a network interface of a device, from IF-MIB.
type Interface struct {
	Index       int
	Name        string `json:",omitempty"` // ifName, e.g. Gi1/0/1
	Descr       string `json:",omitempty"` // ifDescr
	Alias       string `json:",omitempty"` // ifAlias, the configured description
	Type        string `json:",omitempty"` // ifType label, e.g. ethernetCsmacd
	MTU         int    `json:",omitempty"`
	Speed       uint64 `json:",omitempty"` // bits per second
	MAC         string `json:",omitempty"` // ifPhysAddress
	AdminStatus string `json:",omitempty"`
	OperStatus  string `json:",omitempty"`
	// Addrs are the interface's IP addresses.
	Addrs []string `json:",omitempty"`
}

// Neighbor is a directly connected device reported by a discovery
// protocol (LLDP or CDP) on one of the local device's ports.
type Neighbor struct {
	Protocol string // "lldp" or "cdp"

	// LocalIfIndex is the local interface's ifIndex, or 0 if it could
	// not be matched to one. LocalPort is that interface's name.
	LocalIfIndex int
	LocalPort    string

	// ChassisID identifies the remote device: for LLDP usually its base
	// MAC address (ChassisIDType "mac"), for CDP its device ID.
	ChassisID     string
	ChassisIDType string `json:",omitempty"`
	// PortID identifies the remote port: often its name, or a MAC.
	PortID     string
	PortIDType string `json:",omitempty"`
	PortDescr  string `json:",omitempty"`

	SysName      string   `json:",omitempty"`
	SysDescr     string   `json:",omitempty"`
	Platform     string   `json:",omitempty"` // CDP only
	MgmtAddrs    []string `json:",omitempty"`
	Capabilities []string `json:",omitempty"` // enabled capabilities, e.g. bridge, router
}

// Interfaces reads the interfaces of the device at p.
func Interfaces(ctx context.Context, p Profile) ([]Interface, error) {
	client, err := newClient(p)
	if err != nil {
		return nil, err
	}
	defer client.Conn.Close()
	client.Context = ctx
	return readInterfaces(client)
}

// Neighbors reads the LLDP and CDP neighbors of the device at p.
// A device that runs neither protocol has none, which is not an error.
func Neighbors(ctx context.Context, p Profile) ([]Neighbor, error) {
	client, err := newClient(p)
	if err != nil {
		return nil, err
	}
	defer client.Conn.Close()
	client.Context = ctx
	ifs, err := readInterfaces(client)
	if err != nil {
		return nil, err
	}
	return readNeighbors(client, ifs)
}

// IF-MIB columns.
const (
	oidIfEntry     = ".1.3.6.1.2.1.2.2.1"
	oidIfXEntry    = ".1.3.6.1.2.1.31.1.1.1"
	ifDescrCol     = oidIfEntry + ".2"
	ifTypeCol      = oidIfEntry + ".3"
	ifMtuCol       = oidIfEntry + ".4"
	ifSpeedCol     = oidIfEntry + ".5"
	ifPhysAddrCol  = oidIfEntry + ".6"
	ifAdminCol     = oidIfEntry + ".7"
	ifOperCol      = oidIfEntry + ".8"
	ifNameCol      = oidIfXEntry + ".1"
	ifHighSpeedCol = oidIfXEntry + ".15"
	ifAliasCol     = oidIfXEntry + ".18"
)

// interfaceColumns are walked one at a time, so the walk skips the
// counter columns, which are most of the table.
var interfaceColumns = []string{
	ifDescrCol, ifTypeCol, ifMtuCol, ifSpeedCol, ifPhysAddrCol, ifAdminCol, ifOperCol,
	ifNameCol, ifHighSpeedCol, ifAliasCol,
}

// IP address to ifIndex mappings: IP-MIB ipAddressIfIndex covers IPv4
// and IPv6; agents that lack it still have RFC1213 ipAdEntIfIndex (IPv4).
const (
	oidIpAddressIfIndex = ".1.3.6.1.2.1.4.34.1.3"
	oidIpAddressType    = ".1.3.6.1.2.1.4.34.1.4" // unicast(1), anycast(2), broadcast(3)
	oidIpAdEntIfIndex   = ".1.3.6.1.2.1.4.20.1.2"
)

func readInterfaces(client *gosnmp.GoSNMP) ([]Interface, error) {
	pdus, err := walkColumns(client, append(interfaceColumns, oidIpAddressIfIndex, oidIpAddressType, oidIpAdEntIfIndex))
	if err != nil {
		return nil, err
	}
	return parseInterfaces(pdus), nil
}

// parseAddrs maps ifIndex to IP addresses, from ipAddressIfIndex
// (index: addrType.addrLen.addr) or ipAdEntIfIndex (index: the IPv4
// address) results. Broadcast addresses, which ipAddressTable lists
// alongside the interface's own, are left out.
func parseAddrs(pdus []gosnmp.SnmpPDU) map[int][]string {
	broadcast := map[string]bool{} // ipAddressTable index
	for _, pdu := range pdus {
		if rest, ok := strings.CutPrefix(normalOID(pdu.Name), oidIpAddressType+"."); ok && pduInt(pdu) == 3 {
			broadcast[rest] = true
		}
	}
	addrs := map[int][]string{}
	add := func(ifIndex int, a string) {
		if !slices.Contains(addrs[ifIndex], a) {
			addrs[ifIndex] = append(addrs[ifIndex], a)
		}
	}
	for _, pdu := range pdus {
		name := normalOID(pdu.Name)
		if rest, ok := strings.CutPrefix(name, oidIpAddressIfIndex+"."); ok {
			if broadcast[rest] {
				continue
			}
			idx := oidArcs(rest)
			if len(idx) < 2 {
				continue
			}
			if a, ok := indexAddr(idx[0], idx[1:]); ok {
				add(int(pduInt(pdu)), a)
			}
		} else if rest, ok := strings.CutPrefix(name, oidIpAdEntIfIndex+"."); ok {
			if a, err := netip.ParseAddr(rest); err == nil && a.Is4() {
				add(int(pduInt(pdu)), a.String())
			}
		}
	}
	return addrs
}

// walkColumns walks each of the given subtrees, returning every result.
func walkColumns(client *gosnmp.GoSNMP, oids []string) ([]gosnmp.SnmpPDU, error) {
	var all []gosnmp.SnmpPDU
	for _, oid := range oids {
		err := bulkWalker(client, oid, func(pdu gosnmp.SnmpPDU) error {
			all = append(all, pdu)
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walking %s: %w", oid, err)
		}
	}
	return all, nil
}

// parseInterfaces builds interfaces from IF-MIB ifTable and ifXTable
// results, ordered by ifIndex.
func parseInterfaces(pdus []gosnmp.SnmpPDU) []Interface {
	byIndex := map[int]*Interface{}
	get := func(i int) *Interface {
		if byIndex[i] == nil {
			byIndex[i] = &Interface{Index: i}
		}
		return byIndex[i]
	}
	highSpeed := map[int]uint64{}
	for _, pdu := range pdus {
		col, idx, ok := splitColumn(pdu.Name, oidIfEntry, oidIfXEntry)
		if !ok || len(idx) != 1 {
			continue
		}
		i := int(idx[0])
		switch col {
		case ifDescrCol:
			get(i).Descr = pduString(pdu)
		case ifTypeCol:
			get(i).Type = enumLabel("IF-MIB", "ifType", pduInt(pdu))
		case ifMtuCol:
			get(i).MTU = int(pduInt(pdu))
		case ifSpeedCol:
			get(i).Speed = uint64(pduInt(pdu))
		case ifPhysAddrCol:
			if b, ok := pdu.Value.([]byte); ok {
				get(i).MAC = formatMAC(b)
			}
		case ifAdminCol:
			get(i).AdminStatus = enumLabel("IF-MIB", "ifAdminStatus", pduInt(pdu))
		case ifOperCol:
			get(i).OperStatus = enumLabel("IF-MIB", "ifOperStatus", pduInt(pdu))
		case ifNameCol:
			get(i).Name = pduString(pdu)
		case ifHighSpeedCol:
			highSpeed[i] = uint64(pduInt(pdu))
		case ifAliasCol:
			get(i).Alias = pduString(pdu)
		}
	}
	// ifSpeed tops out at 4.29 Gb/s; ifHighSpeed is in Mb/s.
	for i, hs := range highSpeed {
		if ifc := byIndex[i]; ifc != nil && (ifc.Speed == 1<<32-1 || hs*1_000_000 > ifc.Speed) {
			ifc.Speed = hs * 1_000_000
		}
	}
	for i, a := range parseAddrs(pdus) {
		if ifc := byIndex[i]; ifc != nil {
			ifc.Addrs = a
		}
	}
	ifs := make([]Interface, 0, len(byIndex))
	for _, ifc := range byIndex {
		ifs = append(ifs, *ifc)
	}
	slices.SortFunc(ifs, func(a, b Interface) int { return a.Index - b.Index })
	return ifs
}

// LLDP-MIB (IEEE 802.1AB-2005) tables.
const (
	oidLldpLocChassisIdSubtype = ".1.0.8802.1.1.2.1.3.1.0"
	oidLldpLocChassisId        = ".1.0.8802.1.1.2.1.3.2.0"

	oidLldpLocPortEntry  = ".1.0.8802.1.1.2.1.3.7.1"
	oidLldpRemEntry      = ".1.0.8802.1.1.2.1.4.1.1"
	oidLldpRemManAddrEnt = ".1.0.8802.1.1.2.1.4.2.1"
	// CISCO-CDP-MIB cdpCacheTable.
	oidCdpCacheEntry = ".1.3.6.1.4.1.9.9.23.1.2.1.1"
)

func readNeighbors(client *gosnmp.GoSNMP, ifs []Interface) ([]Neighbor, error) {
	lldp, err := walkColumns(client, []string{oidLldpLocPortEntry, oidLldpRemEntry, oidLldpRemManAddrEnt})
	if err != nil {
		return nil, err
	}
	cdp, err := walkColumns(client, []string{oidCdpCacheEntry})
	if err != nil {
		return nil, err
	}
	ns := append(parseLLDP(lldp, ifs), parseCDP(cdp, ifs)...)
	if ns == nil {
		ns = []Neighbor{} // none found, as opposed to not collected
	}
	return ns, nil
}

// readLocalChassis reads the device's own LLDP chassis ID: the ID its
// neighbors report for it. ok is false if the device does not run LLDP.
func readLocalChassis(client *gosnmp.GoSNMP) (kind, id string, ok bool, err error) {
	pkt, err := client.Get([]string{oidLldpLocChassisIdSubtype, oidLldpLocChassisId})
	if err != nil {
		return "", "", false, fmt.Errorf("reading LLDP chassis ID: %w", err)
	}
	var subtype int64
	var raw []byte
	for _, v := range pkt.Variables {
		switch normalOID(v.Name) {
		case oidLldpLocChassisIdSubtype:
			if v.Type == gosnmp.Integer {
				subtype = pduInt(v)
			}
		case oidLldpLocChassisId:
			raw, _ = v.Value.([]byte)
		}
	}
	if subtype == 0 || len(raw) == 0 {
		return "", "", false, nil
	}
	kind, id = lldpID(subtype, raw, lldpChassisSubtypes, 4)
	return kind, id, true, nil
}

// lldpKey identifies a row of lldpRemTable: its local port and remote index
// (the time mark that leads the index is left out).
type lldpKey struct{ port, rem uint64 }

// parseLLDP builds neighbors from lldpLocPortTable, lldpRemTable and
// lldpRemManAddrTable results.
func parseLLDP(pdus []gosnmp.SnmpPDU, ifs []Interface) []Neighbor {
	locPorts := map[uint64]*lldpLocPort{}
	rows := map[lldpKey]*Neighbor{}
	var order []lldpKey
	row := func(k lldpKey) *Neighbor {
		if rows[k] == nil {
			rows[k] = &Neighbor{Protocol: "lldp"}
			order = append(order, k)
		}
		return rows[k]
	}
	chassisType := map[lldpKey]int64{}
	portType := map[lldpKey]int64{}

	for _, pdu := range pdus {
		name := normalOID(pdu.Name)
		switch {
		case strings.HasPrefix(name, oidLldpLocPortEntry+"."):
			col, idx, ok := splitColumn(name, oidLldpLocPortEntry)
			if !ok || len(idx) != 1 {
				continue
			}
			lp := locPorts[idx[0]]
			if lp == nil {
				lp = &lldpLocPort{}
				locPorts[idx[0]] = lp
			}
			switch col {
			case oidLldpLocPortEntry + ".2":
				lp.idType = pduInt(pdu)
			case oidLldpLocPortEntry + ".3":
				lp.id, _ = pdu.Value.([]byte)
			case oidLldpLocPortEntry + ".4":
				lp.descr = pduString(pdu)
			}

		case strings.HasPrefix(name, oidLldpRemEntry+"."):
			col, idx, ok := splitColumn(name, oidLldpRemEntry)
			if !ok || len(idx) != 3 {
				continue
			}
			k := lldpKey{idx[1], idx[2]}
			n := row(k)
			b, _ := pdu.Value.([]byte)
			switch col {
			case oidLldpRemEntry + ".4":
				chassisType[k] = pduInt(pdu)
			case oidLldpRemEntry + ".5":
				n.ChassisID = string(b) // formatted below, once its type is known
			case oidLldpRemEntry + ".6":
				portType[k] = pduInt(pdu)
			case oidLldpRemEntry + ".7":
				n.PortID = string(b)
			case oidLldpRemEntry + ".8":
				n.PortDescr = pduString(pdu)
			case oidLldpRemEntry + ".9":
				n.SysName = pduString(pdu)
			case oidLldpRemEntry + ".10":
				n.SysDescr = pduString(pdu)
			case oidLldpRemEntry + ".12":
				n.Capabilities = bitLabels(b, lldpCapabilities)
			}

		case strings.HasPrefix(name, oidLldpRemManAddrEnt+"."):
			// Index: timeMark.localPort.remIndex.addrSubtype.addrLen.addr...
			_, idx, ok := splitColumn(name, oidLldpRemManAddrEnt)
			if !ok || len(idx) < 5 {
				continue
			}
			if addr, ok := indexAddr(idx[3], idx[4:]); ok {
				n := row(lldpKey{idx[1], idx[2]})
				if !slices.Contains(n.MgmtAddrs, addr) {
					n.MgmtAddrs = append(n.MgmtAddrs, addr)
				}
			}
		}
	}

	var out []Neighbor
	for _, k := range order {
		n := rows[k]
		if n.ChassisID == "" && n.PortID == "" {
			continue // only a management address row
		}
		n.ChassisIDType, n.ChassisID = lldpID(chassisType[k], []byte(n.ChassisID), lldpChassisSubtypes, 4)
		n.PortIDType, n.PortID = lldpID(portType[k], []byte(n.PortID), lldpPortSubtypes, 3)
		n.LocalIfIndex, n.LocalPort = matchLLDPPort(k.port, locPorts[k.port], ifs)
		out = append(out, *n)
	}
	return out
}

var (
	lldpChassisSubtypes = map[int64]string{
		1: "chassisComponent", 2: "interfaceAlias", 3: "portComponent", 4: "mac",
		5: "networkAddress", 6: "interfaceName", 7: "local",
	}
	lldpPortSubtypes = map[int64]string{
		1: "interfaceAlias", 2: "portComponent", 3: "mac", 4: "networkAddress",
		5: "interfaceName", 6: "agentCircuitId", 7: "local",
	}
	// LldpSystemCapabilitiesMap bits, most significant first.
	lldpCapabilities = []string{
		"other", "repeater", "bridge", "wlanAccessPoint", "router",
		"telephone", "docsisCableDevice", "stationOnly",
	}
)

// lldpID formats an LLDP chassis or port ID by its subtype. macType is
// the subtype that means a MAC address (4 for chassis IDs, 3 for ports).
func lldpID(subtype int64, b []byte, names map[int64]string, macType int64) (kind, id string) {
	kind = names[subtype]
	switch {
	case subtype == macType && len(b) == 6:
		return kind, formatMAC(b)
	case kind == "networkAddress" && len(b) > 1:
		// IANA address family, then the address.
		if a, ok := netip.AddrFromSlice(b[1:]); ok {
			return kind, a.String()
		}
	}
	if utf8.Valid(b) && !slices.ContainsFunc([]rune(string(b)), func(r rune) bool { return r < ' ' && r != '\t' }) {
		return kind, strings.TrimRight(string(b), "\x00")
	}
	return kind, formatHex(b)
}

// lldpLocPort is a row of lldpLocPortTable.
type lldpLocPort struct {
	idType int64
	id     []byte
	descr  string
}

// matchLLDPPort finds the local interface for an LLDP local port number.
// The port number is often, but not always, the ifIndex; the port's ID
// (by subtype) and description, from loc if known, are matched first.
func matchLLDPPort(portNum uint64, loc *lldpLocPort, ifs []Interface) (int, string) {
	if loc != nil {
		idType, id, descr := loc.idType, loc.id, loc.descr
		sid := string(id)
		for _, ifc := range ifs {
			switch {
			case idType == 3 && len(id) == 6 && ifc.MAC == formatMAC(id) && ifc.MAC != "":
			case (idType == 5 || idType == 7 || idType == 1) && sid != "" &&
				(sid == ifc.Name || sid == ifc.Descr || sid == ifc.Alias):
			case descr != "" && (descr == ifc.Name || descr == ifc.Descr):
			default:
				continue
			}
			return ifc.Index, ifc.Name
		}
		// A local subtype ID that is a number is usually the ifIndex.
		if idType == 7 {
			if n, err := strconv.Atoi(sid); err == nil {
				portNum = uint64(n)
			}
		}
	}
	for _, ifc := range ifs {
		if uint64(ifc.Index) == portNum {
			return ifc.Index, ifc.Name
		}
	}
	return 0, ""
}

// indexAddr decodes an InetAddress from a table index: type 1 is IPv4,
// type 2 IPv6, each preceded by its length.
func indexAddr(addrType uint64, rest []uint64) (string, bool) {
	if len(rest) < 1 || uint64(len(rest)-1) < rest[0] {
		return "", false
	}
	n := rest[0]
	if (addrType == 1 && n != 4) || (addrType == 2 && n != 16) || (addrType != 1 && addrType != 2) {
		return "", false
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rest[1+i])
	}
	a, ok := netip.AddrFromSlice(b)
	if !ok {
		return "", false
	}
	return a.String(), true
}

// parseCDP builds neighbors from CISCO-CDP-MIB cdpCacheTable results.
// The table is indexed by local ifIndex and a device index.
func parseCDP(pdus []gosnmp.SnmpPDU, ifs []Interface) []Neighbor {
	type key struct{ ifIndex, dev uint64 }
	rows := map[key]*Neighbor{}
	addrType := map[key]int64{}
	addrs := map[key][]byte{}
	var order []key
	for _, pdu := range pdus {
		col, idx, ok := splitColumn(pdu.Name, oidCdpCacheEntry)
		if !ok || len(idx) != 2 {
			continue
		}
		k := key{idx[0], idx[1]}
		n := rows[k]
		if n == nil {
			n = &Neighbor{Protocol: "cdp", LocalIfIndex: int(idx[0])}
			rows[k] = n
			order = append(order, k)
		}
		b, _ := pdu.Value.([]byte)
		switch col {
		case oidCdpCacheEntry + ".3":
			addrType[k] = pduInt(pdu)
		case oidCdpCacheEntry + ".4":
			addrs[k] = b
		case oidCdpCacheEntry + ".5":
			n.SysDescr = pduString(pdu)
		case oidCdpCacheEntry + ".6":
			n.ChassisID = pduString(pdu)
			n.ChassisIDType = "deviceId"
		case oidCdpCacheEntry + ".7":
			n.PortID = pduString(pdu)
			n.PortIDType = "interfaceName"
		case oidCdpCacheEntry + ".8":
			n.Platform = pduString(pdu)
		case oidCdpCacheEntry + ".9":
			if len(b) == 4 {
				n.Capabilities = cdpCaps(uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]))
			}
		}
	}
	out := make([]Neighbor, 0, len(order))
	for _, k := range order {
		n := rows[k]
		// CiscoNetworkProtocol 1 is IP.
		if addrType[k] == 1 && len(addrs[k]) == 4 {
			a, _ := netip.AddrFromSlice(addrs[k])
			n.MgmtAddrs = []string{a.String()}
		}
		// The device ID is often the host name, sometimes with a domain
		// or a serial number in parentheses.
		n.SysName = n.ChassisID
		for _, ifc := range ifs {
			if ifc.Index == n.LocalIfIndex {
				n.LocalPort = ifc.Name
			}
		}
		out = append(out, *n)
	}
	return out
}

// cdpCaps decodes the CDP capabilities bitmask.
func cdpCaps(v uint32) []string {
	names := []string{"router", "transparentBridge", "sourceRouteBridge", "switch", "host", "igmp", "repeater", "voipPhone", "remotelyManaged", "cvtaStpDispute", "twoPortMacRelay"}
	var out []string
	for i, name := range names {
		if v&(1<<i) != 0 {
			out = append(out, name)
		}
	}
	return out
}

// splitColumn splits a table cell OID into its column OID (entry.N) and
// index arcs, for the first of the given entry OIDs it falls under.
func splitColumn(oid string, entries ...string) (col string, idx []uint64, ok bool) {
	oid = normalOID(oid)
	for _, entry := range entries {
		rest, found := strings.CutPrefix(oid, entry+".")
		if !found {
			continue
		}
		c, ix, _ := strings.Cut(rest, ".")
		if ix == "" {
			return "", nil, false
		}
		return entry + "." + c, oidArcs(ix), true
	}
	return "", nil, false
}

// bitLabels returns the labels of the bits set in a BITS value; bit 0 is
// the most significant bit of the first byte.
func bitLabels(b []byte, labels []string) []string {
	var out []string
	for i, label := range labels {
		if i/8 < len(b) && b[i/8]&(0x80>>(i%8)) != 0 {
			out = append(out, label)
		}
	}
	return out
}

func pduInt(pdu gosnmp.SnmpPDU) int64 {
	if pdu.Value == nil {
		return 0
	}
	switch pdu.Value.(type) {
	case []byte, string:
		return 0
	}
	return gosnmp.ToBigInt(pdu.Value).Int64()
}

func formatMAC(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	parts := make([]string, len(b))
	for i, x := range b {
		parts[i] = fmt.Sprintf("%02x", x)
	}
	return strings.Join(parts, ":")
}

func formatHex(b []byte) string {
	return fmt.Sprintf("%x", b)
}

var (
	enumMu    sync.Mutex
	enumCache = map[string]map[int]string{}
)

// enumLabel returns the label of value for an enumerated object, from the
// compiled MIBs, or the number as text if the label is not known.
func enumLabel(module, object string, value int64) string {
	key := module + "::" + object
	enumMu.Lock()
	labels, ok := enumCache[key]
	if !ok {
		labels = loadEnum(module, object)
		enumCache[key] = labels
	}
	enumMu.Unlock()
	if l, ok := labels[int(value)]; ok {
		return l
	}
	return strconv.FormatInt(value, 10)
}

func loadEnum(module, object string) map[int]string {
	mb, err := loadMIBModule(module)
	if err != nil {
		return nil
	}
	obj := mb.Object(object)
	if obj == nil {
		return nil
	}
	return namedValues(obj.EffectiveEnums())
}
