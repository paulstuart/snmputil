package snmputil

import (
	"reflect"
	"slices"
	"testing"

	"github.com/gosnmp/gosnmp"
)

func intPDU(oid string, v int) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: v}
}

func gaugePDU(oid string, v uint) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Gauge32, Value: v}
}

func strPDU(oid string, v string) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.OctetString, Value: []byte(v)}
}

func bytesPDU(oid string, v ...byte) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.OctetString, Value: v}
}

// seedIFMIBLabels stands in for the compiled IF-MIB, so tests do not
// depend on which MIBs are installed.
func seedIFMIBLabels(t *testing.T) {
	t.Helper()
	enumMu.Lock()
	defer enumMu.Unlock()
	enumCache["IF-MIB::ifType"] = map[int]string{6: "ethernetCsmacd", 24: "softwareLoopback"}
	enumCache["IF-MIB::ifAdminStatus"] = map[int]string{1: "up", 2: "down"}
	enumCache["IF-MIB::ifOperStatus"] = map[int]string{1: "up", 2: "down"}
}

// torInterfaces is a top-of-rack switch: a server port and a 100G uplink
// whose ifIndex (1049) is not its LLDP port number (49).
func torInterfaces() []gosnmp.SnmpPDU {
	return []gosnmp.SnmpPDU{
		strPDU(ifDescrCol+".5", "Ethernet5"),
		intPDU(ifTypeCol+".5", 6),
		intPDU(ifMtuCol+".5", 9216),
		gaugePDU(ifSpeedCol+".5", 1_000_000_000*10%(1<<32)), // 10G wraps ifSpeed
		bytesPDU(ifPhysAddrCol+".5", 0x00, 0x1c, 0x73, 0xaa, 0xbb, 0x05),
		intPDU(ifAdminCol+".5", 1),
		intPDU(ifOperCol+".5", 1),
		strPDU(ifNameCol+".5", "Ethernet5"),
		gaugePDU(ifHighSpeedCol+".5", 10_000),
		strPDU(ifAliasCol+".5", "web01 eno1"),

		strPDU(ifDescrCol+".1049", "Ethernet49/1"),
		intPDU(ifTypeCol+".1049", 6),
		gaugePDU(ifSpeedCol+".1049", 1<<32-1),
		intPDU(ifAdminCol+".1049", 1),
		intPDU(ifOperCol+".1049", 2),
		strPDU(ifNameCol+".1049", "Ethernet49/1"),
		gaugePDU(ifHighSpeedCol+".1049", 100_000),

		intPDU(ifTypeCol+".99", 77), // a type with no label
	}
}

func TestParseInterfaces(t *testing.T) {
	seedIFMIBLabels(t)
	ifs := parseInterfaces(torInterfaces())
	if len(ifs) != 3 {
		t.Fatalf("got %d interfaces, want 3: %+v", len(ifs), ifs)
	}
	want := Interface{
		Index: 5, Name: "Ethernet5", Descr: "Ethernet5", Alias: "web01 eno1",
		Type: "ethernetCsmacd", MTU: 9216, Speed: 10_000_000_000,
		MAC: "00:1c:73:aa:bb:05", AdminStatus: "up", OperStatus: "up",
	}
	if !reflect.DeepEqual(ifs[0], want) {
		t.Errorf("got  %+v\nwant %+v", ifs[0], want)
	}
	if !slices.IsSortedFunc(ifs, func(a, b Interface) int { return a.Index - b.Index }) {
		t.Errorf("not sorted by ifIndex: %+v", ifs)
	}
	if ifs[1].Type != "77" {
		t.Errorf("unlabeled ifType = %q, want the number", ifs[1].Type)
	}
	if up := ifs[2]; up.Index != 1049 || up.Speed != 100_000_000_000 || up.OperStatus != "down" {
		t.Errorf("uplink: %+v", up)
	}
}

const (
	lldpLoc = oidLldpLocPortEntry
	lldpRem = oidLldpRemEntry
	lldpMan = oidLldpRemManAddrEnt
)

func TestParseLLDP(t *testing.T) {
	seedIFMIBLabels(t)
	ifs := parseInterfaces(torInterfaces())
	pdus := []gosnmp.SnmpPDU{
		// Local ports: 5 is described by name; 49 by its ifName, though
		// its ifIndex is 1049.
		intPDU(lldpLoc+".2.5", 5),
		strPDU(lldpLoc+".3.5", "Ethernet5"),
		intPDU(lldpLoc+".2.49", 5),
		strPDU(lldpLoc+".3.49", "Ethernet49/1"),

		// A server running lldpd on port 5: MAC chassis ID, port by name.
		intPDU(lldpRem+".4.0.5.1", 4),
		bytesPDU(lldpRem+".5.0.5.1", 0x3c, 0xec, 0xef, 0x01, 0x02, 0x03),
		intPDU(lldpRem+".6.0.5.1", 5),
		strPDU(lldpRem+".7.0.5.1", "eno1"),
		strPDU(lldpRem+".8.0.5.1", "Intel X710"),
		strPDU(lldpRem+".9.0.5.1", "web01.example.net"),
		strPDU(lldpRem+".10.0.5.1", "Ubuntu 24.04 LTS Linux 6.8"),
		bytesPDU(lldpRem+".12.0.5.1", 0x01), // stationOnly

		// The spine on uplink port 49, with an IPv4 management address.
		intPDU(lldpRem+".4.1234.49.3", 4),
		bytesPDU(lldpRem+".5.1234.49.3", 0x00, 0x1c, 0x73, 0x10, 0x20, 0x30),
		intPDU(lldpRem+".6.1234.49.3", 5),
		strPDU(lldpRem+".7.1234.49.3", "Ethernet1/49"),
		strPDU(lldpRem+".9.1234.49.3", "spine1"),
		bytesPDU(lldpRem+".12.1234.49.3", 0x28), // bridge, router
		intPDU(lldpMan+".3.1234.49.3.1.4.10.0.0.1", 2),
	}
	ns := parseLLDP(pdus, ifs)
	if len(ns) != 2 {
		t.Fatalf("got %d neighbors, want 2: %+v", len(ns), ns)
	}

	server := ns[0]
	if server.LocalIfIndex != 5 || server.LocalPort != "Ethernet5" {
		t.Errorf("server local port = %d %q", server.LocalIfIndex, server.LocalPort)
	}
	if server.ChassisID != "3c:ec:ef:01:02:03" || server.ChassisIDType != "mac" {
		t.Errorf("server chassis = %q (%s)", server.ChassisID, server.ChassisIDType)
	}
	if server.PortID != "eno1" || server.PortIDType != "interfaceName" || server.SysName != "web01.example.net" {
		t.Errorf("server = %+v", server)
	}
	if !slices.Equal(server.Capabilities, []string{"stationOnly"}) {
		t.Errorf("server capabilities = %v", server.Capabilities)
	}

	spine := ns[1]
	if spine.LocalIfIndex != 1049 || spine.LocalPort != "Ethernet49/1" {
		t.Errorf("spine local port = %d %q, want 1049 Ethernet49/1", spine.LocalIfIndex, spine.LocalPort)
	}
	if spine.SysName != "spine1" || spine.PortID != "Ethernet1/49" {
		t.Errorf("spine = %+v", spine)
	}
	if !slices.Equal(spine.MgmtAddrs, []string{"10.0.0.1"}) {
		t.Errorf("spine management addresses = %v", spine.MgmtAddrs)
	}
	if !slices.Equal(spine.Capabilities, []string{"bridge", "router"}) {
		t.Errorf("spine capabilities = %v", spine.Capabilities)
	}
}

func TestLLDPPortNumberFallback(t *testing.T) {
	seedIFMIBLabels(t)
	ifs := parseInterfaces(torInterfaces())
	// No lldpLocPortTable row: the port number is taken as the ifIndex.
	pdus := []gosnmp.SnmpPDU{
		intPDU(lldpRem+".4.0.5.1", 7),
		strPDU(lldpRem+".5.0.5.1", "host-a"),
		intPDU(lldpRem+".6.0.5.1", 7),
		bytesPDU(lldpRem+".7.0.5.1", 0x00, 0x01, 0xff), // not text
	}
	ns := parseLLDP(pdus, ifs)
	if len(ns) != 1 {
		t.Fatalf("got %d neighbors", len(ns))
	}
	if ns[0].LocalIfIndex != 5 || ns[0].ChassisID != "host-a" || ns[0].ChassisIDType != "local" {
		t.Errorf("got %+v", ns[0])
	}
	if ns[0].PortID != "0001ff" {
		t.Errorf("binary port ID = %q, want hex", ns[0].PortID)
	}
}

func TestParseCDP(t *testing.T) {
	seedIFMIBLabels(t)
	ifs := parseInterfaces(torInterfaces())
	cdp := oidCdpCacheEntry
	pdus := []gosnmp.SnmpPDU{
		intPDU(cdp+".3.1049.2", 1),
		bytesPDU(cdp+".4.1049.2", 10, 0, 0, 2),
		strPDU(cdp+".5.1049.2", "Cisco IOS Software, C9300 ..."),
		strPDU(cdp+".6.1049.2", "core-sw2.example.net"),
		strPDU(cdp+".7.1049.2", "TenGigabitEthernet1/1/1"),
		strPDU(cdp+".8.1049.2", "cisco C9300-48P"),
		bytesPDU(cdp+".9.1049.2", 0x00, 0x00, 0x00, 0x29), // router, switch, igmp
	}
	ns := parseCDP(pdus, ifs)
	if len(ns) != 1 {
		t.Fatalf("got %d neighbors", len(ns))
	}
	n := ns[0]
	if n.Protocol != "cdp" || n.LocalIfIndex != 1049 || n.LocalPort != "Ethernet49/1" {
		t.Errorf("local side = %+v", n)
	}
	if n.SysName != "core-sw2.example.net" || n.PortID != "TenGigabitEthernet1/1/1" || n.Platform != "cisco C9300-48P" {
		t.Errorf("remote side = %+v", n)
	}
	if !slices.Equal(n.MgmtAddrs, []string{"10.0.0.2"}) {
		t.Errorf("management addresses = %v", n.MgmtAddrs)
	}
	if !slices.Equal(n.Capabilities, []string{"router", "switch", "igmp"}) {
		t.Errorf("capabilities = %v", n.Capabilities)
	}
}

func TestIndexAddr(t *testing.T) {
	if a, ok := indexAddr(1, []uint64{4, 192, 0, 2, 1}); !ok || a != "192.0.2.1" {
		t.Errorf("IPv4: %q %v", a, ok)
	}
	v6 := []uint64{16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	if a, ok := indexAddr(2, v6); !ok || a != "2001:db8::1" {
		t.Errorf("IPv6: %q %v", a, ok)
	}
	for _, bad := range [][]uint64{{4, 1, 2, 3}, {5, 1, 2, 3, 4, 5}, {}} {
		if a, ok := indexAddr(1, bad); ok {
			t.Errorf("indexAddr(1, %v) = %q, want failure", bad, a)
		}
	}
}

func TestParseAddrs(t *testing.T) {
	v6 := ".2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1" // 2001:db8::1
	got := parseAddrs([]gosnmp.SnmpPDU{
		intPDU(oidIpAddressIfIndex+".1.4.10.0.0.1", 5),
		intPDU(oidIpAddressIfIndex+v6, 5),
		intPDU(oidIpAdEntIfIndex+".10.0.0.1", 5), // same address, older table
		intPDU(oidIpAdEntIfIndex+".192.0.2.9", 7),
		intPDU(oidIpAddressIfIndex+".4.20.254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.2", 5), // ipv6z: skipped
		intPDU(oidIpAddressIfIndex+".1.4.10.0.0.255", 5),
		intPDU(oidIpAddressType+".1.4.10.0.0.255", 3), // broadcast: skipped
		intPDU(oidIpAddressType+".1.4.10.0.0.1", 1),
	})
	if !slices.Equal(got[5], []string{"10.0.0.1", "2001:db8::1"}) || !slices.Equal(got[7], []string{"192.0.2.9"}) {
		t.Errorf("got %v", got)
	}
}
