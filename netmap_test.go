package snmputil

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

// testFabric is two leaf switches cabled to each other, a server seen
// only by leaf1, a scanned database host without LLDP of its own that
// leaf2 sees, and a phone leaf2 sees over CDP.
func testFabric() []*DeviceInfo {
	leaf1 := &DeviceInfo{
		Host: "10.0.0.11", SysName: "leaf1.example.net", SysObjectName: "ARISTA-PRODUCTS-MIB::aristaDCS7050SX3",
		ChassisID: "00:1c:73:00:00:11", ChassisIDType: "mac",
		Interfaces: []Interface{
			{Index: 1, Name: "Ethernet1", MAC: "00:1c:73:00:01:01"},
			{Index: 49, Name: "Ethernet49/1", MAC: "00:1c:73:00:01:49"},
		},
		Neighbors: []Neighbor{
			{Protocol: "lldp", LocalIfIndex: 49, LocalPort: "Ethernet49/1",
				ChassisID: "00:1C:73:00:00:12", ChassisIDType: "mac", // case differs from leaf2's own
				PortID: "Ethernet49/1", PortIDType: "interfaceName", SysName: "leaf2"},
			{Protocol: "lldp", LocalIfIndex: 1, LocalPort: "Ethernet1",
				ChassisID: "3c:ec:ef:01:02:03", ChassisIDType: "mac",
				PortID: "eno1", PortIDType: "interfaceName", SysName: "web01.example.net",
				MgmtAddrs: []string{"10.0.1.21"}, Capabilities: []string{"stationOnly"}},
		},
	}
	leaf2 := &DeviceInfo{
		Host: "10.0.0.12", SysName: "leaf2",
		ChassisID: "00:1c:73:00:00:12", ChassisIDType: "mac",
		Interfaces: []Interface{
			{Index: 5, Name: "Ethernet5"},
			{Index: 7, Name: "Ethernet7"},
			{Index: 49, Name: "Ethernet49/1", Descr: "Ethernet49/1"},
		},
		Neighbors: []Neighbor{
			// leaf1 by its port's MAC, not its chassis ID.
			{Protocol: "lldp", LocalIfIndex: 49, LocalPort: "Ethernet49/1",
				ChassisID: "001c.7300.0149", ChassisIDType: "mac",
				PortID: "00:1c:73:00:01:49", PortIDType: "mac"},
			// db01 is known only by its management address.
			{Protocol: "lldp", LocalIfIndex: 5, LocalPort: "Ethernet5",
				ChassisID: "db01-chassis", ChassisIDType: "local",
				PortID: "bond0", MgmtAddrs: []string{"10.0.2.31"}},
			{Protocol: "cdp", LocalIfIndex: 7, LocalPort: "Ethernet7",
				ChassisID: "SEP001122334455", ChassisIDType: "deviceId", SysName: "SEP001122334455",
				PortID: "Port 1", Platform: "Cisco IP Phone 8851", Capabilities: []string{"host", "voipPhone"}},
		},
	}
	db01 := &DeviceInfo{
		Host: "db01.example.net", SysName: "db01",
		Interfaces: []Interface{{Index: 2, Name: "bond0", Addrs: []string{"10.0.2.31"}}},
	}
	return []*DeviceInfo{leaf1, leaf2, db01, nil}
}

func findLink(m *NetworkMap, dev1, dev2 string) *Link {
	for i, l := range m.Links {
		if (l.A.Device == dev1 && l.B.Device == dev2) || (l.A.Device == dev2 && l.B.Device == dev1) {
			return &m.Links[i]
		}
	}
	return nil
}

func TestBuildMap(t *testing.T) {
	m := BuildMap(testFabric())

	ids := make([]string, len(m.Devices))
	for i, d := range m.Devices {
		ids[i] = d.ID
	}
	wantIDs := []string{"10.0.0.11", "10.0.0.12", "db01.example.net", "mac:3c:ec:ef:01:02:03", "name:sep001122334455"}
	if !slices.Equal(ids, wantIDs) {
		t.Errorf("devices = %v\nwant      %v", ids, wantIDs)
	}
	if len(m.Links) != 4 {
		t.Errorf("got %d links, want 4: %+v", len(m.Links), m.Links)
	}

	// Both leaves report their link, naming the ports differently; it
	// must come out as one confirmed link.
	l := findLink(m, "10.0.0.11", "10.0.0.12")
	if l == nil {
		t.Fatal("leaf1–leaf2 link missing")
	}
	if !l.Confirmed || len(l.Reports) != 2 {
		t.Errorf("leaf link = %+v, want confirmed by both", l)
	}
	if l.A.Port != "Ethernet49/1" || l.B.Port != "Ethernet49/1" {
		t.Errorf("leaf link ports = %q, %q", l.A.Port, l.B.Port)
	}

	if l := findLink(m, "10.0.0.11", "mac:3c:ec:ef:01:02:03"); l == nil || l.Confirmed || l.B.Port != "eno1" {
		t.Errorf("server link = %+v", l)
	}
	if l := findLink(m, "10.0.0.12", "db01.example.net"); l == nil || l.B.Port != "bond0" {
		t.Errorf("db01 link (by management address) = %+v", l)
	}

	for _, d := range m.Devices {
		switch d.ID {
		case "mac:3c:ec:ef:01:02:03":
			if d.Scanned || d.Name != "web01.example.net" || !slices.Equal(d.Addrs, []string{"10.0.1.21"}) {
				t.Errorf("server = %+v", d)
			}
		case "name:sep001122334455":
			if d.Platform != "Cisco IP Phone 8851" || !slices.Contains(d.Capabilities, "voipPhone") {
				t.Errorf("phone = %+v", d)
			}
		case "db01.example.net":
			if !d.Scanned || !slices.Equal(d.Addrs, []string{"10.0.2.31"}) {
				t.Errorf("db01 = %+v", d)
			}
		}
	}
}

// Two switches that both see the same unscanned server must share one
// device for it.
func TestBuildMapMergesUnscanned(t *testing.T) {
	server := Neighbor{Protocol: "lldp", ChassisID: "3c:ec:ef:01:02:03", ChassisIDType: "mac", SysName: "web01"}
	a := server
	a.LocalPort, a.PortID = "Ethernet1", "eno1"
	b := server
	b.LocalPort, b.PortID = "Ethernet1", "eno2"
	m := BuildMap([]*DeviceInfo{
		{Host: "sw-a", Neighbors: []Neighbor{a}},
		{Host: "sw-b", Neighbors: []Neighbor{b}},
	})
	if len(m.Devices) != 3 || len(m.Links) != 2 {
		t.Fatalf("got %d devices, %d links, want 3 and 2: %+v", len(m.Devices), len(m.Links), m)
	}
}

// A name shared by two probed devices must not be used to match.
func TestBuildMapAmbiguousName(t *testing.T) {
	m := BuildMap([]*DeviceInfo{
		{Host: "10.1.0.1", SysName: "core.site-a"},
		{Host: "10.2.0.1", SysName: "core.site-b"},
		{Host: "10.3.0.1", SysName: "edge", Neighbors: []Neighbor{
			{Protocol: "cdp", LocalPort: "Gi0/1", ChassisID: "core", PortID: "Gi1/0/1"},
		}},
	})
	if l := findLink(m, "10.3.0.1", "name:core"); l == nil {
		t.Errorf("ambiguous name matched a probed device: %+v", m.Links)
	}
}

func TestNormalID(t *testing.T) {
	for _, in := range []string{"00:1C:73:AA:BB:CC", "001c.73aa.bbcc", "00-1c-73-aa-bb-cc", "001c73aabbcc"} {
		if got := normalID(in); got != "00:1c:73:aa:bb:cc" {
			t.Errorf("normalID(%s) = %s", in, got)
		}
	}
	if got := normalID("Switch-A"); got != "switch-a" {
		t.Errorf("normalID(Switch-A) = %s", got)
	}
}

func TestWriteDOT(t *testing.T) {
	var buf bytes.Buffer
	if err := BuildMap(testFabric()).WriteDOT(&buf); err != nil {
		t.Fatal(err)
	}
	dot := buf.String()
	for _, want := range []string{
		`graph network {`,
		`"10.0.0.11" [label="leaf1.example.net\naristaDCS7050SX3"];`,
		`"mac:3c:ec:ef:01:02:03" [label="web01.example.net", style=dashed];`,
		`"10.0.0.11" -- "10.0.0.12" [taillabel="Ethernet49/1", headlabel="Ethernet49/1"];`,
	} {
		if !strings.Contains(dot, want) {
			t.Errorf("DOT output lacks %s\n%s", want, dot)
		}
	}
}

// Addresses on several devices (Docker's default bridge) and link-local
// addresses must not be used to match.
func TestBuildMapSharedAddrs(t *testing.T) {
	docker := Interface{Index: 3, Name: "docker0", Addrs: []string{"172.17.0.1", "fe80::1"}}
	m := BuildMap([]*DeviceInfo{
		{Host: "host-a", SysName: "host-a", Interfaces: []Interface{docker}},
		{Host: "host-b", SysName: "host-b", Interfaces: []Interface{docker}},
		{Host: "sw", SysName: "sw", Neighbors: []Neighbor{
			{Protocol: "lldp", LocalPort: "Ethernet1", ChassisID: "unknown-host", ChassisIDType: "local",
				PortID: "eth0", MgmtAddrs: []string{"172.17.0.1"}},
			{Protocol: "lldp", LocalPort: "Ethernet2", ChassisID: "other-host", ChassisIDType: "local",
				PortID: "eth0", MgmtAddrs: []string{"fe80::1"}},
		}},
	})
	for _, l := range m.Links {
		for _, end := range []LinkEnd{l.A, l.B} {
			if end.Device == "host-a" || end.Device == "host-b" {
				t.Errorf("matched by a non-identifying address: %+v", l)
			}
		}
	}
	if len(m.Links) != 2 {
		t.Errorf("got %d links, want 2", len(m.Links))
	}
}

func TestBuildMapEmpty(t *testing.T) {
	m := BuildMap(nil)
	if m.Devices == nil || m.Links == nil {
		t.Error("empty map must have empty, not nil, lists")
	}
}
