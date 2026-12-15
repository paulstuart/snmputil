package snmputil

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/golangsnmp/gomib"
	"github.com/gosnmp/gosnmp"
)

const labelTestMIB = `LABEL-TEST-MIB DEFINITIONS ::= BEGIN

IMPORTS
    MODULE-IDENTITY, OBJECT-TYPE, Integer32, enterprises
        FROM SNMPv2-SMI
    TEXTUAL-CONVENTION
        FROM SNMPv2-TC;

labelTestMIB MODULE-IDENTITY
    LAST-UPDATED "202612140000Z"
    ORGANIZATION "test"
    CONTACT-INFO "test"
    DESCRIPTION  "Enum and BITS label test MIB."
    ::= { enterprises 99999 }

LinkState ::= TEXTUAL-CONVENTION
    STATUS      current
    DESCRIPTION "Link state."
    SYNTAX      INTEGER { up(1), down(2), testing(3) }

adminState OBJECT-TYPE
    SYNTAX      INTEGER { enabled(1), disabled(2) }
    MAX-ACCESS  read-only
    STATUS      current
    DESCRIPTION "Inline enumeration."
    ::= { labelTestMIB 1 }

linkState OBJECT-TYPE
    SYNTAX      LinkState
    MAX-ACCESS  read-only
    STATUS      current
    DESCRIPTION "Enumeration through a textual convention."
    ::= { labelTestMIB 2 }

weekDays OBJECT-TYPE
    SYNTAX      BITS { sunday(0), monday(1), tuesday(2), wednesday(3),
                       thursday(4), friday(5), saturday(6), holiday(8) }
    MAX-ACCESS  read-only
    STATUS      current
    DESCRIPTION "Bit set."
    ::= { labelTestMIB 3 }

plainCount OBJECT-TYPE
    SYNTAX      Integer32
    MAX-ACCESS  read-only
    STATUS      current
    DESCRIPTION "No labels."
    ::= { labelTestMIB 4 }

END
`

// labelTestInfo compiles labelTestMIB and returns its objects' MibInfo by name.
func labelTestInfo(t *testing.T) map[string]MibInfo {
	t.Helper()
	fsys := fstest.MapFS{"LABEL-TEST-MIB": {Data: []byte(labelTestMIB)}}
	mb, err := gomib.Load(context.Background(),
		gomib.WithSource(gomib.FS("test", fsys)),
		gomib.WithModules("LABEL-TEST-MIB"),
	)
	if err != nil {
		t.Fatal(err)
	}
	infos := make(map[string]MibInfo)
	for _, obj := range mb.Objects() {
		m := objectToMibInfo(obj)
		infos[m.Name[strings.Index(m.Name, "::")+2:]] = m
	}
	return infos
}

func TestEnumAndBitLabels(t *testing.T) {
	infos := labelTestInfo(t)

	tests := []struct {
		object string
		pdu    gosnmp.SnmpPDU
		want   any
	}{
		{"adminState", gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 2}, "disabled"},
		{"linkState", gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 1}, "up"},
		{"linkState", gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 3}, "testing"},
		// monday(1), friday(5) in the first octet, holiday(8) in the second.
		{"weekDays", gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: []byte{0x44, 0x80}}, "monday,friday,holiday"},
	}
	for _, tt := range tests {
		m, ok := infos[tt.object]
		if !ok {
			t.Fatalf("%s: not found in compiled MIB", tt.object)
		}
		got, err := pduFunc(m)(tt.pdu)
		if err != nil {
			t.Errorf("%s(%v): %v", tt.object, tt.pdu.Value, err)
			continue
		}
		if got != tt.want {
			t.Errorf("%s(%v) = %v, want %v", tt.object, tt.pdu.Value, got, tt.want)
		}
	}
}

func TestEnumUnknownValue(t *testing.T) {
	m := labelTestInfo(t)["linkState"]
	got, err := pduFunc(m)(gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 7})
	if err == nil {
		t.Errorf("expected an error for an undefined enum value, got %v", got)
	}
	if got != 7 {
		t.Errorf("got %v, want the raw value 7", got)
	}
}

func TestNoLabels(t *testing.T) {
	m := labelTestInfo(t)["plainCount"]
	if m.Enums != nil || m.Bits != nil {
		t.Errorf("plainCount: unexpected labels: enums=%v bits=%v", m.Enums, m.Bits)
	}
}

// Caches written before MibInfo had Enums/Bits keep the labels in Syntax.
func TestLegacySyntaxLabels(t *testing.T) {
	m := MibInfo{Syntax: "INTEGER {up(1), down(2)}"}
	got, err := pduFunc(m)(gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 2})
	if err != nil || got != "down" {
		t.Errorf("got %v, %v; want down", got, err)
	}
}

func TestFormatterWrongType(t *testing.T) {
	infos := labelTestInfo(t)
	if _, err := pduFunc(infos["linkState"])(gosnmp.SnmpPDU{Value: "up"}); err == nil {
		t.Error("enum: expected an error for a non-int value")
	}
	if _, err := pduFunc(infos["weekDays"])(gosnmp.SnmpPDU{Value: 5}); err == nil {
		t.Error("bits: expected an error for a non-[]byte value")
	}
}
