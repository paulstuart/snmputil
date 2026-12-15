snmputil
========
[![GoDoc](https://godoc.org/github.com/paulstuart/snmputil?status.svg)](https://godoc.org/github.com/paulstuart/snmputil)

snmputil is a library focused on managing bulk polling of SNMP devices

It supports:

  * SNMP versions 1, 2, 2c, 3
  * Bulk polling of tabular data
  * Regexp filtering by name of resulting data
  * Auto generating OID name lookup and processing (if net-snmp-utils is installed)
  * Auto conversion of INTEGER and BIT formats to their named types
  * Optional processing of counter data (deltas and differentials)
  * Overide column aliases with custom labels
  * Auto throttling of requests - never poll faster than device can respond


Testing
-------

Unit tests run with `go test ./...`. For testing discovery against an
emulated data center (leaf-spine fabric, servers, simulated vendor devices),
see [docs/test_environment.md](docs/test_environment.md).

Planned work is in [TODO.md](TODO.md), and progress toward NetBox feature
parity in [docs/netbox-parity.md](docs/netbox-parity.md).
