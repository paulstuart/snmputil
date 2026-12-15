# TODO

Feature parity with NetBox is tracked in [docs/netbox-parity.md](docs/netbox-parity.md).

## Validation

- [ ] **Lab to test against.** Build the emulated data center designed in
  [docs/test_environment.md](docs/test_environment.md), and run `scan -t`
  and `map` against it. LLDP/CDP parsing and the link joining have only
  been tested with synthetic data so far.
- [ ] **Real hardware.** Scan at least one real switch from each vendor we
  care about; LLDP local port numbering and chassis ID choices vary by
  vendor.
- [ ] **Existing test suite.** `TestV3Profile`, `TestSNMPv3`, `TestFilters`
  and `TestSample` need a local agent with specific v3 users and an
  `oids.json` that `TestMain` generates. Make them skip without an agent,
  or point them at the lab.

## Discovery

- [ ] **Bridge forwarding tables** (BRIDGE-MIB `dot1dTpFdbTable`, Q-BRIDGE-MIB
  `dot1qTpFdbTable`): MAC → switch port. Places hosts that don't run LLDP.
  Needs uplink vs edge port classification, since a MAC is learned on
  every uplink along its path.
- [ ] **ARP / neighbor tables** (IP-MIB `ipNetToPhysicalTable`): IP → MAC,
  to name the MACs found in bridge tables.
- [ ] **MAC OUI → vendor table** from the IEEE registry (MA-L, MA-M, MA-S;
  longest-prefix match). Downloader alongside the MIB fetchers. Skip
  locally administered (randomized) MACs.
- [ ] **LAG membership** (IEEE8023-LAG-MIB), so links over port channels are
  shown as one logical link.
- [ ] **LLDP-V2-MIB** for devices that only implement the newer MIB.
- [ ] **Device profile rules**: sysObjectID / sysDescr → OS → MIBs to poll.
  LibreNMS's OS definitions are a candidate source (GPL; decide whether to
  bundle or only reference).
- [ ] **ENTITY-MIB inventory**: serial numbers, modules, optics, PSUs.

## Network map

- [ ] **Store scan results between runs** (inventory database). Prerequisite
  for most of what follows.
- [ ] **Change detection**: links and devices that appear or disappear
  between scans.
- [ ] **Map views** beyond Graphviz DOT (interactive, grouped by site/rack).

## Housekeeping

- [ ] **OID prefix matching in the poller** (`rtree` in `poller.go`,
  `rootOID` in `mibs.go`) compares OIDs as text, so `.1.3.6.1.2.1.2.2.1.1`
  is a prefix of `.1.3.6.1.2.1.2.2.1.10.5`. Only wrong when the real
  column is not loaded; `OIDIndex` shows the fix (append `.` to keys).
- [ ] **OID index build memory**: about 5.8 GB peak and 17 s. Fine as a
  one-off; worth reducing if it runs on small machines.
- [ ] **gofmt `mibs.go`**: import order and a stray blank line, from before
  this work.
