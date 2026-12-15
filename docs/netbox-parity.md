# NetBox parity checklist

Tracks how far snmputil covers what NetBox users rely on. Baseline: NetBox
v4.7.7, the latest stable release as of 2026-12-14. v4.8.0 is in beta.

## How to read this

NetBox and snmputil come at the same data from opposite ends:

- **NetBox** is a source of truth. People enter the *intended* state of the
  network: sites, racks, devices, cables, prefixes. NetBox does no discovery
  of its own; that comes from plugins and add-on agents.
- **snmputil** discovers the *actual* state by asking the devices.

Parity therefore has two parts for each feature:

- **Model:** we can store, query and show it.
- **Discover:** we can fill it in from the network, and from where.

A discovered object that NetBox would need someone to type in is a gain over
NetBox, not just parity.

| Mark | Meaning |
|---|---|
| ✅ | Done |
| 🟡 | Partial (see notes) |
| ⬜ | Not started |
| ➖ | Not planned (say why in the notes) |

**Tier** estimates how widely NetBox users rely on a feature. It is a
judgment, not survey data; revise it as we learn from users.

- **1, core:** nearly every deployment.
- **2, common:** most mid-size and larger deployments.
- **3, specialized:** particular industries or setups.

## Discovery foundation (not in NetBox core)

| Feature | Status | Notes |
|---|---|---|
| MIB collections (Cisco, LibreNMS, Observium) | ✅ | `mibinfo download` |
| OID index across all collections | ✅ | `mibinfo index`; `mibs/oidindex.tsv.gz` |
| Credential discovery (per-host, then defaults; v1/v2c/v3) | ✅ | `Probe`, `FindProfile` |
| Device identification (sysObjectID → product, vendor) | ✅ | `Probe` |
| Find the MIB modules a device has data for | ✅ | `Probe`: sparse walk + sysORTable |
| Parallel scanning of hosts and CIDR ranges | ✅ | `Scan`, `mibinfo scan` |
| Interfaces and LLDP/CDP neighbors per device | ✅ | `Interfaces`, `Neighbors`; `ProbeOptions.Topology`, `mibinfo scan -t` |
| Joining neighbor reports into links between scanned devices | ✅ | `BuildMap`, `mibinfo map`; JSON or Graphviz DOT |
| Device IPs and LLDP chassis IDs, for matching neighbors to devices | ✅ | `Interface.Addrs`, `DeviceInfo.ChassisID` |
| Device profile rules (sysObjectID/sysDescr → OS → MIBs to poll) | ⬜ | LibreNMS OS definitions as a possible source |
| MAC OUI → vendor lookup | ⬜ | IEEE registry; for devices without SNMP |
| Storing results between runs (inventory database) | ⬜ | Needed before most of the rows below |
| Change detection between scans | ⬜ | Compare with NetBox change logging |
| Drift: intended (NetBox) vs discovered state | ⬜ | Possibly the main reason to use both |

## Organization (Facilities)

| NetBox feature | Tier | Model | Discover | Notes |
|---|---|---|---|---|
| Regions, site groups (nested) | 1 | ⬜ | ➖ | Entered by people |
| Sites (address, GPS) | 1 | ⬜ | ➖ | `sysLocation` is a hint at best |
| Locations (nested) | 1 | ⬜ | ➖ | |
| Racks, rack types, rack roles, rack groups | 1 | ⬜ | ➖ | |
| Rack elevations (U position, front/rear) | 1 | ⬜ | ➖ | Not visible over SNMP |
| Rack reservations | 3 | ⬜ | ➖ | |

## Devices and components (DCIM)

| NetBox feature | Tier | Model | Discover | Notes |
|---|---|---|---|---|
| Manufacturers | 1 | 🟡 | 🟡 | `DeviceInfo.Vendor` from the enterprise number |
| Device types (model) | 1 | 🟡 | 🟡 | `SysObjectName`, e.g. `CISCO-PRODUCTS-MIB::catalyst9300` |
| Platforms (OS, version) | 1 | 🟡 | 🟡 | `SysDescr` holds it as free text; needs parsing rules |
| Devices (name, status, role) | 1 | 🟡 | 🟡 | `SysName`; role must be inferred or entered |
| Device roles | 1 | ⬜ | ⬜ | Could infer from MIBs present (bridge → switch, routing → router) |
| Serial numbers, asset tags | 1 | ⬜ | ⬜ | ENTITY-MIB `entPhysicalSerialNum` |
| Interfaces (type, speed, MTU, status, LAG) | 1 | 🟡 | 🟡 | `Interfaces`: IF-MIB name, type, speed, MTU, status, alias. No LAG membership yet (IEEE8023-LAG-MIB) |
| MAC addresses on interfaces | 1 | 🟡 | ✅ | `Interface.MAC` from `ifPhysAddress` |
| Cables and cable tracing | 1 | 🟡 | 🟡 | `BuildMap` joins LLDP/CDP reports into links, confirmed when both ends report. Bridge tables still to do |
| Front/rear (patch panel) ports | 2 | ⬜ | ➖ | Passive; not visible over SNMP |
| Console ports, console server ports | 2 | ⬜ | ➖ | |
| Power ports, power outlets | 2 | ⬜ | 🟡 | Only on smart PDUs (e.g. PowerNet-MIB) |
| Modules, module bays, module types | 2 | ⬜ | ⬜ | ENTITY-MIB `entPhysicalTable` |
| Device bays (chassis/blade) | 3 | ⬜ | ⬜ | ENTITY-MIB containment |
| Inventory items (optics, fans, PSUs) | 2 | ⬜ | ⬜ | ENTITY-MIB; optics in vendor MIBs |
| Virtual chassis (stacks) | 2 | ⬜ | ⬜ | Vendor MIBs, e.g. CISCO-STACKWISE-MIB |
| Virtual device contexts | 3 | ⬜ | ⬜ | Vendor-specific |
| Channelized/breakout interfaces (4.7) | 3 | ⬜ | ⬜ | |
| Cooling infrastructure (4.7) | 3 | ⬜ | 🟡 | Some environmental MIBs report it |

## Power

| NetBox feature | Tier | Model | Discover | Notes |
|---|---|---|---|---|
| Power panels, power feeds | 3 | ⬜ | 🟡 | Smart PDU and UPS MIBs (UPS-MIB, PowerNet-MIB) |

## IPAM

| NetBox feature | Tier | Model | Discover | Notes |
|---|---|---|---|---|
| IP addresses (assigned to interfaces) | 1 | 🟡 | ✅ | `Interface.Addrs`: IP-MIB `ipAddressTable`, RFC1213 `ipAddrTable` as fallback |
| Prefixes (nesting, utilization) | 1 | ⬜ | ⬜ | From interface addresses and routing tables |
| VRFs, route targets | 2 | ⬜ | 🟡 | MPLS-L3VPN-STD-MIB where supported |
| Aggregates, RIRs | 2 | ⬜ | ➖ | Administrative |
| IP ranges | 2 | ⬜ | ➖ | |
| ASNs | 2 | ⬜ | ⬜ | BGP4-MIB `bgpLocalAs`, peers |
| Services (ports, protocols) | 3 | ⬜ | 🟡 | TCP-MIB/UDP-MIB listener tables |
| FHRP groups (VRRP/HSRP) | 3 | ⬜ | ⬜ | VRRP-MIB, CISCO-HSRP-MIB |
| ARP / neighbor tables | — | ⬜ | ⬜ | Not in NetBox; IP-MIB `ipNetToPhysicalTable`. Feeds the network map |

## VLANs and overlays

| NetBox feature | Tier | Model | Discover | Notes |
|---|---|---|---|---|
| VLANs, VLAN groups | 1 | ⬜ | ⬜ | Q-BRIDGE-MIB; vendor MIBs on older gear |
| Interface 802.1Q mode (access/tagged) | 1 | ⬜ | ⬜ | Q-BRIDGE-MIB port VLAN tables |
| VLAN translation | 3 | ⬜ | ⬜ | |
| L2VPN (VXLAN, EVPN, VPLS) | 3 | ⬜ | 🟡 | Vendor-specific MIBs |
| Bridge forwarding tables (MAC → port) | — | ⬜ | ⬜ | Not in NetBox; BRIDGE-MIB/Q-BRIDGE-MIB FDB. Feeds the network map |

## Circuits

| NetBox feature | Tier | Model | Discover | Notes |
|---|---|---|---|---|
| Providers, provider accounts, provider networks | 2 | ⬜ | ➖ | Contractual data |
| Circuits, circuit types, terminations | 2 | ⬜ | ➖ | The interface end can be linked; the circuit itself cannot |
| Circuit groups, virtual circuits | 3 | ⬜ | ➖ | |

## Wireless

| NetBox feature | Tier | Model | Discover | Notes |
|---|---|---|---|---|
| Wireless LANs (SSID), groups | 3 | ⬜ | 🟡 | Controller MIBs, e.g. AIRESPACE-WIRELESS-MIB |
| Wireless links (point-to-point) | 3 | ⬜ | 🟡 | Radio vendor MIBs |

## Virtualization

| NetBox feature | Tier | Model | Discover | Notes |
|---|---|---|---|---|
| Clusters, cluster types/groups | 2 | ⬜ | ⬜ | Hypervisor APIs rather than SNMP |
| Virtual machines, VM interfaces | 2 | ⬜ | 🟡 | VMWARE-VMINFO-MIB on ESXi; better from hypervisor APIs |
| VM types (4.6) | 3 | ⬜ | ➖ | |

## VPN

| NetBox feature | Tier | Model | Discover | Notes |
|---|---|---|---|---|
| Tunnels and terminations (GRE, IPsec) | 3 | ⬜ | 🟡 | TUNNEL-MIB; vendor IPsec MIBs |
| IKE/IPsec proposals, policies, profiles | 3 | ⬜ | ➖ | Configuration, not state |

## Tenancy and contacts

| NetBox feature | Tier | Model | Discover | Notes |
|---|---|---|---|---|
| Tenants, tenant groups | 2 | ⬜ | ➖ | |
| Contacts, roles, assignments | 2 | ⬜ | ➖ | `sysContact` is a hint at best |

## Data management

| NetBox feature | Tier | Model | Discover | Notes |
|---|---|---|---|---|
| Tags | 1 | ⬜ | — | |
| Custom fields | 1 | ⬜ | — | |
| Global search | 1 | ⬜ | — | |
| Bulk import/export (CSV, JSON, YAML) | 1 | 🟡 | — | Scan and probe output JSON; no import yet |
| Change logging (who, what, before/after) | 1 | ⬜ | — | For us: what changed between scans |
| Journaling (notes on objects) | 2 | ⬜ | — | |
| Saved filters | 2 | ⬜ | — | |
| Config contexts (per-device JSON data) | 2 | ⬜ | — | |
| Config templates and rendering (Jinja2) | 2 | ⬜ | — | Possibly out of scope |
| Export templates, custom links | 2 | ⬜ | — | |
| Custom validators | 3 | ⬜ | — | |
| Synchronized data (Git, S3) | 3 | ⬜ | — | |
| Reports, custom scripts | 3 | ⬜ | — | Scripts deprecated in 4.7 |

## Integration and operations

| NetBox feature | Tier | Model | Notes |
|---|---|---|---|
| REST API | 1 | ⬜ | Go library API exists; no network API |
| Authentication, object-level permissions | 1 | ⬜ | Only matters once there is a server |
| SSO (OIDC, SAML, LDAP) | 2 | ⬜ | |
| Event rules, webhooks, notifications | 2 | ⬜ | E.g. "new device found", "link went down" |
| GraphQL API (read-only) | 3 | ⬜ | |
| Prometheus metrics | 3 | ⬜ | |
| Plugins | 3 | ⬜ | |
| Web UI | 1 | ⬜ | |
| Topology / network map views | — | 🟡 | Plugin-only in NetBox; a core goal here. `mibinfo map --format dot` renders with Graphviz |
| Push to / pull from NetBox (API sync) | — | ⬜ | Lets NetBox users adopt us without switching |

## Open questions

- **Compete or complement?** We could replace NetBox, or feed it as a
  discovery engine, comparing its intended state with what we find. The
  answer changes which tier 1 rows matter first.
- **Where do results live?** An inventory store is needed before most of the
  Model column can move.
