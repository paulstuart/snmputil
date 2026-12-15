# Test environment

A self-contained, emulated data center for testing discovery (`probe`,
`scan`, `map`) against something that looks like a real network, without
real hardware.

Status: design. Nothing here is built yet; the open questions at the end
need answers while building it.

## Requirements

1. **Realistic.** The topology mirrors how data centers are built: a
   leaf-spine fabric, racks of servers, a border to the outside, an
   out-of-band management network, and the awkward cases that break
   discovery in practice.
2. **Easy to run.** The complexity lives in the lab definition, not in
   operating it. One command brings it up, one tears it down, and adding a
   device means a few lines in one file. No device is configured by hand.
3. **Light.** The default lab runs on a laptop alongside other work.
4. **Contained.** Nothing leaks onto the host: no bridges, routes,
   firewall rules or addresses in the host's network, and no ports exposed.
5. **Disposable.** Teardown leaves nothing behind, and a rebuild takes
   about a minute, so every test run can start clean.

## Approach

- **[containerlab](https://containerlab.dev/)** builds the network. A
  topology file lists the nodes and the cables between them. Each node is a
  container, and each cable a virtual Ethernet (veth) pair between two
  containers.
- **One "lab host" container holds the whole lab.** It runs its own Docker
  daemon, containerlab and the snmputil tools. Every lab container,
  bridge, veth pair and firewall rule exists only inside it.
- **One small node image plays every role.** An Alpine-based image with
  FRR (routing), lldpd (LLDP and CDP) and net-snmp (the SNMP agent). A
  `ROLE` setting turns it into a spine, leaf, router or server at startup,
  so there is one image to build and no per-device configuration files.
- **Recorded devices fill vendor gaps.**
  [snmpsim](https://github.com/lextudio/snmpsim) replays SNMP walks
  recorded from real equipment (Cisco, PDUs, UPSes). One container can
  serve many simulated devices.
- **Vendor network OSes are optional.** A heavier profile swaps some
  switches for Nokia SR Linux or Arista cEOS, for fidelity checks.
- **The topology file is the answer key.** Tests scan the lab, build the
  map, and compare its links with the cables in the topology file, so the
  expected results never need maintaining separately.

## Containment

```
host
└── lab-host container        (own network namespace, own dockerd)
    ├── management bridge     172.20.20.0/24, no route out
    ├── spine1, leaf1, ...    lab node containers
    ├── veth pairs            the cables, between node containers
    └── collector             runs mibinfo against the lab
```

What the host sees: one container, plus one named volume for its image
cache, so rebuilds don't download images again.

How each layer stays inside:

| Layer | How it is contained |
|---|---|
| Lab containers | Run by the lab host's own Docker daemon (docker-in-docker), not the host's |
| Management network | A bridge inside the lab host. `external-access: false` stops containerlab adding firewall rules. IP masquerading is turned off, so nodes have no route out |
| Cables (veth pairs) | Both ends sit in node containers, which are themselves inside the lab host |
| The scanner | Runs in a `collector` node on the management network, like a real management station on an out-of-band network |
| Ports | None published. Results reach the host through a mounted output directory |

**Teardown:** `docker rm -f` on the lab host removes the containers, the
networks and the firewall rules together. Remove the cache volume too for
a completely clean slate.

**Trade-off:** docker-in-docker needs a privileged container. That gives
the lab host broad kernel access, though it still has its own network
namespace. Two stricter options, if that is unacceptable:
- **[Sysbox](https://github.com/nestybox/sysbox):** runs Docker inside a
  container without `--privileged`. Not yet verified with containerlab.
- **A small VM** (Incus, Lima or Multipass): the strongest isolation, for
  a few hundred MB of extra memory.

## Topology

### Default profile ("core")

A single site, `dc1`:

```
                    edge1 ──── internet (stub)
                      │
                   border1
                  /       \
            spine1         spine2
           /  |  \        /  |  \
      leaf1a leaf1b    leaf2a leaf2b
        rack 1           rack 2
     servers r1-*      servers r2-*

oob: every node's management port is on the management network (collector)
```

| Role | Count | Built from | What it represents |
|---|---|---|---|
| spine | 2 | Node image: FRR (BGP) | L3 fabric core |
| leaf | 4 | Node image: VLAN-aware Linux bridge + FRR | Top-of-rack switches, in pairs per rack |
| border | 1 | Node image: FRR | Fabric exit |
| edge | 1 | Node image: FRR | WAN/internet router |
| server | 8 | Node image: lldpd, snmpd | Hosts, 4 per rack (variants below) |
| sim | 1 | snmpsim | PDUs, a Cisco access switch, a UPS |
| collector | 1 | snmputil tools | The management station |

About 18 containers in all.

**Server variants in each rack** (the cases discovery has to handle):

1. **Dual-homed:** an active-backup bond to both leaves, so two LLDP
   neighbors.
2. **Single-homed:** one link.
3. **No LLDP:** SNMP only. Found through bridge forwarding and ARP tables
   once those are implemented.
4. **Silent:** no SNMP and no LLDP. Should appear only by MAC address and
   vendor (OUI).

**Deliberate awkward cases:**

| Case | Where | What it tests |
|---|---|---|
| Same address on several devices | `docker0`-style `172.17.0.1` on two servers | Address matching ignores shared addresses |
| Same short name | `db1` in rack 1 and rack 2, different domains | Name matching ignores ambiguous names |
| LLDP port number ≠ ifIndex | One leaf with offset port numbering | Local port matching |
| SNMPv3 only | One spine | Credential discovery |
| Wrong community only | One server | `no working credentials` reporting |
| Link down | One server uplink set down | `OperStatus`, partial links |
| CDP neighbor | The simulated Cisco switch | CDP parsing (from recorded data) |
| Restricted view | One server with net-snmp's default systemonly view | Probing with partial access |

### Optional profiles

| Profile | Adds | Why | Cost |
|---|---|---|---|
| `vendor-srl` | Rack 2's leaves become Nokia SR Linux | A real switch OS: its LLDP and interface tables | Public image; roughly 1 GB+ RAM per node (to be measured) |
| `vendor-ceos` | Spines become Arista cEOS | Common in real data centers | Image needs an Arista account and must be supplied by the user; similar RAM |
| `multisite` | `dc2`: two leaves and an edge router, linked to `dc1` over a WAN | Multi-site maps | A few more light containers |

## Addressing

| Purpose | Range |
|---|---|
| Management (out-of-band) | 172.20.20.0/24 |
| Loopbacks | 10.255.0.0/24 |
| Fabric links (point-to-point /31s) | 10.254.0.0/24 |
| Rack 1 server VLAN 101 | 10.1.101.0/24 |
| Rack 2 server VLAN 201 | 10.2.201.0/24 |
| Internet stub | 192.0.2.0/24 (TEST-NET-1) |
| Private ASNs | 65000 (spines), 65001+ (leaves), 65100 (border) |

## Configuration: one source

Everything about a node comes from its entry in the topology file:

```yaml
leaf1a:
  kind: linux
  image: snmputil-lab-node
  env:
    ROLE: leaf
    ASN: "65001"
    LOOPBACK: 10.255.0.11
    VLANS: "101"
```

At startup the node image's entrypoint reads those settings and the node's
interface names, then writes the FRR, lldpd and snmpd configuration
itself. Adding a server is a node entry and a link line. Common settings
(SNMP communities, the v3 user, LLDP timers) are set once as topology
defaults.

The vendor profiles use the same settings to fill each vendor's own
startup-config template.

## Day-to-day use

One script, `lab/lab.sh`, wraps everything:

| Command | Does |
|---|---|
| `lab.sh up [profile]` | Builds images if needed, starts the lab host, deploys the topology |
| `lab.sh down` | Removes the lab host and everything in it |
| `lab.sh rebuild` | `down` then `up` |
| `lab.sh shell [node]` | A shell in the lab host, or in a node |
| `lab.sh scan` | Runs `mibinfo scan -t` and `mibinfo map` from the collector; results go to `lab/out/` |
| `lab.sh test` | Runs the Go lab tests against the running lab |
| `lab.sh status` | Nodes, their state, and memory use |

**Go tests:** they carry a `lab` build tag, so `go test ./...` never needs
the lab:
- `go test -tags lab ./...` runs them against a running lab;
- `lab.sh test` sets that up.

**Targets** (to be checked once built):
- Default profile under 1 GB of RAM and 1 minute from `up` to scannable.
- Teardown in seconds.

## What the lab exercises

| Feature | Exercised by |
|---|---|
| Credential discovery (v2c, v3, wrong credentials) | v3-only spine, wrong-community server |
| Device identification | Every node; recorded vendors via snmpsim |
| Module discovery (sparse walk) | Every node; restricted-view server |
| Interfaces, IPs, speeds, status | Every node; the link-down case |
| LLDP neighbors and port matching | Fabric links; offset port numbering |
| CDP | Simulated Cisco switch |
| Link joining and confirmation | Fabric links (both ends) and servers (one end) |
| Ambiguous names and addresses | Shared-address and shared-name cases |
| Bridge forwarding / ARP (planned) | No-LLDP and silent servers |
| MAC vendor lookup (planned) | Silent server |
| Parallel scanning | The whole management range |

## Open questions

Resolve these while building:

1. **Docker-in-docker networking.** Check that containerlab's
   `devcontainer-dind-slim` image, or our own docker-in-docker image, runs
   labs without the host network or PID namespace. The documented
   standalone container uses both; the docker-in-docker variant is meant
   to avoid that.
2. **Bridge tables from Linux leaves.** net-snmp has no built-in
   BRIDGE-MIB / Q-BRIDGE-MIB for Linux bridges. Options:
   - net-snmp's `snmp-bridge-mib` Perl subagent;
   - a small AgentX subagent of our own;
   - relying on SR Linux or recorded data for bridge tables.
3. **lldpd over SNMP.** lldpd has a built-in SNMP subagent. Confirm it
   serves LLDP-MIB to net-snmp over AgentX in our image, and decide
   whether leaves should also send CDP.
4. **ENTITY-MIB.** net-snmp on Linux has little to report there. Inventory
   testing (serials, modules) probably needs recorded walks or a vendor
   profile.
5. **Vendor MIB coverage.** Which MIBs SR Linux and cEOS actually serve
   (LLDP-MIB, BRIDGE-MIB, ENTITY-MIB), and how much memory each really
   uses.
6. **Recorded data.** Where the snmpsim recordings come from (our own
   hardware, or public walk collections), and any licensing on them. Their
   LLDP/CDP tables will name neighbors that don't exist in the lab, so the
   lab's answer key must tolerate unscanned neighbors there.
7. **CI.** Whether the default profile fits in a hosted CI runner
   (GitHub Actions' Ubuntu runners can run containerlab).
