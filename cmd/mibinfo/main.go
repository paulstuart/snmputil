package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/paulstuart/snmputil"
	"github.com/urfave/cli/v3"
)

func main() {
	cmd := &cli.Command{
		Name:  "mibinfo",
		Usage: "list OIDs for MIB modules",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "mibs",
				Aliases: []string{"m"},
				Usage:   "mibs to reference (colon-separated, e.g. JUNIPER-IF-MIB:NS-ROOT-MIB)",
			},
			&cli.StringFlag{
				Name:    "dir",
				Aliases: []string{"d"},
				Value:   snmputil.DefaultMIBDir,
				Usage:   "root directory of downloaded MIB collections",
				Action: func(_ context.Context, _ *cli.Command, dir string) error {
					snmputil.MIBDir = dir
					return nil
				},
			},
			&cli.StringFlag{
				Name:    "file",
				Aliases: []string{"f"},
				Usage:   "filename to save to (default: stdout)",
			},
		},
		Action: list,
		Commands: []*cli.Command{
			{
				Name:      "download",
				Usage:     "fetch MIB collections, each into DIR/<source> (sources: all, cisco, librenms, observium)",
				ArgsUsage: "[source...]",
				Action:    download,
			},
			{
				Name:   "index",
				Usage:  "rebuild the OID index of the downloaded MIB collections (done by download too)",
				Action: index,
			},
			{
				Name:      "probe",
				Usage:     "find working credentials for a device, identify it, and list the MIB modules it has data for",
				ArgsUsage: "host",
				Flags:     probeFlags(),
				Action:    probe,
			},
			{
				Name:      "neighbors",
				Usage:     "list a device's LLDP and CDP neighbors",
				ArgsUsage: "host",
				Flags:     probeFlags(),
				Action:    neighbors,
			},
			{
				Name:      "interfaces",
				Usage:     "list a device's interfaces",
				ArgsUsage: "host",
				Flags:     probeFlags(),
				Action:    interfaces,
			},
			{
				Name:      "map",
				Usage:     "build a network map from `scan --topology` output (files, or stdin)",
				ArgsUsage: "[scan.jsonl...]",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:  "format",
						Value: "json",
						Usage: "json, or dot for Graphviz (e.g. | dot -Tsvg > map.svg)",
					},
				},
				Action: netMap,
			},
			{
				Name:      "scan",
				Usage:     "probe many hosts in parallel, printing one JSON line per device found",
				ArgsUsage: "host|address|cidr...",
				Flags: append(probeFlags(),
					&cli.StringFlag{
						Name:  "hosts",
						Usage: "file of hosts, addresses or CIDR prefixes, one per line (# starts a comment)",
					},
					&cli.IntFlag{
						Name:  "workers",
						Value: 64,
						Usage: "hosts probed at once",
					},
					&cli.BoolFlag{
						Name:  "errors",
						Usage: "also print hosts that could not be probed, with their error",
					},
				),
				Action: scan,
			},
		},
	}

	if err := cmd.Run(context.Background(), os.Args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func list(_ context.Context, cmd *cli.Command) error {
	mibs := cmd.String("mibs")
	name := cmd.String("file")
	if name == "" {
		return snmputil.OIDList(mibs, nil, nil)
	}
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	if err := snmputil.OIDList(mibs, nil, f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func download(ctx context.Context, cmd *cli.Command) error {
	root := cmd.String("dir")
	want := cmd.Args().Slice()
	all := len(want) == 0 || slices.Contains(want, "all")
	for _, name := range want {
		if name != "all" && !slices.ContainsFunc(snmputil.MIBSources, func(s snmputil.MIBSource) bool { return s.Name == name }) {
			return fmt.Errorf("unknown MIB source %q", name)
		}
	}
	for _, src := range snmputil.MIBSources {
		if !all && !slices.Contains(want, src.Name) {
			continue
		}
		dest := filepath.Join(root, src.Name)
		fmt.Printf("fetching %s MIBs into %s\n", src.Name, dest)
		if err := src.Fetch(ctx, dest); err != nil {
			return fmt.Errorf("%s: %w", src.Name, err)
		}
	}
	return index(ctx, cmd)
}

func index(ctx context.Context, cmd *cli.Command) error {
	root := cmd.String("dir")
	fmt.Printf("indexing MIB collections in %s\n", root)
	if err := snmputil.WriteOIDIndex(ctx, root); err != nil {
		return err
	}
	fmt.Printf("wrote %s\n", filepath.Join(root, snmputil.OIDIndexFile))
	return nil
}

// probeFlags are the flags shared by probe and scan.
func probeFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringSliceFlag{
			Name:    "community",
			Aliases: []string{"c"},
			Usage:   "SNMPv2c community to try (repeatable; default public unless --creds is given)",
		},
		&cli.StringFlag{
			Name:  "creds",
			Usage: "JSON file of credentials to try: {\"Hosts\": {host: [Profile...]}, \"Defaults\": [Profile...]}",
		},
		&cli.IntFlag{
			Name:  "port",
			Value: 161,
			Usage: "agent UDP port for the --community credentials",
		},
		&cli.DurationFlag{
			Name:  "timeout",
			Value: 2 * time.Second,
			Usage: "timeout per request",
		},
		&cli.IntFlag{
			Name:  "max-requests",
			Value: 5000,
			Usage: "most GETNEXT requests to spend finding MIB modules per host",
		},
		&cli.BoolFlag{
			Name:    "topology",
			Aliases: []string{"t"},
			Usage:   "also collect interfaces and LLDP/CDP neighbors",
		},
	}
}

// probeSettings reads the flags of probeFlags.
func probeSettings(cmd *cli.Command) (snmputil.Credentials, snmputil.ProbeOptions, error) {
	var creds snmputil.Credentials
	if name := cmd.String("creds"); name != "" {
		b, err := os.ReadFile(name)
		if err != nil {
			return creds, snmputil.ProbeOptions{}, err
		}
		if err := json.Unmarshal(b, &creds); err != nil {
			return creds, snmputil.ProbeOptions{}, fmt.Errorf("%s: %w", name, err)
		}
	}
	communities := cmd.StringSlice("community")
	if len(communities) == 0 && cmd.String("creds") == "" {
		communities = []string{"public"}
	}
	for _, c := range communities {
		creds.Defaults = append(creds.Defaults, snmputil.Profile{Version: "2c", Community: c, Port: int(cmd.Int("port"))})
	}
	return creds, snmputil.ProbeOptions{
		Timeout:     cmd.Duration("timeout"),
		MaxRequests: int(cmd.Int("max-requests")),
		Topology:    cmd.Bool("topology"),
	}, nil
}

func probe(ctx context.Context, cmd *cli.Command) error {
	if cmd.NArg() != 1 {
		return fmt.Errorf("usage: mibinfo probe [options] host")
	}
	creds, opts, err := probeSettings(cmd)
	if err != nil {
		return err
	}
	info, err := snmputil.Probe(ctx, cmd.Args().First(), creds, opts)
	if info != nil {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if encErr := enc.Encode(info); encErr != nil && err == nil {
			err = encErr
		}
	}
	return err
}

func scan(ctx context.Context, cmd *cli.Command) error {
	creds, opts, err := probeSettings(cmd)
	if err != nil {
		return err
	}
	specs := cmd.Args().Slice()
	if name := cmd.String("hosts"); name != "" {
		b, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		for line := range strings.Lines(string(b)) {
			line, _, _ = strings.Cut(line, "#")
			specs = append(specs, strings.Fields(line)...)
		}
	}
	hosts, err := snmputil.ExpandHosts(specs...)
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		return fmt.Errorf("usage: mibinfo scan [options] host|address|cidr... (or --hosts file)")
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()
	start := time.Now()
	found := 0
	enc := json.NewEncoder(os.Stdout)
	showErrors := cmd.Bool("errors")
	var encErr error
	err = snmputil.Scan(ctx, hosts, creds, snmputil.ScanOptions{
		ProbeOptions: opts,
		Workers:      int(cmd.Int("workers")),
	}, func(r snmputil.ScanResult) {
		if r.Info != nil {
			found++
		}
		if (r.Info != nil || showErrors) && encErr == nil {
			encErr = enc.Encode(r)
		}
	})
	fmt.Fprintf(os.Stderr, "scanned %d hosts in %v: %d answered\n", len(hosts), time.Since(start).Round(time.Millisecond), found)
	if err != nil {
		return err
	}
	return encErr
}

// deviceProfile finds working credentials for the single host argument.
func deviceProfile(ctx context.Context, cmd *cli.Command) (snmputil.Profile, error) {
	if cmd.NArg() != 1 {
		return snmputil.Profile{}, fmt.Errorf("usage: mibinfo %s [options] host", cmd.Name)
	}
	creds, opts, err := probeSettings(cmd)
	if err != nil {
		return snmputil.Profile{}, err
	}
	return snmputil.FindProfile(ctx, cmd.Args().First(), creds, opts)
}

func neighbors(ctx context.Context, cmd *cli.Command) error {
	p, err := deviceProfile(ctx, cmd)
	if err != nil {
		return err
	}
	ns, err := snmputil.Neighbors(ctx, p)
	if err != nil {
		return err
	}
	return printJSON(ns)
}

func interfaces(ctx context.Context, cmd *cli.Command) error {
	p, err := deviceProfile(ctx, cmd)
	if err != nil {
		return err
	}
	ifs, err := snmputil.Interfaces(ctx, p)
	if err != nil {
		return err
	}
	return printJSON(ifs)
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func netMap(_ context.Context, cmd *cli.Command) error {
	format := cmd.String("format")
	if format != "json" && format != "dot" {
		return fmt.Errorf("unknown format %q: want json or dot", format)
	}
	var devices []*snmputil.DeviceInfo
	read := func(name string, r io.Reader) error {
		dec := json.NewDecoder(r)
		for {
			var res snmputil.ScanResult
			if err := dec.Decode(&res); err == io.EOF {
				return nil
			} else if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if res.Info != nil {
				devices = append(devices, res.Info)
			}
		}
	}
	if cmd.NArg() == 0 {
		if err := read("stdin", os.Stdin); err != nil {
			return err
		}
	}
	for _, name := range cmd.Args().Slice() {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		err = read(name, f)
		f.Close()
		if err != nil {
			return err
		}
	}
	m := snmputil.BuildMap(devices)
	if format == "dot" {
		return m.WriteDOT(os.Stdout)
	}
	return printJSON(m)
}
