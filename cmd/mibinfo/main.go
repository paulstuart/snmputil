package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
				Flags: []cli.Flag{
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
						Usage: "most GETNEXT requests to spend finding MIB modules",
					},
				},
				Action: probe,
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

func probe(ctx context.Context, cmd *cli.Command) error {
	if cmd.NArg() != 1 {
		return fmt.Errorf("usage: mibinfo probe [options] host")
	}
	host := cmd.Args().First()

	var creds snmputil.Credentials
	if name := cmd.String("creds"); name != "" {
		b, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &creds); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	communities := cmd.StringSlice("community")
	if len(communities) == 0 && cmd.String("creds") == "" {
		communities = []string{"public"}
	}
	for _, c := range communities {
		creds.Defaults = append(creds.Defaults, snmputil.Profile{Version: "2c", Community: c, Port: int(cmd.Int("port"))})
	}

	info, err := snmputil.Probe(ctx, host, creds, snmputil.ProbeOptions{
		Timeout:     cmd.Duration("timeout"),
		MaxRequests: int(cmd.Int("max-requests")),
	})
	if info != nil {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if encErr := enc.Encode(info); encErr != nil && err == nil {
			err = encErr
		}
	}
	return err
}
