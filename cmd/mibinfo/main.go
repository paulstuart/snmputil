package main

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"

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
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:    "dir",
						Aliases: []string{"d"},
						Value:   snmputil.DefaultMIBDir,
						Usage:   "root directory to unpack MIBs into",
					},
				},
				Action: download,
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
	sources := cmd.Args().Slice()
	if len(sources) == 0 || slices.Contains(sources, "all") {
		sources = slices.Sorted(maps.Keys(snmputil.MIBSources))
	}
	for _, name := range sources {
		if _, ok := snmputil.MIBSources[name]; !ok {
			return fmt.Errorf("unknown MIB source %q", name)
		}
	}
	for _, name := range sources {
		dest := filepath.Join(root, name)
		fmt.Printf("fetching %s MIBs into %s\n", name, dest)
		if err := snmputil.MIBSources[name](ctx, dest); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}
