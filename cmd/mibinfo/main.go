package main

import (
	"context"
	"fmt"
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
	return nil
}
