// Copyright 2016 Paul Stuart. All rights reserved.
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file.

package snmputil

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
)

// MaxScanPrefix is the most addresses one CIDR prefix may expand to.
const MaxScanPrefix = 1 << 16

// ScanResult is the outcome of probing one host.
type ScanResult struct {
	Host string
	Info *DeviceInfo `json:",omitempty"`
	Err  error       `json:"-"`
	// Error is Err as text, for JSON.
	Error string `json:",omitempty"`
}

// ScanOptions tunes Scan. The zero value gives the defaults.
type ScanOptions struct {
	ProbeOptions
	// Workers is how many hosts are probed at once (default 64). Most
	// of a probe's time is spent waiting on the network, and addresses
	// with no agent wait out a full timeout per credential, so a scan of
	// sparse ranges goes much faster with many workers.
	Workers int
}

// Scan probes every host in hosts with Probe, Workers at a time, and
// calls fn with each result as it completes. Calls to fn are serialized,
// so fn need not be safe for concurrent use. Scan returns once every
// host has been reported, or early with ctx's error if ctx is canceled.
//
// The OID index is loaded once before probing starts, so a missing
// index fails the scan rather than every host.
func Scan(ctx context.Context, hosts []string, creds Credentials, opts ScanOptions, fn func(ScanResult)) error {
	if err := opts.setDefaults(); err != nil {
		return err
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = 64
	}
	workers = min(workers, len(hosts))

	jobs := make(chan string)
	var (
		mu sync.Mutex // serializes fn
		wg sync.WaitGroup
	)
	for range workers {
		wg.Go(func() {
			for host := range jobs {
				info, err := Probe(ctx, host, creds, opts.ProbeOptions)
				r := ScanResult{Host: host, Info: info, Err: err}
				if err != nil {
					r.Error = err.Error()
				}
				mu.Lock()
				fn(r)
				mu.Unlock()
			}
		})
	}

feed:
	for _, h := range hosts {
		select {
		case jobs <- h:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	return ctx.Err()
}

// ExpandHosts turns host specs into a list of hosts to scan. A spec is a
// host name, an IP address, or a CIDR prefix such as 10.1.2.0/24; a
// prefix expands to each of its addresses, less the network and
// broadcast addresses of an IPv4 prefix shorter than /31. Duplicates are
// dropped, keeping the order of first appearance.
func ExpandHosts(specs ...string) ([]string, error) {
	var hosts []string
	seen := map[string]bool{}
	add := func(h string) {
		if !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		if !strings.Contains(spec, "/") {
			add(spec)
			continue
		}
		pfx, err := netip.ParsePrefix(spec)
		if err != nil {
			return nil, err
		}
		pfx = pfx.Masked()
		hostBits := pfx.Addr().BitLen() - pfx.Bits()
		if hostBits > 16 {
			return nil, fmt.Errorf("%s: more than %d addresses", spec, MaxScanPrefix)
		}
		n := 1 << hostBits
		addr := pfx.Addr()
		skipEnds := addr.Is4() && hostBits >= 2
		for i := range n {
			if !(skipEnds && (i == 0 || i == n-1)) {
				add(addr.String())
			}
			addr = addr.Next()
		}
	}
	return hosts, nil
}
