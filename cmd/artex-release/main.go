// Command artex-release installs a signed release package on a node.
//
// A node never trusts the transport: it verifies the Ed25519 signature and the
// package hash first, and only then writes rule bodies. A failed verification
// leaves the target directory untouched and exits non-zero, so an automated
// puller cannot mistake a forged package for a successful install.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Autumn-27/artex/security/release"
)

func main() {
	os.Exit(run())
}

func run() int {
	packagePath := flag.String("package", "", "path to the release package JSON")
	dir := flag.String("dir", "", "directory to install verified rules into")
	verifyOnly := flag.Bool("verify", false, "verify the package without writing anything")
	trust := flag.String("trust", "", "comma-separated hex public keys the package must be signed by")
	keyring := flag.String("keyring", "", "path to a keyring file; verified packages append their announced next key")
	flag.Parse()

	if *packagePath == "" || (!*verifyOnly && *dir == "") {
		fmt.Fprintln(os.Stderr, "usage: artex-release -package <file> -dir <rules-dir> [-verify]")
		return 2
	}
	raw, err := os.ReadFile(*packagePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read package: %v\n", err)
		return 1
	}
	trusted := []string{}
	for _, key := range strings.Split(*trust, ",") {
		if key = strings.TrimSpace(key); key != "" {
			trusted = append(trusted, key)
		}
	}
	if *keyring != "" {
		keys, err := release.LoadTrustedKeys(*keyring)
		if err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "read keyring: %v\n", err)
			return 1
		}
		trusted = append(trusted, keys...)
	}
	if *verifyOnly {
		var payload release.Payload
		if len(trusted) > 0 {
			payload, err = release.VerifyPackageWithTrust(raw, trusted)
		} else {
			payload, err = release.VerifyPackage(raw)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "verification failed: %v\n", err)
			return 1
		}
		fmt.Printf("verified release v%d (%d rules, %d policies, %d asset policies)\n",
			payload.Version, len(payload.Rules), len(payload.Policies), len(payload.AssetPolicies))
		if len(trusted) == 0 {
			fmt.Fprintln(os.Stderr, "warning: no trusted key configured; this proves integrity, not origin")
		}
		if *keyring != "" && payload.NextPublicKey != "" {
			if err := release.AppendTrustedKey(*keyring, payload.NextPublicKey); err != nil {
				fmt.Fprintf(os.Stderr, "record next key: %v\n", err)
				return 1
			}
		}
		return 0
	}
	res, err := release.VerifyAndLoadWithTrust(raw, *dir, trusted)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load failed: %v\n", err)
		return 1
	}
	fmt.Printf("installed release v%d: %d rules, %d policies, %d asset policies into %s\n",
		res.Version, len(res.Rules), res.PolicyCount, res.AssetPolicyCount, *dir)
	for _, rule := range res.Rules {
		fmt.Printf("  %s v%d -> %s\n", rule.ExternalID, rule.Version, rule.Path)
	}
	if len(trusted) == 0 {
		fmt.Fprintln(os.Stderr, "warning: no trusted key configured; this proves integrity, not origin")
	}
	if *keyring != "" && res.NextPublicKey != "" {
		if err := release.AppendTrustedKey(*keyring, res.NextPublicKey); err != nil {
			fmt.Fprintf(os.Stderr, "record next key: %v\n", err)
			return 1
		}
	}
	return 0
}
