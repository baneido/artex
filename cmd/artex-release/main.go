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

	"github.com/Autumn-27/artex/security/release"
)

func main() {
	os.Exit(run())
}

func run() int {
	packagePath := flag.String("package", "", "path to the release package JSON")
	dir := flag.String("dir", "", "directory to install verified rules into")
	verifyOnly := flag.Bool("verify", false, "verify the package without writing anything")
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
	if *verifyOnly {
		payload, err := release.VerifyPackage(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "verification failed: %v\n", err)
			return 1
		}
		fmt.Printf("verified release v%d (%d rules)\n", payload.Version, len(payload.Rules))
		return 0
	}
	res, err := release.VerifyAndLoad(raw, *dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load failed: %v\n", err)
		return 1
	}
	fmt.Printf("installed release v%d: %d rules into %s\n", res.Version, len(res.Rules), *dir)
	for _, rule := range res.Rules {
		fmt.Printf("  %s v%d -> %s\n", rule.ExternalID, rule.Version, rule.Path)
	}
	return 0
}
