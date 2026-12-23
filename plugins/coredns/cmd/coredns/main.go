// CoreDNS with the ordns plugin and all the usual ones.
package main

import (
	"slices"

	"github.com/coredns/coredns/core/dnsserver"
	_ "github.com/coredns/coredns/core/plugin"
	"github.com/coredns/coredns/coremain"

	_ "github.com/glazastyy/ordns/plugins/coredns"
)

func init() {
	// Before the cache, which knows nothing of revocations, and before
	// everything else that could answer.
	i := slices.Index(dnsserver.Directives, "cache")
	dnsserver.Directives = slices.Insert(dnsserver.Directives, i, "ordns")
}

func main() { coremain.Run() }
