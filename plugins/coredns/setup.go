package ordns

import (
	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/parse"
)

func init() { plugin.Register("ordns", setup) }

func setup(c *caddy.Controller) error {
	bridge := "127.0.0.1:5853"
	for c.Next() {
		args := c.RemainingArgs()
		if len(args) > 1 || c.NextBlock() {
			return plugin.Error("ordns", c.ArgErr())
		}
		if len(args) == 1 {
			to, err := parse.HostPortOrFile(args[0])
			if err != nil || len(to) != 1 {
				return plugin.Error("ordns", c.Errf("not the address of a bridge: %s", args[0]))
			}
			bridge = to[0]
		}
	}
	o := newORDNS(bridge)
	c.OnStartup(func() error { go o.run(); return nil })
	c.OnShutdown(func() error { close(o.stop); return nil })
	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		o.Next = next
		return o
	})
	return nil
}
