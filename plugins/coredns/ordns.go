// Package ordns is a CoreDNS plugin that answers the namespaces migrated to
// ORDNS from a bridge (`ordns bridge`) and leaves all others to the plugins
// that follow. The list of namespaces is not configured here: it is the one
// governed by the network, as verified by the bridge.
package ordns

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coredns/coredns/plugin"
	clog "github.com/coredns/coredns/plugin/pkg/log"
	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"
)

const (
	refresh = 10 * time.Second
	timeout = 5 * time.Second
	size    = 1232
	// Idle sockets kept for the next queries.
	idle = 256
)

var log = clog.NewWithPlugin("ordns")

// ORDNS hands the migrated scopes over to a bridge.
type ORDNS struct {
	Next   plugin.Handler
	bridge string
	// Scopes of the network, or nil until first known.
	scopes atomic.Pointer[[]string]
	conns  chan *dns.Conn
	stop   chan struct{}
}

func newORDNS(bridge string) *ORDNS {
	return &ORDNS{bridge: bridge, conns: make(chan *dns.Conn, idle), stop: make(chan struct{})}
}

// Name implements plugin.Handler.
func (*ORDNS) Name() string { return "ordns" }

// Ready implements ready.Readiness.
func (o *ORDNS) Ready() bool { return o.scopes.Load() != nil }

// ServeDNS implements plugin.Handler.
func (o *ORDNS) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	state := request.Request{W: w, Req: r}
	scopes := o.scopes.Load()
	if scopes == nil {
		// Which names are migrated is not known yet. Guessing could send one
		// of them to conventional DNS, so nothing is answered.
		return dns.RcodeServerFailure, plugin.Error("ordns", errors.New("no list of scopes from the bridge yet"))
	}
	if plugin.Zones(*scopes).Matches(state.Name()) == "" {
		return plugin.NextOrFailure("ordns", o.Next, ctx, w, r)
	}
	m, err := o.exchange(r, state.Proto() == "tcp")
	if err != nil {
		// Never falls through: the next plugin's answer would be unverified.
		return dns.RcodeServerFailure, plugin.Error("ordns", err)
	}
	m.Id = r.Id
	if err := w.WriteMsg(m); err != nil {
		return dns.RcodeServerFailure, err
	}
	return dns.RcodeSuccess, nil
}

func (o *ORDNS) exchange(r *dns.Msg, tcp bool) (*dns.Msg, error) {
	q := r.Copy()
	q.Id = dns.Id()
	if q.IsEdns0() == nil {
		q.SetEdns0(size, false)
	}
	m, err := o.udp(q)
	if err == nil && m.Truncated && tcp {
		c := dns.Client{Net: "tcp", Timeout: timeout}
		m, _, err = c.Exchange(q, o.bridge)
	}
	if err == nil && r.IsEdns0() == nil {
		// Not asked for, so not to be answered (RFC 6891, section 6.1.1).
		extra := m.Extra[:0]
		for _, x := range m.Extra {
			if x.Header().Rrtype != dns.TypeOPT {
				extra = append(extra, x)
			}
		}
		m.Extra = extra
		if !tcp && m.Len() > dns.MinMsgSize {
			m.Truncate(dns.MinMsgSize)
		}
	}
	return m, err
}

func (o *ORDNS) udp(q *dns.Msg) (*dns.Msg, error) {
	var c *dns.Conn
	select {
	case c = <-o.conns:
	default:
		var err error
		if c, err = dns.DialTimeout("udp", o.bridge, timeout); err != nil {
			return nil, err
		}
	}
	c.UDPSize = dns.MaxMsgSize
	_ = c.SetDeadline(time.Now().Add(timeout))
	m, err := func() (*dns.Msg, error) {
		if err := c.WriteMsg(q); err != nil {
			return nil, err
		}
		for {
			m, err := c.ReadMsg()
			if err != nil {
				return nil, err
			}
			// A late answer to an earlier user of this socket is skipped.
			if m.Id == q.Id && len(m.Question) == 1 && strings.EqualFold(m.Question[0].Name, q.Question[0].Name) {
				return m, nil
			}
		}
	}()
	if err != nil {
		c.Close()
		return nil, err
	}
	select {
	case o.conns <- c:
	default:
		c.Close()
	}
	return m, nil
}

// fetch asks the bridge for the verified list of scopes.
func (o *ORDNS) fetch() error {
	q := new(dns.Msg)
	q.SetQuestion("scopes.ordns.", dns.TypeTXT)
	q.Question[0].Qclass = dns.ClassCHAOS
	c := dns.Client{Net: "tcp", Timeout: timeout}
	m, _, err := c.Exchange(q, o.bridge)
	if err != nil {
		return err
	}
	if m.Rcode != dns.RcodeSuccess {
		return errors.New("the bridge has no verified state: " + dns.RcodeToString[m.Rcode])
	}
	scopes := []string{}
	for _, a := range m.Answer {
		if t, ok := a.(*dns.TXT); ok {
			scopes = append(scopes, dns.CanonicalName(strings.Join(t.Txt, "")))
		}
	}
	if old := o.scopes.Swap(&scopes); old == nil || strings.Join(*old, " ") != strings.Join(scopes, " ") {
		log.Infof("scopes served by ORDNS: %s", strings.Join(scopes, " "))
	}
	return nil
}

// run keeps the list current. After a failure the last one known stays in
// force: its names then fail rather than go elsewhere.
func (o *ORDNS) run() {
	pause := time.Duration(0)
	for {
		select {
		case <-o.stop:
			return
		case <-time.After(pause):
		}
		pause = refresh
		if err := o.fetch(); err != nil {
			log.Warningf("cannot read the scopes from %s: %v", o.bridge, err)
			if o.scopes.Load() == nil {
				pause = time.Second
			}
		}
	}
}
