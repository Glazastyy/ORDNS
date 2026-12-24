package ordns

import (
	"context"
	"testing"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/miekg/dns"
)

// bridge answers like `ordns bridge` for the scope example.
func bridge(t *testing.T, big int) *dnstest.Server {
	h := func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if o := r.IsEdns0(); o != nil {
			m.SetEdns0(size, false)
		}
		q := r.Question[0]
		if q.Qclass == dns.ClassCHAOS {
			m.Answer = []dns.RR{&dns.TXT{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassCHAOS},
				Txt: []string{"Example."},
			}}
		} else {
			for range big {
				m.Answer = append(m.Answer, test.A(q.Name+" 300 IN A 192.0.2.1"))
			}
			if w.RemoteAddr().Network() == "udp" {
				m.Truncate(size)
			}
		}
		_ = w.WriteMsg(m)
	}
	s := dnstest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}

func ask(o *ORDNS, name string, edns, tcp bool) (*dns.Msg, int, error) {
	r := new(dns.Msg)
	r.SetQuestion(name, dns.TypeA)
	if edns {
		r.SetEdns0(4096, false)
	}
	w := dnstest.NewRecorder(&test.ResponseWriter{TCP: tcp})
	code, err := o.ServeDNS(context.Background(), w, r)
	return w.Msg, code, err
}

func TestRouting(t *testing.T) {
	s := bridge(t, 1)
	o := newORDNS(s.Addr)
	next := 0
	o.Next = test.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		next++
		m := new(dns.Msg)
		m.SetReply(r)
		return dns.RcodeSuccess, w.WriteMsg(m)
	})
	// Before the list is known, nothing leaks to the next plugin.
	if _, code, err := ask(o, "a.example.", true, false); code != dns.RcodeServerFailure || err == nil || next != 0 {
		t.Fatalf("answered without a list of scopes: %d %v", code, err)
	}
	if o.Ready() {
		t.Fatal("ready too early")
	}
	if err := o.fetch(); err != nil || !o.Ready() {
		t.Fatal(err)
	}
	for _, edns := range []bool{true, false} {
		m, _, err := ask(o, "A.example.", edns, false)
		if err != nil || len(m.Answer) != 1 || (m.IsEdns0() != nil) != edns || next != 0 {
			t.Fatalf("migrated name: %v %v", m, err)
		}
	}
	if _, _, err := ask(o, "a.exemplo.", true, false); err != nil || next != 1 {
		t.Fatalf("other names belong to the next plugin: %v", err)
	}
	// With the bridge gone, migrated names fail, and only they.
	s.Close()
	for len(o.conns) > 0 {
		(<-o.conns).Close()
	}
	if _, code, err := ask(o, "a.example.", true, false); err == nil || code != dns.RcodeServerFailure || next != 1 {
		t.Fatalf("fell through to unverified DNS: %d %v", code, err)
	}
	if o.fetch() == nil || !o.Ready() {
		t.Fatal("the last list known must stay in force")
	}
}

func TestLargeAnswers(t *testing.T) {
	o := newORDNS(bridge(t, 200).Addr)
	if err := o.fetch(); err != nil {
		t.Fatal(err)
	}
	if m, _, err := ask(o, "a.example.", true, true); err != nil || len(m.Answer) != 200 {
		t.Fatalf("over TCP: %v", err)
	}
	if m, _, err := ask(o, "a.example.", false, false); err != nil || !m.Truncated || m.Len() > 512 {
		t.Fatalf("over UDP: %v", err)
	}
}

func TestSetup(t *testing.T) {
	for in, ok := range map[string]bool{
		"ordns":                    true,
		"ordns 10.0.0.1:5853":      true,
		"ordns 10.0.0.1 10.0.0.2":  false,
		"ordns nem-um-endereco":    false,
		"ordns 10.0.0.1 {\n x\n }": false,
	} {
		if err := setup(caddy.NewTestController("dns", in)); (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
	}
}
