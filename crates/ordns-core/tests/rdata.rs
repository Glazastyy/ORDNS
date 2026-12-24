//! Every record type of the registry, in both formats.
use ordns_core::name::Name;
use ordns_core::rdata::*;
use std::io::Write;
use std::process::{Command, Stdio};

const KEY: &str = "AwEAAbOFAxl+Lkt0UMglZizKEC1AxUu8zlj65KYatR5wBWMrh18TYzK/ig6Y1t5YTWCO68bynorpNu9fqNFALX7bVl9/gybA0v0EhF+dgXmoUfRX7ksMGgBvtfa2/Y9a3klXNLqkTszIQ4PEMVCjtryl19Be9/PkFeC9ITjgMRQsQhmB39eyMYnal+f3bUxKk4fq7cuEU0dbRpue4H/N6jPucXWOwiMAkTJhghqgy+o9FfIp+tR/emKao94/wpVXDcPf5B18j7xz2SvTTxiuqCzCMtsxnikZHcoh1j4g+Y1B8zIMIvrEM+pZGhh/Yuf4RwCBgaYCi9hpiMWVvS4WBzx0/lU=";

fn samples() -> Vec<(&'static str, String)> {
    let hash = "49FD46E6C4B45C55D4AC49FD46E6C4B45C55D4AC49FD46E6C4B45C55D4AC49FD";
    let sig = format!("A 13 2 300 20270101000000 20261201123456 12345 example. {KEY}");
    let v: Vec<(&str, &str)> = vec![
        ("A", "192.0.2.1"),
        ("NS", "ns1.example."),
        ("MD", "a.example."),
        ("MF", "a.example."),
        ("CNAME", "alvo.example."),
        ("SOA", "ns1.example. admin.example. 2026122301 7200 3600 1209600 300"),
        ("MB", "a.example."),
        ("MG", "a.example."),
        ("MR", "a.example."),
        ("PTR", "host.example."),
        ("HINFO", r#""PC \"x\"" "Linux""#),
        ("MINFO", "a.example. b.example."),
        ("MX", "10 mail.example."),
        ("TXT", r#""v=spf1 -all" "second \\ \; \195\167""#),
        ("RP", "mbox.example. txt.example."),
        ("AFSDB", "1 afs.example."),
        ("X25", r#""311061700956""#),
        ("ISDN", r#""150862028003217" "004""#),
        ("RT", "2 relay.example."),
        ("NSAP", "0x47000580005a0000000001e133ffffff00016100"),
        ("NSAP-PTR", "foo.example."),
        ("KEY", "512 3 8 AQPSKmynfzW4kyBv015MUG2DeIQ3Cbl+BBZH4b/0PY1kxkmvHjcZc8no"),
        ("PX", "10 map822.example. mapx400.example."),
        ("GPOS", r#""-22.6882" "116.8652" "250.0""#),
        ("AAAA", "2001:db8::1"),
        ("LOC", "42 21 54.500 N 71 6 18.250 W -24.00m 30.00m 10000.00m 10.00m"),
        ("SRV", "1 2 5060 sip.example."),
        ("NAPTR", r#"100 10 "u" "E2U+sip" "!^.*$!sip:info@example.com!" ."#),
        ("KX", "10 kx.example."),
        ("CERT", "1 0 8 AQPSKmynfzW4kyBv015MUG2DeIQ3Cbl+BBZH4b/0PY1kxkmvHjcZc8no"),
        ("DNAME", "outra.example."),
        ("APL", "1:192.168.32.0/21 !1:192.168.38.0/28 2:ff00::/8"),
        ("SSHFP", "4 2 HASH"),
        ("IPSECKEY", "10 1 2 192.0.2.38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ=="),
        ("IPSECKEY", "10 0 2 . AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ=="),
        ("IPSECKEY", "10 3 2 gw.example. AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ=="),
        ("NSEC", "b.example. A MX RRSIG NSEC TYPE1234"),
        ("DHCID", "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA="),
        ("NSEC3", "1 1 12 aabbccdd 2vptu5timamqttgl4luu9kg21e0aor3s A RRSIG"),
        ("NSEC3PARAM", "1 0 0 -"),
        ("TLSA", "3 1 1 HASH"),
        ("SMIMEA", "3 1 1 HASH"),
        ("HIP", "2 200100107b1a74df365639cc39f1d578 AwEAAbdxyhNuSutc5EMzxTs9LBPCIkOFH8cIvM4p rvs.example."),
        ("NINFO", r#""info""#),
        ("RKEY", "0 255 8 AQPSKmynfzW4kyBv015MUG2DeIQ3Cbl+BBZH4b/0PY1kxkmvHjcZc8no"),
        ("TALINK", "a.example. b.example."),
        ("CDS", "12892 13 2 HASH"),
        ("DS", "12892 13 2 HASH"),
        ("OPENPGPKEY", "AQPSKmynfzW4kyBv015MUG2DeIQ3Cbl+BBZH4b/0PY1kxkmvHjcZc8no"),
        ("CSYNC", "66 3 A NS AAAA"),
        ("ZONEMD", "2018031900 1 2 HASHHASH"),
        ("SVCB", r#"1 svc.example. mandatory=alpn,port alpn="h2,h3" port=8443"#),
        (
            "HTTPS",
            r#"1 . alpn="h3,h2" no-default-alpn ipv4hint=192.0.2.1,192.0.2.2 ech=AEX+DQ== ipv6hint=2001:db8::1 key667="hello""#,
        ),
        ("HTTPS", "0 alias.example."),
        ("SPF", r#""v=spf1 -all""#),
        ("NID", "10 0014:4fff:ff20:ee64"),
        ("L32", "10 10.1.2.0"),
        ("L64", "10 2001:0db8:1140:1000"),
        ("LP", "10 l64.example."),
        ("EUI48", "00-00-5e-00-53-2a"),
        ("EUI64", "00-00-5e-ef-10-00-00-2a"),
        ("URI", r#"10 1 "https://www.example.com/path""#),
        ("CAA", r#"0 issue "letsencrypt.org; validationmethods=dns-01""#),
        ("AVC", r#""app-name:WOLFGANG""#),
        ("DOA", r#"0 1 2 "" aHR0cHM6Ly93d3cuaXNjLm9yZy8="#),
        ("AMTRELAY", "10 0 1 203.0.113.15"),
        ("AMTRELAY", "10 1 3 amt.example."),
        ("RESINFO", r#""qnamemin" "exterr=15-17""#),
        ("WALLET", r#""BTC" "xyz""#),
        ("CLA", r#""TOKEN""#),
        ("IPN", "3735928559"),
        ("DSYNC", "CDS 1 5359 cds.example."),
        ("HHIT", "AQID"),
        ("BRID", "AQID"),
        ("TA", "12892 13 2 HASH"),
        ("DLV", "12892 13 2 HASH"),
        ("ALIAS", "alvo.example."),
    ];
    let mut v: Vec<_> = v.into_iter().map(|(t, d)| (t, d.replace("HASH", &hash.to_lowercase()))).collect();
    v.push(("DNSKEY", format!("257 3 13 {KEY}")));
    v.push(("CDNSKEY", format!("257 3 13 {KEY}")));
    v.push(("RRSIG", sig.clone()));
    v.push(("SIG", sig));
    // Only the generic notation exists for these.
    for t in ["NULL", "WKS", "NXT", "ATMA", "A6", "SINK", "UINFO", "UID", "GID", "UNSPEC", "TYPE4242"] {
        v.push((t, r"\# 4 0a000001".into()));
    }
    v.extend([("EID", "e32c".into()), ("NIMLOC", "e32c".into())]);
    v
}

#[test]
fn all_types_round_trip() {
    let samples = samples();
    for t in RrType::all() {
        assert!(samples.iter().any(|(s, _)| s.parse() == Ok(t)), "no sample of {t}");
        assert_eq!(t.to_string().parse(), Ok(t));
    }
    for (t, s) in &samples {
        let (ttl, d) = parse_record(&format!("{t} 300 {s}")).unwrap_or_else(|e| panic!("{t} {s}: {e}"));
        assert_eq!((ttl, d.rtype()), (300, t.parse().unwrap()));
        // Printing is canonical, apart from the quotes and escapes used.
        let shown = d.to_string();
        assert_eq!(parse_record(&format!("300 {t} {shown}")).unwrap(), (300, d.clone()), "{t} {shown}");
        if !s.contains('\\') && *t != "CAA" {
            assert_eq!(shown, *s, "{t}");
        }
        let generic: String = d.wire().iter().map(|b| format!("{b:02X}")).collect();
        let generic = format!("{t} 300 \\# {} {generic}", d.wire().len());
        assert_eq!(parse_record(&generic).unwrap().1, d, "{t}");
        assert_eq!(RData::from_message(d.rtype(), d.wire(), 0, d.wire().len()).unwrap(), d);
        // Truncation is noticed or yields another value, and never panics.
        for n in 0..d.wire().len() {
            if let Ok(x) = RData::new(d.rtype(), d.wire()[..n].to_vec()) {
                assert_ne!(x, d);
                let _ = x.to_string();
            }
            for v in [0, 1, 0x3f, 0x80, 0xc0, 0xff] {
                let mut w = d.wire().to_vec();
                w[n] = v;
                let _ = RData::from_message(d.rtype(), &w, 0, w.len()).map(|x| x.to_string());
            }
        }
    }
}

/// The octets are those of an independent implementation, where installed.
#[test]
fn wire_format_agrees_with_bind() {
    let mut compared = 0;
    for (t, s) in samples() {
        // BIND knows no notation for these, or needs another one.
        if ["MD", "MF", "SIG", "TYPE4242", "DSYNC", "HHIT", "BRID", "IPN", "CLA"].contains(&t) {
            continue;
        }
        let child = Command::new("named-rrchecker")
            .arg("-u")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let Ok(mut child) = child else { return eprintln!("named-rrchecker is not installed: skipped") };
        writeln!(child.stdin.take().unwrap(), "IN {t} {s}").unwrap();
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
        let Some((_, theirs)) = text.split_once("\\#") else {
            eprintln!("{t}: BIND says {}", String::from_utf8_lossy(&out.stderr).trim());
            continue;
        };
        let theirs: String = theirs.split_whitespace().skip(1).collect();
        let ours = parse_record(&format!("{t} 1 {s}")).unwrap().1;
        let ours: String = ours.wire().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(ours, theirs, "{t} {s}");
        compared += 1;
    }
    eprintln!("{compared} samples compared");
    assert!(compared >= 60);
}

#[test]
fn invalid_data_is_rejected() {
    for bad in [
        "A 1 192.0.2",
        "A 1 192.0.2.1 x",
        "AAAA 1 192.0.2.1",
        "MX 1 70000 a.example.",
        "MX 1 a.example.",
        "SRV 1 1 1 1",
        "CAA 1 256 issue x",
        "SVCB 1 1 . port=1 port=2",
        "SVCB 1 1 . novo=1",
        "TLSA 1 3 1 1 abc",
        r"A 1 \# 3 010203",
        r"A 1 \# 5 01020304",
        "ANY 1 x",
        "OPT 1 \\# 0",
        "LOC 1 91 N 0 E 0m",
        "NOTATYPE 1 x",
    ] {
        assert!(parse_record(bad).is_err(), "{bad}");
    }
    let long = format!("TXT 1 \"{}\"", "a".repeat(256));
    assert!(parse_record(&long).is_err());
    assert_eq!(RData::txt(&[b'a'; 256]).wire().len(), 258);
}

#[test]
fn compressed_names_are_expanded() {
    // "EXAMPLE" at 3, then MX data pointing at it.
    let msg = b"\x00\x00\x00\x07EXAMPLE\x00\x00\x0a\x04Mail\xc0\x03";
    let d = RData::from_message(RrType::MX, msg, 12, msg.len() - 12).unwrap();
    assert_eq!(d.to_string(), "10 mail.example.");
    // Loops, pointers forwards and past the end.
    for bad in [&b"\xc0\x00"[..], b"\xc0\x02\x00", b"\x01a\xc0\x00", b"\x01a\xc0", b"\x41a\x00"] {
        assert!(read_name(bad, 0).is_err(), "{bad:?}");
    }
}

#[test]
fn master_file() {
    let text = r#"
$TTL 1h
@   IN SOA ns admin ( 7 ; serial
        2h 1h 2w 5m )
    IN NS ns
    NS ns.outro.net.
ns  300 IN A 192.0.2.53
*.w IN 5m CNAME ns
_sip._tcp SRV 1 2 5060 sip
t   TXT "a;b" "c ( d" e\ f
a\.b A 192.0.2.1
$ORIGIN sub
@ A 192.0.2.2
x A 192.0.2.3
"#;
    let origin = Name::parse("empresa.net").unwrap();
    let v = parse_zone(text, &origin).unwrap();
    let shown: Vec<_> =
        v.iter().map(|e| format!("{} {} {} {}", e.name, e.ttl, e.data.rtype(), e.data)).collect();
    assert_eq!(
        shown,
        [
            "empresa.net 3600 SOA ns.empresa.net. admin.empresa.net. 7 7200 3600 1209600 300",
            "empresa.net 3600 NS ns.empresa.net.",
            "empresa.net 3600 NS ns.outro.net.",
            "ns.empresa.net 300 A 192.0.2.53",
            "*.w.empresa.net 300 CNAME ns.empresa.net.",
            "_sip._tcp.empresa.net 3600 SRV 1 2 5060 sip.empresa.net.",
            r#"t.empresa.net 3600 TXT "a;b" "c ( d" "e f""#,
            r"a\.b.empresa.net 3600 A 192.0.2.1",
            "sub.empresa.net 3600 A 192.0.2.2",
            "x.sub.empresa.net 3600 A 192.0.2.3",
        ]
    );
    for bad in
        ["a A", "a 1 A x", "$INCLUDE f", " A 192.0.2.1", "a 1 TXT \"x", "a 1 A ( 192.0.2.1", "a A 192.0.2.1"]
    {
        let e = parse_zone(bad, &origin).unwrap_err().to_string();
        assert!(e.contains("line 1"), "{bad}: {e}");
    }
}
