use ordns_core::cbor::{Bytes, Cbor};
use ordns_core::dkg::{run_local, Session};
use ordns_core::hash::{sha256, Hash};
use ordns_core::log::{verify_consistency, Frontier, Log};
use ordns_core::name::Name;
use ordns_core::smt::{Smt, RECORDS, SPENT};
use ordns_core::tvoprf::*;

fn h<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// RFC 9497, A.1.2.1 and A.1.2.2 (ristretto255-SHA512, VOPRF mode).
#[test]
fn rfc9497_voprf_vectors() {
    let sk = decode_scalar(&h("e6f73f344b79b379f1a0dd37e07ff62e38d9f71345ce62ae3a9bc60b04ccd909")).unwrap();
    let pk: [u8; 32] = h("c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e");
    let blind =
        decode_scalar(&h("64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706")).unwrap();
    let nonce =
        decode_scalar(&h("222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e")).unwrap();
    let cases: [(&[u8], &str, &str, &str, &str); 2] = [
        (
            &[0],
            "863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945",
            "aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e",
            "ddef93772692e535d1a53903db24367355cc2cc78de93b3be5a8ffcc6985dd066d4346421d17bf5117a2a1ff0fcb2a759f58a539dfbe857a40bce4cf49ec600d",
            "b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c",
        ),
        (
            &[0x5a; 17],
            "cc0b2a350101881d8a4cba4c80241d74fb7dcbfde4a61fde2f91443c2bf9ef0c",
            "60a59a57208d48aca71e9e850d22674b611f752bed48b36f7a91b372bd7ad468",
            "401a0da6264f8cf45bb2f5264bc31e109155600babb3cd4e5af7d181a2c9dc0a67154fabf031fd936051dec80b0b6ae29c9503493dde7393b722eafdf5a50b02",
            "8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6",
        ),
    ];
    for (input, blinded, evaluated, proof, output) in cases {
        let b = hash_to_group(input) * blind;
        assert_eq!(hex::encode(encode_point(&b)), blinded);
        let e = b * sk;
        assert_eq!(hex::encode(encode_point(&e)), evaluated);
        let p = dleq_prove(&sk, &pk, &b, &e, &nonce);
        assert_eq!(hex::encode([p.c, p.s].concat()), proof);
        dleq_verify(&pk, &encode_point(&b), &encode_point(&e), &p).unwrap();
        assert_eq!(hex::encode(finalize(input, &blind, &e)), output);
    }
}

fn session(epoch: u64) -> Session {
    Session { network_id: "test".into(), generation: 1, sharing_epoch: epoch, n: 7, t: 4 }
}

fn evaluate(set: &EvaluatorSet, keys: &[KeyShare], who: &[usize], x: &[u8]) -> [u8; 64] {
    let b = Blinding::new(x.to_vec());
    let parts: Vec<_> = who.iter().map(|&i| keys[i].evaluate(&b.blinded).unwrap()).collect();
    finalize(x, &b.r, &combine(set, &b.blinded, &parts).unwrap())
}

#[test]
fn threshold_output_is_independent_of_subset_and_survives_resharing() {
    let (set, keys) = run_local(&session(0), None).unwrap();
    let y = evaluate(&set, &keys, &[0, 1, 2, 3], b"x");
    assert_eq!(y, evaluate(&set, &keys, &[6, 2, 5, 0], b"x"));
    assert_ne!(y, evaluate(&set, &keys, &[0, 1, 2, 3], b"z"));

    let (set2, keys2) = run_local(&session(1), Some((&set, &keys))).unwrap();
    assert_eq!(set.public_key, set2.public_key);
    assert_ne!(set.share_keys, set2.share_keys);
    assert_eq!(y, evaluate(&set2, &keys2, &[3, 4, 5, 6], b"x"));

    // Old shares do not verify against the refreshed set.
    let b = Blinding::new(b"x".to_vec());
    assert!(verify_partial(&set2, &b.blinded, &keys[0].evaluate(&b.blinded).unwrap()).is_err());
}

#[test]
fn bad_partials_are_rejected() {
    let (set, keys) = run_local(&session(0), None).unwrap();
    let b = Blinding::new(b"x".to_vec());
    let good: Vec<_> = keys[..4].iter().map(|k| k.evaluate(&b.blinded).unwrap()).collect();
    assert!(combine(&set, &b.blinded, &good[..3]).is_err());
    let mut dup = good.clone();
    dup[1] = dup[0].clone();
    assert!(combine(&set, &b.blinded, &dup).is_err());
    let mut forged = good.clone();
    forged[2].element = good[1].element;
    assert!(combine(&set, &b.blinded, &forged).is_err());
    let mut unknown = good.clone();
    unknown[0].evaluator = 8;
    assert!(combine(&set, &b.blinded, &unknown).is_err());
    // The identity element must not be evaluated.
    assert!(keys[0].evaluate(&[0; 32]).is_err());
    assert!(keys[0].evaluate(&[0xff; 32]).is_err());
}

/// RFC 9497, A.1.2.3: one proof for two inputs.
#[test]
fn rfc9497_batch_vector() {
    use ordns_core::batch::{finish, verify, BatchEval};
    let pk: [u8; 32] = h("c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e");
    let set =
        EvaluatorSet { generation: 1, sharing_epoch: 0, threshold: 1, public_key: pk, share_keys: vec![pk] };
    let blinding: Vec<Blinding> = [
        (vec![0], "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706"),
        (vec![0x5a; 17], "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e"),
    ]
    .into_iter()
    .map(|(x, r)| {
        let r = decode_scalar(&h(r)).unwrap();
        let blinded = encode_point(&(hash_to_group(&x) * r));
        Blinding { x, r, blinded }
    })
    .collect();
    let points: Vec<_> = blinding.iter().map(|b| b.blinded).collect();
    assert_eq!(points[0], h("863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945"));
    assert_eq!(points[1], h("90a0145ea9da29254c3a56be4fe185465ebb3bf2a1801f7124bbbadac751e654"));
    let e = BatchEval {
        evaluator: 1,
        generation: 1,
        sharing_epoch: 0,
        elements: vec![
            h("aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e"),
            h("cc5ac221950a49ceaa73c8db41b82c20372a4c8d63e5dded2db920b7eee36a2a"),
        ],
        proof: Dleq {
            c: h("cc203910175d786927eeb44ea847328047892ddf8590e723c37205cb74600b0a"),
            s: h("5ab5337c8eb4ceae0494c2cf89529dcf94572ed267473d567aeed6ab873dee08"),
        },
    };
    let out = finish(&set, &blinding, &[verify(&set, &points, &e).unwrap()]).unwrap();
    let want = [
        "b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c",
        "8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6",
    ];
    assert_eq!(out.iter().map(hex::encode).collect::<Vec<_>>(), want);
}

/// Batches agree with single evaluations, and one bad element, evaluator or
/// order spoils the whole answer.
#[test]
fn batched_evaluation() {
    use ordns_core::batch::{evaluate, finish, verify};
    let (set, keys) = run_local(&session(0), None).unwrap();
    let blind = |n: usize| (0..n).map(|i| Blinding::new(vec![i as u8])).collect::<Vec<_>>();
    let points = |b: &[Blinding]| b.iter().map(|b| b.blinded).collect::<Vec<_>>();
    for n in [1, 2, 64] {
        let b = blind(n);
        let p = points(&b);
        let run = |who: &[usize]| -> Vec<_> {
            who.iter().map(|&i| verify(&set, &p, &evaluate(&keys[i], &p).unwrap()).unwrap()).collect()
        };
        let out = finish(&set, &b, &run(&[6, 1, 4, 2])).unwrap();
        for (i, b) in b.iter().enumerate() {
            let parts: Vec<_> = keys[..4].iter().map(|k| k.evaluate(&b.blinded).unwrap()).collect();
            let e = combine(&set, &b.blinded, &parts).unwrap();
            assert_eq!(out[i], finalize(&b.x, &b.r, &e));
        }
        assert!(finish(&set, &b, &run(&[6, 1, 4])).is_err());
        assert!(finish(&set, &b, &run(&[6, 1, 4, 1])).is_err());
    }
    // One is the RFC's single evaluation, in both directions.
    let one = Blinding::new(b"x".to_vec());
    let p = evaluate(&keys[2], &[one.blinded]).unwrap().single().unwrap();
    verify_partial(&set, &one.blinded, &p).unwrap();

    let p = points(&blind(3));
    let good = evaluate(&keys[0], &p).unwrap();
    let bad = |f: &dyn Fn(&mut ordns_core::batch::BatchEval)| {
        let mut e = good.clone();
        f(&mut e);
        assert!(verify(&set, &p, &e).is_err());
    };
    bad(&|e| e.elements.swap(0, 1));
    bad(&|e| e.elements[2] = one.blinded);
    bad(&|e| e.evaluator = 2);
    bad(&|e| e.generation += 1);
    bad(&|e| e.elements.truncate(2));
    bad(&|e| e.proof.s[0] ^= 1);
    assert!(evaluate(&keys[0], &[]).is_err());
    assert!(evaluate(&keys[0], &points(&blind(65))).is_err());
}

/// The batched check used in the proof must be exactly as strict as the
/// one-by-one verification of RFC 9497.
#[test]
fn batched_trace_verification() {
    use curve25519_dalek::scalar::Scalar;
    let (set, keys) = run_local(&session(0), None).unwrap();
    let b = Blinding::new(b"x".to_vec());
    let parts: Vec<_> = [6, 1, 4, 2].iter().map(|&i: &usize| keys[i].evaluate(&b.blinded).unwrap()).collect();
    let t = trace(&set, &b.r, &b.blinded, &parts).unwrap();
    let ok = |x: &[u8], r: &Scalar, bl: &[u8; 32], p: &[PartialEval], t: &Trace| {
        verify_trace(&set, x, r, bl, p, t).is_ok()
    };
    assert!(ok(b"x", &b.r, &b.blinded, &parts, &t));
    let e = combine(&set, &b.blinded, &parts).unwrap();
    assert_eq!(finalize(b"x", &b.r, &e), finalize_unblinded(b"x", &t.unblinded));

    let other = Blinding::new(b"x".to_vec());
    assert!(!ok(b"z", &b.r, &b.blinded, &parts, &t));
    assert!(!ok(b"x", &other.r, &b.blinded, &parts, &t));
    assert!(!ok(b"x", &Scalar::ZERO, &b.blinded, &parts, &t));
    assert!(!ok(b"x", &b.r, &other.blinded, &parts, &t));
    assert!(!ok(b"x", &b.r, &b.blinded, &parts[..3], &t));
    // Every claimed point, swapped for another valid group element.
    for i in 0..parts.len() {
        for f in 0..4 {
            let mut bad = t.clone();
            let d = &mut bad.dleq[i];
            *[&mut d.m, &mut d.z, &mut d.t2, &mut d.t3][f] = other.blinded;
            assert!(!ok(b"x", &b.r, &b.blinded, &parts, &bad));
        }
        let mut p = parts.clone();
        p[i].element = other.blinded;
        assert!(!ok(b"x", &b.r, &b.blinded, &p, &t));
        let mut p = parts.clone();
        p[i].evaluator = parts[(i + 1) % 4].evaluator;
        assert!(!ok(b"x", &b.r, &b.blinded, &p, &t));
        // A share computed with a wrong key, with a self-consistent proof and trace.
        let forger = KeyShare { index: parts[i].evaluator, secret: Scalar::from(5u64), ..keys[0].clone() };
        let mut p = parts.clone();
        p[i] = forger.evaluate(&b.blinded).unwrap();
        let mut fake = set.clone();
        fake.share_keys[forger.index as usize - 1] = forger.public();
        let forged = trace(&fake, &b.r, &b.blinded, &p).unwrap();
        assert!(verify_trace(&fake, b"x", &b.r, &b.blinded, &p, &forged).is_ok());
        assert!(!ok(b"x", &b.r, &b.blinded, &p, &forged));
    }
    let mut bad = t.clone();
    bad.unblinded = other.blinded;
    assert!(!ok(b"x", &b.r, &b.blinded, &parts, &bad));
}

#[test]
fn dkg_identifies_misbehaving_dealers() {
    let s = session(0);
    let (d, shares) = s.deal(1, false);
    s.verify_dealing(&d, false).unwrap();
    s.verify_share(&d, 3, &shares[2]).unwrap();
    assert!(s.verify_share(&d, 4, &shares[2]).is_err());
    // Rogue key: claiming someone else's constant term without knowing it.
    let (mut rogue, _) = s.deal(2, false);
    rogue.commitments[0] = d.commitments[0];
    assert!(s.verify_dealing(&rogue, false).is_err());
    let mut replay = d.clone();
    replay.dealer = 2;
    assert!(s.verify_dealing(&replay, false).is_err());
    // A resharing contribution must not shift the key.
    assert!(s.verify_dealing(&d, true).is_err());
    let mut set = run_local(&s, None).unwrap().0;
    set.share_keys.swap(0, 1);
    assert!(set.validate().is_err());
}

#[test]
fn cbor_is_strict() {
    assert_eq!(23u64.to_cbor(), [0x17]);
    assert_eq!(256u64.to_cbor(), [0x19, 1, 0]);
    for bad in ["1817", "190017", "1a0000ffff", "1b00000000ffffffff", "00ff", "1f", "", "20", "c000"] {
        assert!(u64::from_cbor(&hex::decode(bad).unwrap()).is_err(), "{bad}");
    }
    assert!(Bytes::from_cbor(&hex::decode("5f4101ff").unwrap()).is_err()); // indefinite
    assert!(Bytes::from_cbor(&hex::decode("5bffffffffffffffff").unwrap()).is_err()); // huge
    assert!(Vec::<u64>::from_cbor(&hex::decode("9bffffffffffffffff").unwrap()).is_err());
    assert!(String::from_cbor(&hex::decode("61ff").unwrap()).is_err());
    assert!(Dleq::from_cbor(&[(vec![0u64; 3]).to_cbor()].concat()).is_err()); // arity
    assert_eq!(<(u64, bool)>::from_cbor(&(7u64, true).to_cbor()).unwrap(), (7, true));
}

#[test]
fn canonical_names() {
    let n = |s: &str| Name::parse(s).unwrap();
    assert_eq!(n("API.Empresa.Example."), n("api.empresa.example"));
    assert_eq!(n("a.b").wire(), b"\x01a\x01b\x00");
    assert!(n("ação").to_string().starts_with("xn--"));
    // IDNA2008 keeps sharp s distinct from "ss".
    assert_ne!(n("straße.example"), n("strasse.example"));
    assert_eq!(n("api.empresa.example").to_string(), "api.empresa.example");
    let long = "a".repeat(64);
    for bad in ["", "a..b", ".a", "a..", "-a.b", "a-.b", "a b", "a\\2b", "a\\256", &long] {
        assert!(Name::parse(bad).is_err(), "{bad:?}");
    }
    assert!(Name::parse(&vec!["a".repeat(63); 4].join(".")).is_err()); // 257 octets
    for bad in [&b""[..], b"\x01a", b"\x01A\x00", b"\x00\x00", b"\x02a\x00", b"\x01a\x00\x00", b"\x40"] {
        assert!(Name::from_wire(bad).is_err(), "{bad:?}");
    }
    // Beyond host names: services, wildcards and arbitrary octets.
    for (s, host) in [("_dmarc.x", false), ("*.x", false), ("a.x", true), ("a\\.b\\000.x", false)] {
        assert_eq!((n(s).to_string().as_str(), n(s).is_host()), (s, host));
    }
    assert_eq!(n("a\\.b.x").labels().collect::<Vec<_>>(), [&b"a.b"[..], b"x"]);
    assert_eq!(n("a.b.x").parent(), Some(n("b.x")));
    assert_eq!(n("a.b.x").rebase(&n("b.x"), &n("y")).unwrap(), n("a.y"));
    // Scope works on whole labels.
    let apex = n("empresa.example");
    assert!(n("empresa.example").is_within(&apex));
    assert!(n("a.b.empresa.example").is_within(&apex));
    assert!(!n("outraempresa.example").is_within(&apex));
    assert!(!n("example").is_within(&apex));
    assert!(!n("empresa.example.evil").is_within(&apex));
    assert!(n("x").is_within(&Name::root()));
    // A label's bytes that look like the apex's wire form must not match.
    assert!(!Name::from_wire(b"\x04a1bc\x00").unwrap().is_within(&n("1bc")));
}

#[test]
fn sparse_merkle_map_matches_a_naive_model() {
    use std::collections::BTreeMap;
    /// Direct evaluation of equations 17-19.
    fn naive(m: &[(&Hash, &Hash)], depth: usize, empties: &[Hash]) -> Hash {
        if m.is_empty() {
            return empties[256 - depth];
        }
        if depth == 256 {
            return RECORDS.leaf_hash(m[0].0, m[0].1);
        }
        let k = m.partition_point(|(k, _)| k[depth / 8] >> (7 - depth % 8) & 1 == 0);
        let (l, r) = (naive(&m[..k], depth + 1, empties), naive(&m[k..], depth + 1, empties));
        sha256(&labelled("ORNS/node/v1", &l, &r))
    }
    fn labelled(s: &str, l: &Hash, r: &Hash) -> Vec<u8> {
        ordns_core::labelled!(s, l, r)
    }
    let empties = RECORDS.empties();
    let (mut t, mut model) = (Smt::new(&RECORDS), BTreeMap::new());
    let key = |i: u64| {
        let mut k = sha256(&(i % 20).to_be_bytes());
        if i.is_multiple_of(3) {
            k = [0; 32]; // force long common prefixes
            k[31] = i as u8;
        }
        k
    };
    for i in 0..120u64 {
        let k = key(sha256(&i.to_le_bytes())[0] as u64 % 40);
        if i % 3 == 2 {
            assert_eq!(t.remove(&k), model.remove(&k).is_some());
        } else {
            let v = sha256(&i.to_le_bytes());
            t.insert(k, v, i);
            model.insert(k, v);
        }
        assert_eq!(t.root(), naive(&model.iter().collect::<Vec<_>>(), 0, &empties));
        assert_eq!(t.len(), model.len());
        for p in 0..40 {
            let k = key(p);
            let proof = t.prove(&k);
            proof.verify(&RECORDS, &t.root(), &k, model.get(&k)).unwrap();
            // The opposite claim must fail, as must a claim in another map.
            let lie = if model.contains_key(&k) { None } else { Some([1; 32]) };
            assert!(proof.verify(&RECORDS, &t.root(), &k, lie.as_ref()).is_err());
            assert!(proof.verify(&SPENT, &t.root(), &k, model.get(&k)).is_err());
        }
    }
    assert!(t.iter().map(|(k, _, _)| k).eq(model.keys()));
}

#[test]
fn log_consistency() {
    let (mut log, mut f, mut roots) = (Log::default(), Frontier::default(), vec![]);
    for i in 0..40u64 {
        let d = sha256(&i.to_le_bytes());
        log.append(d);
        f.append(&d);
        roots.push(f.root());
    }
    for n in 1..=40u64 {
        for m in 1..=n {
            let p = log.consistency(m, n).unwrap();
            let (a, b) = (&roots[m as usize - 1], &roots[n as usize - 1]);
            verify_consistency(m, a, n, b, &p).unwrap();
            assert!(verify_consistency(m, &[9; 32], n, b, &p).is_err());
            assert!(verify_consistency(m, a, n, &[9; 32], &p).is_err());
            let mut long = p.clone();
            long.push([0; 32]);
            assert!(verify_consistency(m, a, n, b, &long).is_err());
        }
    }
}
