//! Interoperability vectors: every derivation and encoding another
//! implementation has to reproduce, bit by bit, from fixed secrets.
//!
//! `UPDATE_VECTORS=1 cargo test -p ordns-core --test vectors` rewrites the
//! file. Doing so on purpose means changing the protocol.
use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signer, SigningKey};
use ordns_core::cbor::{Bytes, Cbor};
use ordns_core::hash::{sha256, Hash, ZERO};
use ordns_core::log::Log;
use ordns_core::name::Name;
use ordns_core::record::open;
use ordns_core::smt::{bucket, root_of_cut, value_digest, Smt, RECORDS, REVOKED, SPENT};
use ordns_core::tvoprf::*;
use ordns_core::types::*;
use serde_json::{json, Value};

const NET: &str = "ordns-vectors";

fn hx(b: impl AsRef<[u8]>) -> String {
    hex::encode(b)
}

fn vectors() -> Value {
    let names = [
        "example",
        "_dmarc.example",
        "*.example",
        "API.Empresa.Example.",
        "bücher.example",
        "xn--bcher-kva.example",
    ];
    let names: Vec<_> = names
        .iter()
        .map(|n| {
            let c = Name::parse(n).unwrap();
            json!({"input": n, "canonical": c.to_string(), "wire": hx(c.wire())})
        })
        .collect();
    let rejected = ["", "a..example", "-a.example", "a b.example", "a..b"];
    for r in rejected {
        assert!(Name::parse(r).is_err(), "{r}");
    }

    // tVOPRF: k(z) = 3 + 5z over 2 of 3 evaluators.
    let secret = |i: u64| Scalar::from(3 + 5 * i);
    let public = encode_point(&(curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT * secret(0)));
    let keys: Vec<KeyShare> = (1..=3)
        .map(|index| KeyShare { index, generation: 1, sharing_epoch: 0, secret: secret(index) })
        .collect();
    let set = EvaluatorSet {
        generation: 1,
        sharing_epoch: 0,
        threshold: 2,
        public_key: public,
        share_keys: keys.iter().map(|k| k.public()).collect(),
    };
    set.validate().unwrap();
    let name = Name::parse("api.empresa.example").unwrap();
    let x = prf_input(NET, 1, &name);
    let (r, nonce) = (Scalar::from(7u64), Scalar::from(11u64));
    let blinded = hash_to_group(&x) * r;
    let partials: Vec<PartialEval> = [0usize, 2]
        .iter()
        .map(|&i| {
            let e = blinded * keys[i].secret;
            PartialEval {
                evaluator: keys[i].index,
                generation: 1,
                sharing_epoch: 0,
                element: encode_point(&e),
                proof: dleq_prove(&keys[i].secret, &keys[i].public(), &blinded, &e, &nonce),
            }
        })
        .collect();
    let y = finalize(&x, &r, &combine(&set, &encode_point(&blinded), &partials).unwrap());
    // The threshold evaluation is the one of the undivided key.
    assert_eq!(y, finalize(&x, &Scalar::ONE, &(hash_to_group(&x) * secret(0))));
    let m = derive_material(&y, NET, 1);

    // Credential.
    let (issuer, zone) = (SigningKey::from_bytes(&[1; 32]), SigningKey::from_bytes(&[2; 32]));
    let (quota_secret, salt) = ([3u8; 32], [4u8; 32]);
    let ipk = issuer.verifying_key().to_bytes();
    let grant = Grant {
        version: VERSION,
        network_id: NET.into(),
        issuer_id: issuer_id(&ipk),
        zone_apex: Name::parse("empresa.example").unwrap(),
        zone_public_key: zone.verifying_key().to_bytes(),
        quota_commitment: quota_commitment(&quota_secret),
        revocation_salt: salt,
        revocation_id: revocation_id(&ipk, &salt),
        not_before: 1_800_000_000,
        not_after: 1_810_000_000,
        operation_quota: 100,
        delegation_policy: 0,
    };
    let grant_signature = issuer.sign(&grant.signing_bytes()).to_bytes();
    grant.verify(NET, &ipk, &grant_signature).unwrap();
    let spent = nullifier(&quota_secret, NET, 20_833, 0);

    // Record and envelope, sealed here independently of `record::seal`.
    let mut record = Record {
        network_id: NET.into(),
        generation: 1,
        canonical_name: name.clone(),
        serial: 1,
        previous_hash: ZERO,
        expires_at: 1_800_400_000,
        credential: grant.clone(),
        grant_signature,
        rrsets: vec![
            RRset { rtype: RrType::A, ttl: 300, values: vec![RData::a([192, 0, 2, 10])] },
            RRset { rtype: RrType::TXT, ttl: 60, values: vec![RData::txt(b"ordns")] },
        ],
        tombstone: false,
        delegation_chain: vec![],
        content_signature: [0; 64],
    };
    record.sign(&zone);
    record.validate().unwrap();
    let mut plain = (record.to_cbor().len() as u32).to_be_bytes().to_vec();
    plain.extend(record.to_cbor());
    plain.resize(1024, 0);
    let mut env = Envelope {
        version: VERSION,
        suite_id: SUITE_ID,
        network_id: NET.into(),
        generation: 1,
        index: m.index,
        serial: 1,
        previous_hash: ZERO,
        expires_bucket: 1_800_403_200,
        nonce: [5; 12],
        ciphertext: Bytes::default(),
        quota_epoch: 20_833,
        nullifier: spent,
        anchor_height: 0,
        proof_hash: sha256(b"proof"),
    };
    let key = version_key(&m, 1, &ZERO);
    env.ciphertext.0 = Aes256GcmSiv::new((&key).into())
        .encrypt(Nonce::from_slice(&env.nonce), Payload { msg: &plain, aad: &env.aad() })
        .unwrap();
    assert_eq!(open(&env, &m).unwrap().to_cbor(), record.to_cbor());

    // Authenticated maps and the log.
    let k = |i: u8| sha256(&[i]);
    let map = |dom, n: u8| {
        let mut t: Smt<()> = Smt::new(dom);
        (0..n).for_each(|i| t.insert(k(i), sha256(&k(i)), ()));
        t
    };
    let t = map(&RECORDS, 5);
    let (present, absent) = (t.prove(&k(2)), t.prove(&k(9)));
    present.verify(&RECORDS, &t.root(), &k(2), Some(&sha256(&k(2)))).unwrap();
    absent.verify(&RECORDS, &t.root(), &k(9), None).unwrap();
    assert_eq!(root_of_cut(&RECORDS, &t.cut(4)), Some(t.root()));
    let mut log = Log::default();
    let logs: Vec<Hash> = (0..5)
        .map(|i| {
            log.append(k(i));
            let mut f = ordns_core::log::Frontier::default();
            (0..=i).for_each(|j| f.append(&k(j)));
            f.root()
        })
        .collect();
    let path = log.consistency(3, 5).unwrap();
    ordns_core::log::verify_consistency(3, &logs[2], 5, &logs[4], &path).unwrap();

    json!({
        "description": "ORDNS v0.1 test vectors; octet strings in hexadecimal, scalars as integers",
        "network_id": NET,
        "suite_id": SUITE_ID,
        "names": {"accepted": names, "rejected": rejected},
        "tvoprf": {
            "key_polynomial": "3 + 5z",
            "evaluator_set": hx(set.to_cbor()),
            "name": name.to_string(),
            "input": hx(&x),
            "input_point": hx(encode_point(&hash_to_group(&x))),
            "blind": 7,
            "blinded": hx(encode_point(&blinded)),
            "dleq_nonce": 11,
            "partials": partials.iter().map(|p| hx(p.to_cbor())).collect::<Vec<_>>(),
            "output": hx(y),
            "index": hx(m.index),
            "read_key": hx(m.read_key),
        },
        "credential": {
            "issuer_seed": hx([1u8; 32]),
            "zone_seed": hx([2u8; 32]),
            "quota_secret": hx(quota_secret),
            "grant": hx(grant.to_cbor()),
            "signing_bytes": hx(grant.signing_bytes()),
            "signature": hx(grant_signature),
            "nullifier": {"epoch": 20_833, "unit": 0, "value": hx(spent)},
        },
        "object": {
            "record": hx(record.to_cbor()),
            "version_key": hx(key),
            "aad": hx(env.aad()),
            "envelope": hx(env.to_cbor()),
            "envelope_digest": hx(env.digest()),
        },
        "maps": {
            "keys": "SHA-256 of the octet i; value digests are the SHA-256 of the key",
            "empty_roots": {
                "records": hx(map(&RECORDS, 0).root()),
                "spent": hx(map(&SPENT, 0).root()),
                "revoked": hx(map(&REVOKED, 0).root()),
            },
            "records_roots": (1..=5).map(|n| hx(map(&RECORDS, n).root())).collect::<Vec<_>>(),
            "inclusion_of_2_in_5": hx(present.to_cbor()),
            "absence_of_9_in_5": hx(absent.to_cbor()),
            "private_reads": {
                "cut_at_depth_4_of_5": t.cut(4).iter().map(hx).collect::<Vec<_>>(),
                "buckets_at_depth_4": (0..5).map(|i| bucket(&k(i), 4)).collect::<Vec<_>>(),
            },
            "value_digest_of_7": hx(value_digest(&7u64)),
        },
        "log": {
            "roots": logs.iter().map(hx).collect::<Vec<_>>(),
            "consistency_3_5": path.iter().map(hx).collect::<Vec<_>>(),
        },
    })
}

#[test]
fn published_vectors_hold() {
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/ordns-v0.1.json");
    let v = vectors();
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        std::fs::write(file, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    }
    let published: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    assert_eq!(v, published);
}
