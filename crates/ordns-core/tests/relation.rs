//! Native checks of the authorization relation against the adversarial
//! scenarios of Table 7.
use ed25519_dalek::{Signer, SigningKey};
use ordns_core::cbor::Cbor;
use ordns_core::dkg::{run_local, Session};
use ordns_core::hash::ZERO;
use ordns_core::manifest::*;
use ordns_core::name::Name;
use ordns_core::publish::*;
use ordns_core::record::open;
use ordns_core::relation::*;
use ordns_core::smt::{value_digest, Smt, REVOKED};
use ordns_core::tvoprf::*;
use ordns_core::types::*;

const NOW: u64 = 1_800_000_000;

struct World {
    m: Manifest,
    keys: Vec<KeyShare>,
    ar: SigningKey,
    revoked: Smt<u64>,
}

fn key(b: u8) -> SigningKey {
    SigningKey::from_bytes(&[b; 32])
}
fn name(s: &str) -> Name {
    Name::parse(s).unwrap()
}

impl World {
    fn new() -> Self {
        let s = Session { network_id: "t".into(), generation: 1, sharing_epoch: 0, n: 7, t: 4 };
        let (evaluators, keys) = run_local(&s, None).unwrap();
        let ar = key(1);
        let m = Manifest {
            version: VERSION,
            network_id: "t".into(),
            sequence: 0,
            previous_manifest: ZERO,
            suite_id: SUITE_ID,
            circuit_version: CIRCUIT_VERSION,
            proof_system: "none".into(),
            circuit_id: ZERO,
            evaluators,
            previous_generation: None,
            validators: vec![key(9).verifying_key().to_bytes()],
            issuers: vec![IssuerEntry {
                public_key: ar.verifying_key().to_bytes(),
                scope: name("example"),
                policy_version: 1,
                not_before: 0,
                not_after: u64::MAX,
                succeeds: vec![],
            }],
            governance_keys: vec![key(8).verifying_key().to_bytes()],
            governance_threshold: 1,
            migrated_scopes: vec![],
            top_level: vec![],
            params: Params::default(),
        };
        m.validate().unwrap();
        World { m, keys, ar, revoked: Smt::new(&REVOKED) }
    }
    fn credential(&self, apex: &str, zone: u8) -> ZoneCredential {
        let (zone_key, quota_secret) = (key(zone), [zone; 32]);
        let req = GrantRequest {
            zone_apex: name(apex),
            zone_public_key: zone_key.verifying_key().to_bytes(),
            quota_commitment: quota_commitment(&quota_secret),
        };
        let (grant, grant_signature) = issue_grant(&self.ar, "t", req, NOW - DAY, NOW + 90 * DAY, 10);
        ZoneCredential { zone_key, quota_secret, grant, grant_signature }
    }
    fn transcript(&self, n: &str) -> Transcript {
        let blinding = Blinding::new(prf_input("t", 1, &name(n)));
        let partials = self.keys[2..6].iter().map(|k| k.evaluate(&blinding.blinded).unwrap()).collect();
        Transcript { blinding, evaluators: self.m.evaluators.clone(), partials }
    }
    fn position(&self, cred: &ZoneCredential) -> Position {
        let mut anchor = genesis_checkpoint(&self.m).body;
        anchor.height = 5;
        anchor.commit_time = NOW;
        anchor.revocation_root = self.revoked.root();
        Position {
            serial: 1,
            previous_hash: ZERO,
            anchor,
            revocation_path: self.revoked.prove(&cred.grant.revocation_id),
        }
    }
    fn change(&self, n: &str) -> Change {
        Change {
            name: name(n),
            rrsets: vec![RRset { rtype: RrType::A, ttl: 300, values: vec![RData::a([192, 0, 2, 10])] }],
            expires_at: NOW + 5 * DAY,
            quota_epoch: NOW / DAY,
            quota_index: 3,
            min_class: 0,
        }
    }
    fn put(&self, cred: &ZoneCredential, n: &str) -> ordns_core::Result<(Envelope, Statement, Witness)> {
        prepare_put(&self.m, cred, &self.transcript(n), &self.position(cred), self.change(n))
    }
}

fn split(s: &Statement, w: &Witness) -> (PublishStatement, PublishWitness) {
    match (s, w) {
        (Statement::Publish(s), Witness::Publish(w)) => (s.clone(), w.clone()),
        _ => unreachable!(),
    }
}
fn chk(u: PublishStatement, w: PublishWitness) -> ordns_core::Result<()> {
    check(&Statement::Publish(u), &Witness::Publish(w))
}

#[test]
fn honest_publication_roundtrips() {
    let w = World::new();
    let c = w.credential("empresa.example", 20);
    let (env, s, wit) = w.put(&c, "api.empresa.example").unwrap();
    assert_eq!(run(&encode_input(&s, &wit)).unwrap(), s.to_cbor());
    assert_eq!(Envelope::from_cbor(&env.to_cbor()).unwrap(), env);
    assert_eq!(env.ciphertext.0.len(), 1024 + 16);
    let m = w.transcript("api.empresa.example").material("t").unwrap();
    let r = open(&env, &m).unwrap();
    assert_eq!(r.canonical_name, name("api.empresa.example"));
    verify_sig(&r.credential.zone_public_key, &r.signing_bytes(), &r.content_signature).unwrap();
    // Neither the name nor anything identifying the zone is in the envelope.
    let raw = env.to_cbor();
    for secret in
        [&b"empresa"[..], b"example", &c.grant.zone_public_key, &c.grant.issuer_id, &c.grant.revocation_id]
    {
        assert!(!raw.windows(secret.len()).any(|x| x == secret));
    }
    // Wrong read key, or any bit flipped in ciphertext or AAD: rejected.
    assert!(open(&env, &w.transcript("mail.empresa.example").material("t").unwrap()).is_err());
    let mut bad = env.clone();
    bad.ciphertext.0[7] ^= 1;
    assert!(open(&bad, &m).is_err());
    let mut bad = env.clone();
    bad.quota_epoch += 1;
    assert!(open(&bad, &m).is_err());
}

#[test]
fn valid_grant_cannot_write_foreign_names() {
    let w = World::new();
    let mallory = w.credential("mallory.example", 30);
    // Directly.
    assert!(w.put(&mallory, "api.empresa.example").is_err());
    // Claiming an own name while targeting the victim's index.
    let (_, s, wit) = w.put(&mallory, "x.mallory.example").unwrap();
    let (mut u, mut wi) = split(&s, &wit);
    u.header.index = w.transcript("api.empresa.example").material("t").unwrap().index;
    wi.authorization = mallory.zone_key.sign(&u.header.authorization_bytes()).to_bytes();
    assert!(chk(u.clone(), wi.clone()).unwrap_err().to_string().contains("index"));
    // Same, with the victim's genuine evaluation transcript.
    let t = w.transcript("api.empresa.example");
    (wi.blind, wi.blinded, wi.partials) = (t.blinding.r.to_bytes(), t.blinding.blinded, t.partials.clone());
    wi.trace = trace(&t.evaluators, &t.blinding.r, &t.blinding.blinded, &t.partials).unwrap();
    assert!(chk(u, wi).unwrap_err().to_string().contains("transcript"));
}

#[test]
fn first_write_requires_a_grant() {
    // The attacker can evaluate the name (reading is public), but signs its own grant.
    let w = World::new();
    let mut c = w.credential("empresa.example", 40);
    let rogue = key(66);
    let req = GrantRequest {
        zone_apex: name("empresa.example"),
        zone_public_key: c.zone_key.verifying_key().to_bytes(),
        quota_commitment: quota_commitment(&c.quota_secret),
    };
    let real_issuer = c.grant.issuer_id;
    (c.grant, c.grant_signature) = issue_grant(&rogue, "t", req, 0, u64::MAX, 10);
    assert!(w.put(&c, "api.empresa.example").is_err());
    c.grant.issuer_id = real_issuer;
    assert!(w.put(&c, "api.empresa.example").is_err());
}

#[test]
fn every_public_field_is_bound() {
    let w = World::new();
    let c = w.credential("empresa.example", 20);
    let (_, s, wit) = w.put(&c, "api.empresa.example").unwrap();
    let (u, wi) = split(&s, &wit);
    #[allow(clippy::type_complexity)]
    let muts: Vec<Box<dyn Fn(&mut PublishStatement)>> = vec![
        Box::new(|u| u.circuit_version += 1),
        Box::new(|u| u.header.version += 1),
        Box::new(|u| u.header.suite_id += 1),
        Box::new(|u| u.header.network_id.push('x')),
        Box::new(|u| u.header.generation += 1),
        Box::new(|u| u.header.index[0] ^= 1),
        Box::new(|u| u.header.serial += 1),
        Box::new(|u| u.header.previous_hash[0] ^= 1),
        Box::new(|u| u.header.expires_bucket -= 3600),
        Box::new(|u| u.header.nonce[0] ^= 1),
        Box::new(|u| u.header.ciphertext_hash[0] ^= 1),
        Box::new(|u| u.header.quota_epoch += 1),
        Box::new(|u| u.header.nullifier[0] ^= 1),
        Box::new(|u| u.header.anchor_height += 1),
        Box::new(|u| u.evaluators[0] ^= 1),
        Box::new(|u| u.issuer_root[0] ^= 1),
        Box::new(|u| u.revocation_root[0] ^= 1),
        Box::new(|u| u.anchor_time += 91 * DAY),
        Box::new(|u| u.max_lease = DAY),
    ];
    for (i, f) in muts.iter().enumerate() {
        let mut v = u.clone();
        f(&mut v);
        assert!(chk(v, wi.clone()).is_err(), "mutation {i} accepted");
    }
}

#[test]
fn quota_and_time_limits() {
    let w = World::new();
    let c = w.credential("empresa.example", 20);
    let (_, s, wit) = w.put(&c, "empresa.example").unwrap();
    let (u, wi) = split(&s, &wit);
    // Index beyond Q, with a correctly derived nullifier and signature.
    let (mut u2, mut w2) = (u.clone(), wi.clone());
    w2.quota_index = 10;
    u2.header.nullifier = nullifier(&c.quota_secret, "t", u2.header.quota_epoch, 10);
    w2.authorization = c.zone_key.sign(&u2.header.authorization_bytes()).to_bytes();
    assert!(chk(u2, w2).unwrap_err().to_string().contains("quota index"));
    // Lease beyond the maximum, and beyond the grant.
    for exp in [NOW + 8 * DAY, NOW + 100 * DAY] {
        let mut ch = w.change("empresa.example");
        ch.expires_at = exp;
        assert!(prepare_put(&w.m, &c, &w.transcript("empresa.example"), &w.position(&c), ch).is_err());
    }
}

#[test]
fn revocation() {
    let mut w = World::new();
    let c = w.credential("empresa.example", 20);
    let pk = w.ar.verifying_key().to_bytes();
    let (ev, u, wit) = prepare_revoke(&w.m, &w.ar, pk, &c.grant, c.grant_signature, NOW).unwrap();
    assert_eq!(ev.revocation_id, c.grant.revocation_id);
    assert!(run(&encode_input(&u, &wit)).is_ok());
    // The event discloses neither authority nor apex.
    assert!(!u.to_cbor().windows(32).any(|x| x == pk));
    w.revoked.insert(ev.revocation_id, value_digest(&NOW), NOW);
    assert!(w.put(&c, "api.empresa.example").is_err());
    // An unrelated credential is unaffected.
    w.put(&w.credential("outra.example", 21), "outra.example").unwrap();

    // Another admitted authority cannot revoke it, unless it is a successor.
    let other = key(2);
    let mut entry = w.m.issuers[0].clone();
    entry.public_key = other.verifying_key().to_bytes();
    w.m.issuers.push(entry);
    assert!(prepare_revoke(&w.m, &other, pk, &c.grant, c.grant_signature, NOW).is_err());
    w.m.issuers[1].succeeds.push(pk);
    prepare_revoke(&w.m, &other, pk, &c.grant, c.grant_signature, NOW).unwrap();
    // Nor by minting a grant that reuses an observed revocation id.
    let mut forged = c.grant.clone();
    forged.issuer_id = issuer_id(&other.verifying_key().to_bytes());
    let sig = other.sign(&forged.signing_bytes()).to_bytes();
    let opk = other.verifying_key().to_bytes();
    w.m.issuers[1].succeeds.clear();
    assert!(prepare_revoke(&w.m, &other, opk, &forged, sig, NOW).is_err());
}

/// Revocations may be forgotten only because of these limits.
#[test]
fn grant_lifetime_is_bounded() {
    let w = World::new();
    let c = w.credential("empresa.example", 20);
    let regrant = |from: u64, to: u64| {
        let req = GrantRequest {
            zone_apex: c.grant.zone_apex.clone(),
            zone_public_key: c.grant.zone_public_key,
            quota_commitment: c.grant.quota_commitment,
        };
        let (grant, grant_signature) = issue_grant(&w.ar, "t", req, from, to, 10);
        ZoneCredential { grant, grant_signature, zone_key: key(20), quota_secret: c.quota_secret }
    };
    let max = w.m.params.max_grant_lifetime;
    w.put(&regrant(NOW, NOW + max), "empresa.example").unwrap();
    let long = regrant(NOW, NOW + max + 1);
    assert!(w.put(&long, "empresa.example").unwrap_err().to_string().contains("lifetime"));
    // A revocation dated before the grant would be forgotten too early.
    let pk = w.ar.verifying_key().to_bytes();
    let later = regrant(NOW + 10, NOW + max);
    assert!(prepare_revoke(&w.m, &w.ar, pk, &later.grant, later.grant_signature, NOW).is_err());
    let mut next = w.m.clone();
    (next.sequence, next.previous_manifest) = (1, w.m.digest());
    next.params.max_grant_lifetime += 1;
    assert!(SignedManifest::sign(next, &[(0, &key(8))]).verify_successor(&w.m).is_err());
}

#[test]
fn padding_hides_length_within_a_class() {
    let w = World::new();
    let c = w.credential("empresa.example", 20);
    let len = |values: Vec<RData>, min_class| {
        let mut ch = w.change("empresa.example");
        ch.rrsets = vec![RRset { rtype: values[0].rtype(), ttl: 1, values }];
        ch.min_class = min_class;
        prepare_put(&w.m, &c, &w.transcript("empresa.example"), &w.position(&c), ch)
            .unwrap()
            .0
            .ciphertext
            .0
            .len()
    };
    let short = len(vec![RData::txt(b"a")], 0);
    assert_eq!(short, len(vec![RData::txt(&[b'a'; 200])], 0));
    assert_eq!(len(vec![RData::txt(&vec![b'a'; 1200])], 0), 4096 + 16);
    assert_eq!(len(vec![RData::txt(b"a")], 16384), 16384 + 16);
}

#[test]
fn governance_chain() {
    let w = World::new();
    let mut next = w.m.clone();
    next.sequence = 1;
    next.previous_manifest = w.m.digest();
    let gov = key(8);
    SignedManifest::sign(next.clone(), &[(0, &gov)]).verify_successor(&w.m).unwrap();
    assert!(SignedManifest::sign(next.clone(), &[(0, &key(7))]).verify_successor(&w.m).is_err());
    assert!(SignedManifest::sign(next.clone(), &[]).verify_successor(&w.m).is_err());
    let mut skip = next.clone();
    skip.sequence = 2;
    assert!(SignedManifest::sign(skip, &[(0, &gov)]).verify_successor(&w.m).is_err());
    // A different K under the same generation would orphan every index.
    let s = Session { network_id: "t".into(), generation: 1, sharing_epoch: 1, n: 7, t: 4 };
    next.evaluators = run_local(&s, None).unwrap().0;
    assert!(SignedManifest::sign(next, &[(0, &gov)]).verify_successor(&w.m).is_err());
}
