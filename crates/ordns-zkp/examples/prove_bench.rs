//! Measures the real proof: `cargo run --release -p ordns-zkp --features prove
//! --example prove_bench [-- --cycles-only | publish | revoke]`. Also checks that the proof is bound
//! to its statement.
use ed25519_dalek::SigningKey;
use ordns_core::dkg::{run_local, Session};
use ordns_core::hash::ZERO;
use ordns_core::manifest::*;
use ordns_core::name::Name;
use ordns_core::publish::*;
use ordns_core::relation::{Statement, CIRCUIT_VERSION};
use ordns_core::smt::{Smt, REVOKED};
use ordns_core::tvoprf::Blinding;
use ordns_core::types::*;
use ordns_zkp::{guest_cycles, ProofSystem, Risc0};
use std::time::Instant;

const NOW: u64 = 1_800_000_000;

fn main() {
    let session = Session { network_id: "bench".into(), generation: 1, sharing_epoch: 0, n: 7, t: 4 };
    let (evaluators, shares) = run_local(&session, None).unwrap();
    let ar = SigningKey::from_bytes(&[1; 32]);
    let pk = ar.verifying_key().to_bytes();
    let m = Manifest {
        version: VERSION,
        network_id: "bench".into(),
        sequence: 0,
        previous_manifest: ZERO,
        suite_id: SUITE_ID,
        circuit_version: CIRCUIT_VERSION,
        proof_system: Risc0::NAME.into(),
        circuit_id: Risc0.circuit_id(),
        evaluators: evaluators.clone(),
        previous_generation: None,
        validators: vec![pk],
        issuers: vec![IssuerEntry {
            public_key: pk,
            scope: Name::parse("example").unwrap(),
            policy_version: 1,
            not_before: 0,
            not_after: u64::MAX,
            succeeds: vec![],
        }],
        governance_keys: vec![pk],
        governance_threshold: 1,
        migrated_scopes: vec![],
        params: Params::default(),
    };
    let zone_key = SigningKey::from_bytes(&[2; 32]);
    let quota_secret = [3; 32];
    let req = GrantRequest {
        zone_apex: Name::parse("empresa.example").unwrap(),
        zone_public_key: zone_key.verifying_key().to_bytes(),
        quota_commitment: quota_commitment(&quota_secret),
    };
    let (grant, grant_signature) = issue_grant(&ar, "bench", req, NOW - DAY, NOW + 90 * DAY, 100);
    let cred = ZoneCredential { zone_key, quota_secret, grant, grant_signature };
    let name = Name::parse("api.empresa.example").unwrap();
    let blinding = Blinding::new(prf_input("bench", 1, &name));
    let partials = shares[..4].iter().map(|s| s.evaluate(&blinding.blinded).unwrap()).collect();
    let transcript = Transcript { blinding, evaluators, partials };
    let mut anchor = genesis_checkpoint(&m).body;
    (anchor.height, anchor.commit_time) = (10, NOW);
    let revocation_path = Smt::<u64>::new(&REVOKED).prove(&cred.grant.revocation_id);
    let pos = Position { serial: 1, previous_hash: ZERO, anchor, revocation_path };
    let change = Change {
        name,
        rrsets: vec![RRset { rtype: RrType::A, ttl: 300, values: vec![RData::A([192, 0, 2, 10])] }],
        expires_at: NOW + 7 * DAY,
        quota_epoch: NOW / DAY,
        quota_index: 0,
        min_class: 0,
    };
    let (_, u, w) = prepare_put(&m, &cred, &transcript, &pos, change).unwrap();
    println!("publish: {} guest cycles", guest_cycles(&u, &w).unwrap());
    let (_, ru, rw) = prepare_revoke(&m, &ar, pk, &cred.grant, cred.grant_signature, NOW).unwrap();
    println!("revoke:  {} guest cycles", guest_cycles(&ru, &rw).unwrap());
    if std::env::args().any(|a| a == "--cycles-only") {
        return;
    }
    for (what, u, w) in [("publish", &u, &w), ("revoke", &ru, &rw)] {
        if std::env::args().nth(1).is_some_and(|a| a != what) {
            continue;
        }
        let t = Instant::now();
        let proof = Risc0.prove(u, w).unwrap();
        println!("{what}: proved in {:.1?}, {} octets", t.elapsed(), proof.len());
        let t = Instant::now();
        (0..10).for_each(|_| Risc0.verify(u, &proof).unwrap());
        println!("{what}: verified in {:.1?} (mean of 10)", t.elapsed() / 10);

        let mut other = u.clone();
        match &mut other {
            Statement::Publish(p) => p.header.index[0] ^= 1,
            Statement::Revoke(r) => r.event.revocation_id[0] ^= 1,
        }
        assert!(Risc0.verify(&other, &proof).is_err(), "transplanted proof accepted");
        for i in [0, proof.len() / 3, proof.len() / 2, proof.len() - 1] {
            let mut bad = proof.clone();
            bad[i] ^= 1;
            assert!(Risc0.verify(u, &bad).is_err(), "corrupted proof accepted (octet {i})");
        }
    }
}
