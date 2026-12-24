//! Consensus under a deterministic adversarial scheduler: loss, delay,
//! duplication, partitions, crashes and an equivocating validator.
use ed25519_dalek::{Signer, SigningKey};
use ordns_core::hash::{sha256, Hash};
use ordns_core::manifest::*;
use ordns_core::types::VERSION;
use ordns_node::consensus::*;
use std::collections::BTreeMap;

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

fn block(tag: u64) -> Block {
    let z = [0u8; 32];
    let body = CheckpointBody {
        version: VERSION,
        network_id: "t".into(),
        height: 1,
        parent_checkpoint_hash: z,
        commit_time: tag,
        configuration_id: z,
        generation: 1,
        record_root: sha256(&tag.to_be_bytes()),
        spent_root: z,
        revocation_root: z,
        root_zone: z,
        root_serial: 0,
        issuer_root: z,
        log_root: z,
        delta_hash: z,
    };
    Block { body, txs: vec![] }
}

struct TestApp {
    id: u64,
    made: u64,
}
impl App for TestApp {
    fn propose(&mut self) -> Block {
        self.made += 1;
        block(self.id * 1000 + self.made)
    }
    fn validate(&mut self, _: &Block, _fresh: bool) -> bool {
        true
    }
}

fn keys() -> Vec<SigningKey> {
    (1..=4u8).map(|i| SigningKey::from_bytes(&[i; 32])).collect()
}

fn manifest() -> Manifest {
    let s = ordns_core::dkg::Session { network_id: "t".into(), generation: 1, sharing_epoch: 0, n: 1, t: 1 };
    Manifest {
        version: VERSION,
        network_id: "t".into(),
        sequence: 0,
        previous_manifest: [0; 32],
        suite_id: 1,
        circuit_version: 1,
        proof_system: String::new(),
        circuit_id: [0; 32],
        evaluators: ordns_core::dkg::run_local(&s, None).unwrap().0,
        previous_generation: None,
        validators: keys().iter().map(|k| k.verifying_key().to_bytes()).collect(),
        issuers: vec![],
        governance_keys: vec![[1; 32]],
        governance_threshold: 1,
        migrated_scopes: vec![],
        params: Params::default(),
        top_level: vec![],
    }
}

#[allow(clippy::large_enum_variant)]
enum Ev {
    Msg(usize, Msg),
    Timer(usize, Step, u64),
}

struct Net {
    m: Manifest,
    cores: Vec<Option<Core>>,
    apps: Vec<TestApp>,
    queue: BTreeMap<(u64, u64), Ev>,
    now: u64,
    seq: u64,
    gossip: u64,
    rng: Rng,
    decided: Vec<Option<(Hash, QuorumCertificate)>>,
    /// Percentage of messages lost before `heal`.
    loss: u64,
    heal: u64,
    /// Before `heal`, only messages within the same side get through.
    split: Option<usize>,
    byzantine: Option<usize>,
}

impl Net {
    fn new(m: &Manifest, seed: u64) -> Self {
        Net {
            m: m.clone(),
            cores: keys()
                .into_iter()
                .enumerate()
                .map(|(i, k)| Some(Core::new(m, 1, i as u64, k, None)))
                .collect(),
            apps: (0..4).map(|id| TestApp { id, made: 0 }).collect(),
            queue: BTreeMap::new(),
            now: 0,
            seq: 0,
            gossip: 100,
            rng: Rng(seed * 0x9E37_79B9 + 1),
            decided: vec![None; 4],
            loss: 0,
            heal: 0,
            split: None,
            byzantine: None,
        }
    }
    fn push(&mut self, delay: u64, e: Ev) {
        self.seq += 1;
        self.queue.insert((self.now + delay, self.seq), e);
    }
    fn deliver(&mut self, from: usize, to: usize, m: &Msg) {
        if self.now < self.heal {
            let cut = self.split.is_some_and(|s| (from < s) != (to < s));
            if cut || self.rng.below(100) < self.loss {
                return;
            }
        }
        for _ in 0..1 + self.rng.below(2) {
            let d = 1 + self.rng.below(50);
            self.push(d, Ev::Msg(to, m.clone()));
        }
    }
    fn act(&mut self, i: usize, actions: Vec<Action>) {
        for a in actions {
            match a {
                Action::Broadcast(m) if self.byzantine == Some(i) => self.equivocate(i, &m),
                Action::Broadcast(m) => (0..4).filter(|j| *j != i).for_each(|j| self.deliver(i, j, &m)),
                Action::Timer { step, round } => self.push(200 + 50 * round, Ev::Timer(i, step, round)),
                Action::Commit(b, qc) => self.decided[i] = Some((b.id(), qc)),
            }
        }
    }
    /// Sends the real message to some peers and a conflicting one to others.
    fn equivocate(&mut self, i: usize, m: &Msg) {
        let k = &keys()[i];
        let twin = match m.clone() {
            Msg::Vote(mut v) => {
                v.block = if v.block.is_some() { None } else { Some([7; 32]) };
                v.signature =
                    k.sign(&vote_bytes("t", v.phase, v.height, v.round, v.block.as_ref())).to_bytes();
                Msg::Vote(v)
            }
            Msg::Proposal(mut p) => {
                p.block = block(77_000 + p.round);
                let b = ordns_core::labelled!(
                    "ORNS/proposal/v1",
                    &"t".to_owned(),
                    &p.height,
                    &p.round,
                    &p.block.id(),
                    &p.pol.as_ref().map(|q| q.round)
                );
                p.signature = k.sign(&b).to_bytes();
                Msg::Proposal(p)
            }
        };
        for j in (0..4).filter(|j| *j != i) {
            self.deliver(i, j, if j % 2 == 0 { m } else { &twin });
        }
    }
    fn with(&mut self, i: usize, f: impl FnOnce(&mut Core, &mut TestApp) -> Vec<Action>) {
        if let Some(mut c) = self.cores[i].take() {
            let a = f(&mut c, &mut self.apps[i]);
            self.cores[i] = Some(c);
            self.act(i, a);
        }
    }
    fn start(&mut self) {
        (0..4).for_each(|i| self.with(i, |c, a| c.start(a)));
    }
    fn crash_and_recover(&mut self, i: usize) {
        let wal = self.cores[i].take().unwrap().wal;
        self.cores[i] = Some(Core::new(&self.m, 1, i as u64, keys().remove(i), Some(wal)));
        self.with(i, |c, a| c.start(a));
    }
    fn run(&mut self, until: u64) {
        while self.now < until {
            // Periodic retransmission, as the real driver does.
            if self.queue.keys().next().is_none_or(|(t, _)| *t >= self.gossip) {
                self.now = self.gossip;
                self.gossip += 100;
                for i in 0..4 {
                    let sent = self.cores[i].as_ref().map(|c| c.wal.sent.clone()).unwrap_or_default();
                    self.act(i, sent.into_iter().map(Action::Broadcast).collect());
                }
                if self.now >= self.heal {
                    self.state_sync();
                }
                continue;
            }
            let ((t, _), ev) = self.queue.pop_first().unwrap();
            self.now = t;
            match ev {
                Ev::Msg(i, m) => self.with(i, |c, a| c.on_message(&m, a)),
                Ev::Timer(i, s, r) => self.with(i, |c, a| c.on_timeout(s, r, a)),
            }
            if (0..4).filter(|i| self.cores[*i].is_some()).all(|i| self.decided[i].is_some()) {
                break;
            }
        }
    }
    /// Laggards adopt a decision they are shown together with its quorum
    /// certificate, like the DELTA method: deciders stop voting.
    fn state_sync(&mut self) {
        let honest = |i: &usize| self.byzantine != Some(*i);
        let Some((id, qc)) = (0..4).filter(honest).find_map(|i| self.decided[i].clone()) else { return };
        let msg = vote_bytes("t", PRECOMMIT, 1, qc.round, Some(&id));
        for (i, s) in &qc.signatures {
            ordns_core::types::verify_sig(&self.m.validators[*i as usize], &msg, s).unwrap();
        }
        assert!(qc.signatures.len() >= self.m.quorum());
        for i in 0..4 {
            // Never overwrite: `agreement` must still see conflicting decisions.
            if self.cores[i].is_some() && self.decided[i].is_none() {
                self.decided[i] = Some((id, qc.clone()));
            }
        }
    }
    /// Panics on conflicting decisions; returns how many honest nodes decided.
    fn agreement(&self) -> usize {
        let honest = (0..4).filter(|i| self.byzantine != Some(*i));
        let d: Vec<_> = honest.filter_map(|i| self.decided[i].as_ref()).collect();
        assert!(d.windows(2).all(|w| w[0].0 == w[1].0), "safety violation");
        d.len()
    }
}

#[test]
fn all_decide_in_round_zero_without_faults() {
    let m = manifest();
    let mut n = Net::new(&m, 1);
    n.start();
    n.run(10_000);
    assert_eq!(n.agreement(), 4);
    let (id, qc) = n.decided[0].clone().unwrap();
    assert_eq!(qc.round, 0);
    assert!(qc.signatures.len() >= 3);
    let msg = vote_bytes("t", PRECOMMIT, 1, qc.round, Some(&id));
    for (i, s) in &qc.signatures {
        ordns_core::types::verify_sig(&m.validators[*i as usize], &msg, s).unwrap();
    }
}

#[test]
fn one_crashed_validator_is_tolerated_two_are_not() {
    let m = manifest();
    for dead in 0..4 {
        let mut n = Net::new(&m, 5);
        n.cores[dead] = None;
        n.start();
        n.run(60_000);
        assert_eq!(n.agreement(), 3);
    }
    let mut n = Net::new(&m, 5);
    n.cores[1] = None;
    n.cores[2] = None;
    n.start();
    n.run(20_000);
    assert_eq!(n.agreement(), 0, "no quorum, no finality");
}

#[test]
fn random_schedules_with_loss_crashes_and_equivocation() {
    let m = manifest();
    for seed in 1..=200u64 {
        let mut n = Net::new(&m, seed);
        n.loss = 40;
        n.heal = 3_000;
        n.byzantine = (seed % 2 == 0).then_some((seed / 2 % 4) as usize);
        n.start();
        for t in 1..=4 {
            n.run(400 * t);
            let victim = ((seed + t) % 4) as usize;
            if n.byzantine != Some(victim) && n.decided[victim].is_none() {
                n.crash_and_recover(victim);
            }
        }
        n.run(200_000);
        let honest = if n.byzantine.is_some() { 3 } else { 4 };
        assert_eq!(n.agreement(), honest, "seed {seed}: liveness after healing");
    }
}

#[test]
fn partition_halts_then_recovers() {
    let m = manifest();
    for seed in 1..=10 {
        let mut n = Net::new(&m, seed);
        n.split = Some(2);
        n.heal = 5_000;
        n.start();
        n.run(4_900);
        assert_eq!(n.agreement(), 0);
        n.run(200_000);
        assert_eq!(n.agreement(), 4);
    }
}
