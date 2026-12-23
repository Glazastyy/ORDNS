//! BFT agreement on one block per height, with deterministic finality.
//!
//! This is the Tendermint algorithm (Buchman, Kwon, Milosevic, 2018): two
//! voting phases, value locking, quorum `2f + 1` of `3f + 1`. The paper asks
//! for "deterministic finality, such as HotStuff"; with four validators the
//! all-to-all variant is simpler to audit and has the same guarantees.
//!
//! [`Core`] is a pure state machine for a single height. Inputs are messages
//! and expired timers, outputs are [`Action`]s. Before executing any action
//! the driver must persist [`Core::wal`] whenever it changed: a validator
//! that forgets its votes after a crash could contradict them.

use ed25519_dalek::{Signer, SigningKey};
use ordns_core::cbor::{Cbor, Reader, Writer};
use ordns_core::hash::Hash;
use ordns_core::manifest::*;
use ordns_core::types::verify_sig;
use ordns_core::{cbor_struct, labelled, Error, Result};
use std::collections::{BTreeMap, HashSet};

cbor_struct! {
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block { pub body: CheckpointBody, pub txs: Vec<Tx> }
}

impl Block {
    pub fn id(&self) -> Hash {
        self.body.digest()
    }
}

cbor_struct! {
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub height: u64,
    pub round: u64,
    pub block: Block,
    /// Prevote quorum `block` gathered in an earlier round, if any. It is
    /// carried explicitly because an equivocating validator can show that
    /// quorum to a single node, whose lock nobody else would then accept.
    pub pol: Option<QuorumCertificate>,
    pub signature: [u8; 64],
}
}

cbor_struct! {
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub phase: u64,
    pub height: u64,
    pub round: u64,
    pub block: Option<[u8; 32]>,
    pub validator: u64,
    pub signature: [u8; 64],
}
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Msg {
    Proposal(Proposal),
    Vote(Vote),
}

impl Msg {
    pub fn height(&self) -> u64 {
        match self {
            Msg::Proposal(p) => p.height,
            Msg::Vote(v) => v.height,
        }
    }
    pub fn round(&self) -> u64 {
        match self {
            Msg::Proposal(p) => p.round,
            Msg::Vote(v) => v.round,
        }
    }
}

impl Cbor for Msg {
    fn enc(&self, w: &mut Writer) {
        w.array(2);
        match self {
            Msg::Proposal(p) => {
                w.uint(0);
                p.enc(w)
            }
            Msg::Vote(v) => {
                w.uint(1);
                v.enc(w)
            }
        }
    }
    fn dec(r: &mut Reader) -> Result<Self> {
        r.array_of(2)?;
        let m = match r.uint()? {
            0 => Msg::Proposal(Proposal::dec(r)?),
            1 => Msg::Vote(Vote::dec(r)?),
            _ => return Err(Error::Malformed("consensus message".into())),
        };
        r.end();
        Ok(m)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    Propose,
    Prevote,
    Precommit,
}

cbor_struct! {
/// Everything that must survive a crash within a height.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wal {
    pub height: u64,
    pub round: u64,
    pub step: u64,
    pub locked: Option<(u64, Block)>,
    /// Most recent block known to have a prevote quorum, with the quorum.
    pub valid: Option<(QuorumCertificate, Block)>,
    /// Own signed messages of the last two rounds, re-sent until decision.
    pub sent: Vec<Msg>,
}
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Action {
    Broadcast(Msg),
    /// Call [`Core::on_timeout`] after a delay growing with `round`.
    Timer {
        step: Step,
        round: u64,
    },
    Commit(Block, QuorumCertificate),
}

pub trait App {
    /// Builds a new block for this height.
    fn propose(&mut self) -> Block;
    /// Fully validates a block. `fresh` means it is first proposed now, so
    /// its timestamp must also be recent.
    fn validate(&mut self, block: &Block, fresh: bool) -> bool;
}

/// Messages this many rounds ahead are not stored, only counted for skipping.
const ROUND_WINDOW: u64 = 32;

pub struct Core {
    network_id: String,
    validators: Vec<[u8; 32]>,
    quorum: usize,
    me: u64,
    key: SigningKey,
    pub wal: Wal,
    proposals: BTreeMap<u64, Proposal>,
    /// (phase, round) -> validator -> vote
    votes: BTreeMap<(u64, u64), BTreeMap<u64, Vote>>,
    highest_round: BTreeMap<u64, u64>,
    known_valid: HashSet<Hash>,
    fired: HashSet<(Step, u64)>,
    done: bool,
}

fn proposal_bytes(net: &str, height: u64, round: u64, id: &Hash, pol: Option<u64>) -> Vec<u8> {
    labelled!("ORNS/proposal/v1", &net.to_owned(), &height, &round, id, &pol)
}

impl Core {
    /// `me` must be the position of `key` in the manifest's validator list.
    pub fn new(m: &Manifest, height: u64, me: u64, key: SigningKey, wal: Option<Wal>) -> Self {
        let wal = wal.filter(|w| w.height == height).unwrap_or(Wal {
            height,
            round: 0,
            step: 0,
            locked: None,
            valid: None,
            sent: vec![],
        });
        Core {
            network_id: m.network_id.clone(),
            validators: m.validators.clone(),
            quorum: m.quorum(),
            me,
            key,
            wal,
            proposals: BTreeMap::new(),
            votes: BTreeMap::new(),
            highest_round: BTreeMap::new(),
            known_valid: HashSet::new(),
            fired: HashSet::new(),
            done: false,
        }
    }

    pub fn proposer(&self, round: u64) -> u64 {
        (self.wal.height + round) % self.validators.len() as u64
    }

    fn step(&self) -> Step {
        [Step::Propose, Step::Prevote, Step::Precommit][self.wal.step.min(2) as usize]
    }

    /// Begins the height, or resumes it from a recovered WAL.
    pub fn start(&mut self, app: &mut dyn App) -> Vec<Action> {
        let mut out = vec![];
        if self.wal.sent.is_empty() && self.wal.round == 0 {
            self.start_round(0, app, &mut out);
        } else {
            for m in self.wal.sent.clone() {
                self.store(&m);
                out.push(Action::Broadcast(m));
            }
            for step in [Step::Propose, Step::Prevote, Step::Precommit] {
                out.push(Action::Timer { step, round: self.wal.round });
                if step == self.step() {
                    break;
                }
            }
        }
        self.advance(app, &mut out);
        out
    }

    fn start_round(&mut self, round: u64, app: &mut dyn App, out: &mut Vec<Action>) {
        self.wal.round = round;
        self.wal.step = 0;
        // Votes of past rounds are never cast again, so forgetting them is safe.
        self.wal.sent.retain(|m| m.round() + 1 >= round);
        if self.proposer(round) == self.me {
            let (block, pol) = match &self.wal.valid {
                Some((qc, b)) => (b.clone(), Some(qc.clone())),
                None => (app.propose(), None),
            };
            let pol_round = pol.as_ref().map(|q| q.round);
            let msg = proposal_bytes(&self.network_id, self.wal.height, round, &block.id(), pol_round);
            let signature = self.key.sign(&msg).to_bytes();
            self.send(Msg::Proposal(Proposal { height: self.wal.height, round, block, pol, signature }), out);
        } else {
            out.push(Action::Timer { step: Step::Propose, round });
        }
    }

    fn send(&mut self, m: Msg, out: &mut Vec<Action>) {
        self.store(&m);
        self.wal.sent.push(m.clone());
        out.push(Action::Broadcast(m));
    }

    fn vote(&mut self, phase: u64, block: Option<Hash>, out: &mut Vec<Action>) {
        let (height, round) = (self.wal.height, self.wal.round);
        let msg = vote_bytes(&self.network_id, phase, height, round, block.as_ref());
        self.wal.step = phase;
        let signature = self.key.sign(&msg).to_bytes();
        self.send(Msg::Vote(Vote { phase, height, round, block, validator: self.me, signature }), out);
    }

    fn authentic(&self, m: &Msg) -> bool {
        let check = |who: u64, bytes: Vec<u8>, sig: &[u8; 64]| {
            self.validators.get(who as usize).is_some_and(|k| verify_sig(k, &bytes, sig).is_ok())
        };
        match m {
            Msg::Proposal(p) => {
                let id = p.block.id();
                let pol_round = p.pol.as_ref().map(|q| q.round);
                p.block.body.height == p.height
                    && check(
                        self.proposer(p.round),
                        proposal_bytes(&self.network_id, p.height, p.round, &id, pol_round),
                        &p.signature,
                    )
                    && p.pol.as_ref().is_none_or(|qc| {
                        let msg = vote_bytes(&self.network_id, PREVOTE, p.height, qc.round, Some(&id));
                        qc.round < p.round
                            && qc.signatures.len() >= self.quorum
                            && qc.signatures.windows(2).all(|w| w[0].0 < w[1].0)
                            && qc.signatures.iter().all(|(i, s)| check(*i, msg.clone(), s))
                    })
            }
            Msg::Vote(v) => {
                (v.phase == PREVOTE || v.phase == PRECOMMIT)
                    && check(
                        v.validator,
                        vote_bytes(&self.network_id, v.phase, v.height, v.round, v.block.as_ref()),
                        &v.signature,
                    )
            }
        }
    }

    /// Records an authenticated message. The first one per slot wins, so an
    /// equivocator counts at most once.
    fn store(&mut self, m: &Msg) {
        let (who, round) = match m {
            Msg::Proposal(p) => (self.proposer(p.round), p.round),
            Msg::Vote(v) => (v.validator, v.round),
        };
        let h = self.highest_round.entry(who).or_default();
        *h = round.max(*h);
        if round > self.wal.round + ROUND_WINDOW {
            return;
        }
        match m {
            Msg::Proposal(p) => {
                self.proposals.entry(round).or_insert_with(|| p.clone());
            }
            Msg::Vote(v) => {
                self.votes.entry((v.phase, round)).or_default().entry(who).or_insert_with(|| v.clone());
            }
        }
    }

    pub fn on_message(&mut self, m: &Msg, app: &mut dyn App) -> Vec<Action> {
        let mut out = vec![];
        if !self.done && m.height() == self.wal.height && self.authentic(m) {
            self.store(m);
            self.advance(app, &mut out);
        }
        out
    }

    pub fn on_timeout(&mut self, step: Step, round: u64, app: &mut dyn App) -> Vec<Action> {
        let mut out = vec![];
        if self.done || round != self.wal.round {
            return out;
        }
        match step {
            Step::Propose if self.step() == Step::Propose => self.vote(PREVOTE, None, &mut out),
            Step::Prevote if self.step() == Step::Prevote => self.vote(PRECOMMIT, None, &mut out),
            Step::Precommit => self.start_round(round + 1, app, &mut out),
            _ => {}
        }
        self.advance(app, &mut out);
        out
    }

    fn count(&self, phase: u64, round: u64) -> usize {
        self.votes.get(&(phase, round)).map_or(0, |v| v.len())
    }
    fn count_for(&self, phase: u64, round: u64, block: Option<&Hash>) -> usize {
        self.votes
            .get(&(phase, round))
            .map_or(0, |v| v.values().filter(|x| x.block.as_ref() == block).count())
    }

    /// The matching votes of a quorum, in validator order.
    fn certificate(&self, phase: u64, round: u64, block: Hash) -> QuorumCertificate {
        let votes = self.votes[&(phase, round)].values().filter(|v| v.block == Some(block));
        QuorumCertificate { round, signatures: votes.map(|v| (v.validator, v.signature)).collect() }
    }

    fn valid(&mut self, b: &Block, fresh: bool, app: &mut dyn App) -> bool {
        let id = b.id();
        if self.known_valid.contains(&id) {
            return true;
        }
        let ok = app.validate(b, fresh);
        if ok {
            self.known_valid.insert(id);
        }
        ok
    }

    /// Applies the algorithm's rules until none is enabled.
    fn advance(&mut self, app: &mut dyn App, out: &mut Vec<Action>) {
        while !self.done && self.rule(app, out) {}
    }

    fn rule(&mut self, app: &mut dyn App, out: &mut Vec<Action>) -> bool {
        let q = self.quorum;
        // Decision, in any round.
        let decided = self.proposals.values().find_map(|p| {
            let id = p.block.id();
            (self.count_for(PRECOMMIT, p.round, Some(&id)) >= q).then(|| p.clone())
        });
        if let Some(p) = decided {
            if self.valid(&p.block, false, app) {
                let qc = self.certificate(PRECOMMIT, p.round, p.block.id());
                self.done = true;
                out.push(Action::Commit(p.block, qc));
                return false;
            }
        }
        // Round skip on f + 1 messages from a later round.
        let mut ahead: Vec<u64> = self.highest_round.values().copied().collect();
        ahead.sort_unstable_by(|a, b| b.cmp(a));
        let f = (self.validators.len() - 1) / 3;
        if let Some(&r) = ahead.get(f).filter(|r| **r > self.wal.round) {
            self.start_round(r, app, out);
            return true;
        }

        let round = self.wal.round;
        let proposal = self.proposals.get(&round).cloned();
        if let (Step::Propose, Some(p)) = (self.step(), &proposal) {
            let id = p.block.id();
            let locked = self.wal.locked.as_ref().map(|(r, b)| (*r, b.id()));
            // `authentic` has verified the certificate behind `pol`.
            let unlocked = match &p.pol {
                None => locked.is_none_or(|(_, l)| l == id),
                Some(qc) => locked.is_none_or(|(lr, l)| lr <= qc.round || l == id),
            };
            let ok = unlocked && self.valid(&p.block, p.pol.is_none(), app);
            self.vote(PREVOTE, ok.then_some(id), out);
            return true;
        }
        if self.step() >= Step::Prevote {
            if let Some(p) = &proposal {
                let id = p.block.id();
                let newer = self.wal.valid.as_ref().is_none_or(|(qc, _)| qc.round < round);
                if newer && self.count_for(PREVOTE, round, Some(&id)) >= q && self.valid(&p.block, false, app)
                {
                    self.wal.valid = Some((self.certificate(PREVOTE, round, id), p.block.clone()));
                    if self.step() == Step::Prevote {
                        self.wal.locked = Some((round, p.block.clone()));
                        self.vote(PRECOMMIT, Some(id), out);
                    }
                    return true;
                }
            }
        }
        if self.step() == Step::Prevote {
            if self.count_for(PREVOTE, round, None) >= q {
                self.vote(PRECOMMIT, None, out);
                return true;
            }
            if self.count(PREVOTE, round) >= q && self.fired.insert((Step::Prevote, round)) {
                out.push(Action::Timer { step: Step::Prevote, round });
            }
        }
        if self.count(PRECOMMIT, round) >= q && self.fired.insert((Step::Precommit, round)) {
            out.push(Action::Timer { step: Step::Precommit, round });
        }
        false
    }
}
