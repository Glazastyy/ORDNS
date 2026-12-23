//! Networked key generation and proactive resharing among independent
//! evaluators (sections 5.2 and 10.2).
//!
//! Five rounds over QUIC. Everyone pulls everyone else's signed item, and an
//! item becomes available only once its author has completed the round before:
//!
//! 0. hash of the dealing, so nobody can choose theirs after seeing others';
//! 1. the dealing, publicly verifiable;
//! 2. echo: digest of all dealings. Differing digests expose equivocation;
//! 3. the private share, handed only to its authenticated recipient;
//! 4. the resulting public set, signed. All must agree before anyone
//!    stores a share.
//!
//! Any deviation aborts the ceremony naming the culprit, and it is restarted
//! without them. Nothing secret of an aborted run is ever used.

use crate::msg::*;
use crate::net::{serve, Caller, Identity, Peer, Service};
use anyhow::{bail, ensure, Context, Result};
use ed25519_dalek::{Signer, SigningKey};
use ordns_core::cbor::{Bytes, Cbor};
use ordns_core::dkg::{Dealing, Session};
use ordns_core::hash::Hash;
use ordns_core::hash_labelled;
use ordns_core::tvoprf::{decode_scalar, EvaluatorSet, KeyShare};
use ordns_core::types::verify_sig;
use ordns_core::Error;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;
use tracing::info;

const COMMIT: u64 = 0;
const DEAL: u64 = 1;
const ECHO: u64 = 2;
const SHARE: u64 = 3;
const CONFIRM: u64 = 4;

#[derive(Clone, Serialize, Deserialize)]
pub struct Participant {
    pub peer: Peer,
    /// Ed25519 key that signs this participant's messages.
    pub key: String,
}

/// Agreed upon beforehand; every participant must hold the same plan.
#[derive(Clone, Serialize, Deserialize)]
pub struct Plan {
    pub network_id: String,
    pub generation: u64,
    pub sharing_epoch: u64,
    pub threshold: u64,
    /// Position `i` becomes evaluator `i + 1`.
    pub participants: Vec<Participant>,
    /// When resharing: hexadecimal CBOR of the current set.
    pub base: Option<String>,
}

/// One participant's secrets for ceremonies.
#[derive(Clone, Serialize, Deserialize)]
pub struct Seat {
    pub listen: SocketAddr,
    pub identity: Identity,
    pub signing_key: String,
}

impl Seat {
    pub fn generate(listen: SocketAddr) -> Result<Self> {
        let signing_key = hex::encode(ordns_core::publish::random32());
        Ok(Seat { listen, identity: Identity::generate()?, signing_key })
    }
    fn key(&self) -> Result<SigningKey> {
        Ok(SigningKey::from_bytes(&crate::config::hex32(&self.signing_key)?))
    }
    /// `advertise` is where the others can reach `listen`.
    pub fn participant(&self, advertise: SocketAddr) -> Result<Participant> {
        Ok(Participant {
            peer: Peer { addr: advertise, cert_sha256: self.identity.fingerprint()? },
            key: hex::encode(self.key()?.verifying_key().to_bytes()),
        })
    }
}

impl Plan {
    pub fn base_set(&self) -> Result<Option<EvaluatorSet>> {
        self.base.as_ref().map(|b| Ok(EvaluatorSet::from_cbor(&hex::decode(b)?)?)).transpose()
    }
    fn session(&self) -> Session {
        Session {
            network_id: self.network_id.clone(),
            generation: self.generation,
            sharing_epoch: self.sharing_epoch,
            n: self.participants.len() as u64,
            t: self.threshold,
        }
    }
    /// Identifies the plan; operators should compare it out of band.
    pub fn id(&self) -> Result<Hash> {
        let who: Vec<(String, String)> =
            self.participants.iter().map(|p| (p.peer.cert_sha256.clone(), p.key.clone())).collect();
        Ok(hash_labelled!(
            "ORDNS/ceremony/v1",
            &self.network_id,
            &self.generation,
            &self.sharing_epoch,
            &self.threshold,
            &who,
            &self.base_set()?,
        ))
    }
    pub fn validate(&self) -> Result<()> {
        let n = self.participants.len() as u64;
        ensure!(self.threshold >= 1 && self.threshold <= n, "threshold outside 1..={n}");
        let keys: HashSet<_> = self.participants.iter().map(|p| &p.key).collect();
        ensure!(keys.len() as u64 == n, "a participant appears twice");
        if let Some(b) = self.base_set()? {
            ensure!(
                b.generation == self.generation
                    && self.sharing_epoch > b.sharing_epoch
                    && b.threshold == self.threshold
                    && b.share_keys.len() as u64 == n,
                "resharing keeps generation, size and threshold, and advances the sharing epoch"
            );
        }
        Ok(())
    }
}

fn item_bytes(id: &Hash, phase: u64, author: u64, recipient: u64, payload: &Bytes) -> Vec<u8> {
    hash_labelled!("ORDNS/ceremony-item/v1", id, &phase, &author, &recipient, payload).to_vec()
}
fn ask_bytes(id: &Hash, phase: u64, from: u64, to: u64) -> Vec<u8> {
    hash_labelled!("ORDNS/ceremony-request/v1", id, &phase, &from, &to).to_vec()
}

/// What this participant currently discloses.
struct Board {
    id: Hash,
    me: u64,
    key: SigningKey,
    members: Vec<[u8; 32]>,
    items: Mutex<[Option<Bytes>; 5]>,
    shares: Mutex<Option<Vec<[u8; 32]>>>,
    done: Mutex<HashSet<u64>>,
    /// Why we gave up, and who has been told.
    aborted: Mutex<Option<String>>,
    told: Mutex<HashSet<u64>>,
    /// Misbehaviour under test: (phase, recipient, payload) -> payload.
    #[cfg(test)]
    tamper: Option<Tamper>,
}

#[cfg(test)]
type Tamper = Box<dyn Fn(u64, u64, Vec<u8>) -> Vec<u8> + Send + Sync>;

impl Board {
    fn post(&self, phase: u64, payload: Vec<u8>) {
        self.items.lock().unwrap()[phase as usize] = Some(Bytes(payload));
    }
}

#[async_trait::async_trait]
impl Service for Board {
    async fn handle(&self, _: SocketAddr, req: Request) -> ordns_core::Result<Response> {
        let Request::Ceremony { session, phase, from, signature } = req else {
            return Err(Error::Unavailable("a ceremony is in progress here".into()));
        };
        if session != self.id {
            return Err(Error::Malformed("different ceremony plan".into()));
        }
        let member = from.checked_sub(1).and_then(|i| self.members.get(i as usize));
        let member = member.ok_or(Error::Malformed("unknown participant".into()))?;
        verify_sig(member, &ask_bytes(&self.id, phase, from, self.me), &signature)?;
        let payload = if phase == SHARE {
            let s = self.shares.lock().unwrap();
            s.as_ref().map(|s| Bytes(s[from as usize - 1].to_vec()))
        } else {
            self.items.lock().unwrap().get(phase as usize).cloned().flatten()
        };
        let Some(payload) = payload else {
            return Err(match &*self.aborted.lock().unwrap() {
                Some(why) => {
                    self.told.lock().unwrap().insert(from);
                    Error::Malformed(format!("gave up: {why}"))
                }
                None => Error::Unavailable("not there yet".into()),
            });
        };
        #[cfg(test)]
        let payload = match &self.tamper {
            Some(t) => Bytes(t(phase, from, payload.0)),
            None => payload,
        };
        if phase == CONFIRM {
            self.done.lock().unwrap().insert(from);
        }
        let signature = self.key.sign(&item_bytes(&self.id, phase, self.me, from, &payload)).to_bytes();
        Ok(Response::Ceremony { payload, signature })
    }
}

pub struct Outcome {
    pub set: EvaluatorSet,
    pub share: KeyShare,
}

struct Run<'a> {
    plan: &'a Plan,
    board: Arc<Board>,
    caller: Caller,
    deadline: Instant,
}

impl Run<'_> {
    async fn ask(&self, phase: u64, j: u64) -> Result<Vec<u8>> {
        let (b, p) = (&self.board, &self.plan.participants[j as usize - 1]);
        let signature = b.key.sign(&ask_bytes(&b.id, phase, b.me, j)).to_bytes();
        let req = Request::Ceremony { session: b.id, phase, from: b.me, signature };
        loop {
            let err = match self.caller.call(&p.peer, &req, Duration::from_secs(10)).await {
                Ok(Response::Ceremony { payload, signature }) => {
                    verify_sig(
                        &b.members[j as usize - 1],
                        &item_bytes(&b.id, phase, j, b.me, &payload),
                        &signature,
                    )
                    .with_context(|| format!("participant {j} sent an unauthentic message"))?;
                    return Ok(payload.0);
                }
                Ok(_) => bail!("participant {j} answered nonsense"),
                Err(e @ Error::Malformed(_)) => {
                    // Someone else's words, on their way to our terminal.
                    let e: String = e.to_string().chars().filter(|c| !c.is_control()).take(300).collect();
                    bail!("participant {j}: {e}")
                }
                Err(e) => e,
            };
            if Instant::now() > self.deadline {
                bail!("participant {j} did not complete round {phase}: {err}");
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// Everyone's item of a round, in participant order; `mine` at our place.
    async fn gather(&self, phase: u64, mine: Vec<u8>) -> Result<Vec<Vec<u8>>> {
        let n = self.plan.participants.len() as u64;
        let all = (1..=n).map(|j| {
            let mine = mine.clone();
            async move {
                if j == self.board.me {
                    Ok(mine)
                } else {
                    self.ask(phase, j).await
                }
            }
        });
        futures_util::future::try_join_all(all).await
    }
}

/// Runs the ceremony. `previous` is our current share when resharing.
pub async fn run(
    plan: &Plan,
    seat: &Seat,
    previous: Option<&KeyShare>,
    patience: Duration,
) -> Result<Outcome> {
    run_with(
        plan,
        seat,
        previous,
        patience,
        #[cfg(test)]
        None,
    )
    .await
}

async fn run_with(
    plan: &Plan,
    seat: &Seat,
    previous: Option<&KeyShare>,
    patience: Duration,
    #[cfg(test)] tamper: Option<Tamper>,
) -> Result<Outcome> {
    plan.validate()?;
    let (key, base) = (seat.key()?, plan.base_set()?);
    let mine = hex::encode(key.verifying_key().to_bytes());
    let me = plan.participants.iter().position(|p| p.key == mine).context("not a participant")? as u64 + 1;
    if let Some(b) = &base {
        let p = previous.context("resharing needs the current share")?;
        ensure!(p.index == me && p.public() == *b.share_key(me)?, "our share is not part of the base set");
    }
    let members = plan.participants.iter().map(|p| crate::config::hex32(&p.key)).collect::<Result<_>>()?;
    let board = Arc::new(Board {
        id: plan.id()?,
        me,
        key,
        members,
        items: Mutex::default(),
        shares: Mutex::default(),
        done: Mutex::default(),
        aborted: Mutex::default(),
        told: Mutex::default(),
        #[cfg(test)]
        tamper,
    });
    // A ceremony that has just ended may still be releasing the address.
    let mut tries = 0;
    let endpoint = loop {
        match serve(seat.listen, &seat.identity, board.clone()) {
            Err(_) if tries < 50 => tries += 1,
            r => break r?,
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let r = Run { plan, board: board.clone(), caller: Caller::new()?, deadline: Instant::now() + patience };
    let out = rounds(&r, base.as_ref(), previous).await;
    // The others still need our confirmation or, if we gave up, what we have
    // already disclosed: leaving at once would make us look like the culprit.
    let (served, until) = match &out {
        Ok(_) => (&board.done, r.deadline),
        Err(e) => {
            *board.aborted.lock().unwrap() = Some(format!("{e:#}"));
            (&board.told, r.deadline.min(Instant::now() + Duration::from_secs(10)))
        }
    };
    let others = plan.participants.len() - 1;
    while served.lock().unwrap().len() < others && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    endpoint.close(0u32.into(), b"done");
    let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
    out
}

async fn rounds(r: &Run<'_>, base: Option<&EvaluatorSet>, previous: Option<&KeyShare>) -> Result<Outcome> {
    let (s, b) = (r.plan.session(), &r.board);
    let (dealing, shares) = s.deal(b.me, base.is_some());
    let dealing = dealing.to_cbor();
    let commitment =
        |d: &[u8]| hash_labelled!("ORDNS/ceremony-commit/v1", &b.id, &Bytes(d.to_vec())).to_vec();

    let mine = commitment(&dealing);
    b.post(COMMIT, mine.clone());
    let commits = r.gather(COMMIT, mine).await?;
    info!("round 0: all participants committed");

    b.post(DEAL, dealing.clone());
    let raw = r.gather(DEAL, dealing).await?;
    let mut dealings = vec![];
    for (j, (d, c)) in raw.iter().zip(&commits).enumerate() {
        let j = j as u64 + 1;
        ensure!(commitment(d) == *c, "participant {j} changed its dealing after committing");
        let d = Dealing::from_cbor(d).with_context(|| format!("dealing of participant {j}"))?;
        ensure!(d.dealer == j, "participant {j} dealt under another index");
        s.verify_dealing(&d, base.is_some()).with_context(|| format!("dealing of participant {j}"))?;
        dealings.push(d);
    }

    let echo = hash_labelled!("ORDNS/ceremony-echo/v1", &b.id, &dealings).to_vec();
    b.post(ECHO, echo.clone());
    for (j, e) in r.gather(ECHO, echo.clone()).await?.iter().enumerate() {
        ensure!(*e == echo, "participant {} saw different dealings: somebody equivocated", j + 1);
    }
    info!("rounds 1-2: dealings verified and consistent");

    // Only now, with all commitments fixed and agreed upon, do shares leave.
    let own = shares[b.me as usize - 1].to_bytes().to_vec();
    *b.shares.lock().unwrap() = Some(shares.iter().map(|x| x.to_bytes()).collect());
    let mut received = vec![];
    for (d, x) in dealings.iter().zip(r.gather(SHARE, own).await?) {
        let x: [u8; 32] =
            x.try_into().ok().with_context(|| format!("share from participant {}", d.dealer))?;
        let x = decode_scalar(&x).with_context(|| format!("share from participant {}", d.dealer))?;
        s.verify_share(d, b.me, &x)?;
        received.push(x);
    }
    let set = s.public_set(&dealings, base)?;
    let share = s.finish(b.me, &received, previous);
    ensure!(share.public() == *set.share_key(b.me)?, "inconsistent ceremony result");

    let result = set.to_cbor();
    b.post(CONFIRM, result.clone());
    for (j, x) in r.gather(CONFIRM, result.clone()).await?.iter().enumerate() {
        ensure!(*x == result, "participant {} confirmed a different result", j + 1);
    }
    info!("rounds 3-4: shares verified, result confirmed by everyone");
    Ok(Outcome { set, share })
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::scalar::Scalar;

    fn free_port() -> SocketAddr {
        static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
        let i = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ([127, 0, 0, 1], crate::devnet::test_ports() + 1 + i).into()
    }
    fn setup(n: usize, t: u64) -> (Plan, Vec<Seat>) {
        let seats: Vec<Seat> = (0..n).map(|_| Seat::generate(free_port()).unwrap()).collect();
        let plan = Plan {
            network_id: "t".into(),
            generation: 1,
            sharing_epoch: 0,
            threshold: t,
            participants: seats.iter().map(|s| s.participant(s.listen).unwrap()).collect(),
            base: None,
        };
        (plan, seats)
    }
    /// Runs everybody, participant 1 with the given misbehaviour.
    async fn all(
        plan: &Plan,
        seats: &[Seat],
        prev: Option<&[KeyShare]>,
        mut tamper: Option<Tamper>,
        patience: u64,
    ) -> Vec<Result<Outcome>> {
        let runs = seats.iter().enumerate().map(|(i, s)| {
            run_with(plan, s, prev.map(|p| &p[i]), Duration::from_secs(patience), tamper.take())
        });
        futures_util::future::join_all(runs).await
    }
    fn blame(r: &[Result<Outcome>], i: usize) -> String {
        format!("{:#}", r[i].as_ref().err().expect("must abort"))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn independent_parties_generate_and_reshare() {
        use ordns_core::tvoprf::*;
        let (plan, seats) = setup(5, 3);
        let out: Vec<_> = all(&plan, &seats, None, None, 20).await.into_iter().map(|r| r.unwrap()).collect();
        assert!(out.iter().all(|o| o.set == out[0].set));
        let output = |set: &EvaluatorSet, who: &[&KeyShare]| {
            let b = Blinding::new(b"x".to_vec());
            let parts: Vec<_> = who.iter().map(|k| k.evaluate(&b.blinded).unwrap()).collect();
            finalize(b"x", &b.r, &combine(set, &b.blinded, &parts).unwrap())
        };
        let y = output(&out[0].set, &[&out[0].share, &out[1].share, &out[4].share]);

        let shares: Vec<_> = out.iter().map(|o| o.share.clone()).collect();
        let next = Plan { sharing_epoch: 1, base: Some(hex::encode(out[0].set.to_cbor())), ..plan };
        let new: Vec<_> =
            all(&next, &seats, Some(&shares), None, 20).await.into_iter().map(|r| r.unwrap()).collect();
        assert_eq!(new[0].set.public_key, out[0].set.public_key);
        assert_ne!(new[0].share.secret, out[0].share.secret);
        assert_eq!(output(&new[0].set, &[&new[3].share, &new[2].share, &new[1].share]), y);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cheaters_are_named_and_nothing_is_stored() {
        // A wrong share for participant 3 only.
        let (plan, seats) = setup(3, 2);
        let bad = |phase, to, p: Vec<u8>| match (phase, to) {
            (SHARE, 3) => Scalar::from(7u64).to_bytes().to_vec(),
            _ => p,
        };
        let r = all(&plan, &seats, None, Some(Box::new(bad)), 8).await;
        assert!(blame(&r, 2).contains("bad share from dealer 1"));
        assert!(r.iter().all(Result::is_err), "no one may finish without everyone's confirmation");

        // A dealing that does not match its commitment.
        let (plan, seats) = setup(3, 2);
        let other = plan.session().deal(1, false).0.to_cbor();
        let d = other.clone();
        let swap = move |phase, to, p| if (phase, to) == (DEAL, 2) { d.clone() } else { p };
        let r = all(&plan, &seats, None, Some(Box::new(swap)), 8).await;
        assert!(blame(&r, 1).contains("participant 1 changed its dealing"));
        // The third saw nothing wrong itself, but learns who objected and why.
        assert!(blame(&r, 2).contains("participant 2"), "{}", blame(&r, 2));
        assert!(blame(&r, 2).contains("participant 1 changed its dealing"), "{}", blame(&r, 2));

        // Consistent equivocation: a different commitment and dealing for one.
        let (plan, seats) = setup(3, 2);
        let id = plan.id().unwrap();
        let split = move |phase, to, p| match (phase, to) {
            (COMMIT, 2) => hash_labelled!("ORDNS/ceremony-commit/v1", &id, &Bytes(other.clone())).to_vec(),
            (DEAL, 2) => other.clone(),
            _ => p,
        };
        let r = all(&plan, &seats, None, Some(Box::new(split)), 8).await;
        assert!(r.iter().all(Result::is_err));
        assert!(blame(&r, 2).contains("equivocated"), "{}", blame(&r, 2));

        // Someone who never shows up, and someone with another plan.
        let (plan, seats) = setup(3, 2);
        let r = all(&plan, &seats[..2], None, None, 2).await;
        assert!(blame(&r, 0).contains("participant 3 did not complete round 0"));
        let odd = Plan { threshold: 3, ..plan.clone() };
        let (a, b) = tokio::join!(
            run(&plan, &seats[0], None, Duration::from_secs(3)),
            run(&odd, &seats[1], None, Duration::from_secs(3))
        );
        assert!(a.is_err() && b.is_err());
    }
}
