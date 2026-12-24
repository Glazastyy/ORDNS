//! Wire messages (Table 6), framed as strict CBOR: one request and one
//! response per QUIC stream.

use crate::consensus::Msg;
use crate::net::Peer;
use ordns_core::batch::BatchEval;
use ordns_core::cbor::{Bytes, Cbor, Reader, Writer};
use ordns_core::hierarchy::*;
use ordns_core::manifest::*;
use ordns_core::name::Name;
use ordns_core::smt::Proof;
use ordns_core::trie::Path;
use ordns_core::tvoprf::PartialEval;
use ordns_core::types::*;
use ordns_core::{cbor_struct, Error, Result};

macro_rules! messages {
    ($(#[$m:meta])* pub enum $n:ident { $($(#[$vm:meta])* $v:ident { $($f:ident : $t:ty),* } = $tag:literal),* $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Debug)]
        #[allow(clippy::large_enum_variant)]
        pub enum $n { $($(#[$vm])* $v { $($f: $t),* }),* }
        impl Cbor for $n {
            fn enc(&self, w: &mut Writer) {
                match self {
                    $($n::$v { $($f),* } => {
                        w.array(1 $(+ { let _ = stringify!($f); 1 })*);
                        w.uint($tag);
                        $($f.enc(w);)*
                    })*
                }
            }
            fn dec(r: &mut Reader) -> Result<Self> {
                let n = r.array()?;
                let v = match r.uint()? {
                    $($tag => {
                        if n != 1 $(+ { let _ = stringify!($f); 1 })* {
                            return Err(Error::Malformed("message arity".into()));
                        }
                        $n::$v { $($f: Cbor::dec(r)?),* }
                    })*
                    _ => return Err(Error::Malformed("unknown message".into())),
                };
                r.end();
                Ok(v)
            }
        }
    };
}

messages! {
pub enum Request {
    /// Threshold evaluation of blinded names. `tokens` is empty, or holds one
    /// for each.
    Eval { suite_id: u64, generation: u64, points: Vec<[u8; 32]>, tokens: Vec<Bytes> } = 0,
    Get { index: [u8; 32], min_height: u64 } = 1,
    Put { envelope: Envelope, proof: Bytes } = 2,
    /// `since` asks for proof that the log extends the one at that height.
    Root { network_id: String, height: Option<u64>, since: Option<u64> } = 3,
    /// Partition of the state at `height`: objects whose index starts with
    /// octet `prefix`.
    Snapshot { height: u64, prefix: u64 } = 4,
    Delta { from: u64, to: u64 } = 5,
    Revoke { event: RevokeEvent, proof: Bytes } = 6,
    /// Digests of every partition of a recent state, plus the non-object maps.
    SnapshotManifest {} = 7,
    /// Governance manifests from a sequence number on.
    Manifests { from: u64 } = 8,
    /// The complete authenticated revocation list. Fetching all of it avoids
    /// linking a credential to the index just read.
    Revocations {} = 9,
    LogConsistency { from: u64, to: u64 } = 10,
    /// Layout of the state at `height` for private reads.
    PirIndex { height: u64 } = 11,
    /// Two-server private read: one random-looking bit per bucket.
    PirQuery { height: u64, selection: Bytes } = 12,
    Governance { manifest: SignedManifest } = 13,
    /// Oblivious HTTP: client to relay, and relay to gateway.
    Relay { encapsulated: Bytes } = 14,
    Gateway { encapsulated: Bytes } = 15,
    /// Between validators.
    Consensus { message: Msg } = 16,
    Gossip { tx: Tx } = 17,
    /// Pushes a newly finalized height. Large deltas are left out, for the
    /// receiver to fetch.
    Announce { checkpoint: Checkpoint, delta: Option<Delta> } = 18,
    /// Peer discovery: asks for known nodes, optionally introducing oneself.
    Peers { me: Option<PeerInfo> } = 19,
    /// Blind issuance of evaluation tokens.
    Tokens { blinded: Vec<[u8; 32]> } = 20,
    /// Cover traffic: looks like a submission to the relay, and is dropped by
    /// the gateway.
    Cover { padding: Bytes } = 21,
    /// Between evaluators, during a key ceremony.
    Ceremony { session: [u8; 32], phase: u64, from: u64, signature: [u8; 64] } = 22,
    /// Single-server private read: homomorphically encrypted selection, and
    /// the evaluation key to expand it with.
    HePirQuery { height: u64, key: Bytes, queries: Vec<Bytes> } = 23,
    /// A signed change to the root zone.
    RootChange { change: SignedRootChange } = 24,
    /// The whole root zone, with everything needed to verify it.
    RootZone {} = 25,
    /// Threshold evaluation of blinded names of one zone.
    ZoneEval { zone_id: [u8; 32], generation: u64, points: Vec<[u8; 32]> } = 26,
    /// Objects of a zone, or proof of their absence.
    ZoneGet { tag: [u8; 32], indexes: Vec<[u8; 32]> } = 27,
    /// What changed since the version with the root `since`, or everything,
    /// in pages: from the first index beyond `after`.
    ZonePull { tag: [u8; 32], since: Option<[u8; 32]>, after: Option<[u8; 32]> } = 28,
    /// A new version, from the holder or whoever got it from there.
    ZonePush { update: ZoneUpdate } = 29,
    /// Complete resolution on behalf of the client, who verifies it.
    Resolve { name: Name, rtype: u64 } = 30,
    /// Private reads of one version of a zone, as those of the global state.
    ZonePirIndex { tag: [u8; 32] } = 31,
    ZonePirQuery { tag: [u8; 32], root: [u8; 32], selection: Bytes } = 32,
    ZoneHePirQuery { tag: [u8; 32], root: [u8; 32], key: Bytes, queries: Vec<Bytes> } = 33,
    /// Which of these zones have a serial above the one given?
    ZoneNews { known: Vec<([u8; 32], u64)> } = 34,
}
}

cbor_struct! {
/// A version of a zone, whole or as a change, possibly in several parts.
#[derive(Clone, Debug)]
pub struct ZoneUpdate {
    pub head: SignedHead,
    /// Delegations from the top-level domain down to this zone.
    pub links: Vec<Link>,
    /// Root of the version that this changes; `None` replaces everything.
    pub base: Option<[u8; 32]>,
    pub objects: Vec<Object>,
    pub removed: Vec<[u8; 32]>,
    /// During a change of key: the old one, vouching for the new.
    pub endorsement: Option<([u8; 32], [u8; 64])>,
    /// Another part follows, with objects beyond the last one of this.
    pub more: bool,
}
}

cbor_struct! {
/// Evaluation of a batch of names: the blinding factors, which are of no
/// more use, and what the evaluators answered.
#[derive(Clone, Debug)]
pub struct Evaluation { pub blinding: Vec<[u8; 32]>, pub parts: Vec<BatchEval> }
}

cbor_struct! {
/// One index of a zone; `head` is a position in [`Evidence::heads`].
#[derive(Clone, Debug)]
pub struct Exhibit { pub head: u64, pub index: [u8; 32], pub object: Option<Object>, pub path: Path }
}

cbor_struct! {
/// Everything a resolution rested on below the root, so that somebody else
/// can go through it again without trusting whoever collected it.
#[derive(Clone, Debug)]
pub struct Evidence {
    pub heads: Vec<SignedHead>,
    pub exhibits: Vec<Exhibit>,
    pub evaluations: Vec<([u8; 32], Evaluation)>,
}
}

cbor_struct! {
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo { pub addr: String, pub cert_sha256: [u8; 32] }
}

impl From<&Peer> for PeerInfo {
    fn from(p: &Peer) -> Self {
        let cert_sha256 = crate::config::hex32(&p.cert_sha256).unwrap_or_default();
        PeerInfo { addr: p.addr.to_string(), cert_sha256 }
    }
}
impl PeerInfo {
    pub fn peer(&self) -> Option<Peer> {
        Some(Peer { addr: self.addr.parse().ok()?, cert_sha256: hex::encode(self.cert_sha256) })
    }
}

cbor_struct! {
/// Finality receipt of a submission: a certified checkpoint and, for objects
/// and revocations, the inclusion path of the new leaf under its roots.
#[derive(Clone, Debug)]
pub struct Receipt { pub checkpoint: Checkpoint, pub path: Option<Proof> }
}

cbor_struct! {
#[derive(Clone, Debug)]
pub struct SnapshotIndex {
    pub checkpoint: Checkpoint,
    /// Digest of partition `i` at position `i`; always 256 entries.
    pub partitions: Vec<[u8; 32]>,
    pub top_level: Vec<TopLevel>,
    pub spent: Vec<([u8; 32], u64)>,
    pub revoked: Vec<([u8; 32], u64)>,
    pub log: Vec<[u8; 32]>,
    pub anchors: Vec<CheckpointBody>,
}
}

pub fn partition_digest(p: &Vec<Envelope>) -> [u8; 32] {
    ordns_core::hash_labelled!("ORNS/snapshot-partition/v1", p)
}

messages! {
pub enum Response {
    Failure { code: u64, detail: String } = 0,
    Done {} = 1,
    Evaluated { batch: BatchEval } = 2,
    Object { envelope: Option<Envelope>, path: Proof, checkpoint: Checkpoint } = 3,
    Finalized { receipt: Receipt } = 4,
    Root { checkpoint: Checkpoint, manifest: SignedManifest, extends: Option<Vec<[u8; 32]>> } = 5,
    Partition { objects: Vec<Envelope> } = 6,
    Deltas { deltas: Vec<(Checkpoint, Delta)> } = 7,
    SnapshotIndex { index: SnapshotIndex } = 8,
    Manifests { chain: Vec<SignedManifest> } = 9,
    Revocations { list: Vec<([u8; 32], u64)>, checkpoint: Checkpoint } = 10,
    LogConsistency { path: Vec<[u8; 32]> } = 11,
    /// `cut` holds the roots of the subtrees that form the buckets; `row` is
    /// the fixed length of every encoded bucket.
    PirIndex { cut: Vec<[u8; 32]>, row: u64, checkpoint: Checkpoint } = 12,
    PirAnswer { xor: Bytes } = 13,
    Encapsulated { encapsulated: Bytes } = 14,
    Peers { peers: Vec<PeerInfo> } = 15,
    Tokens { evaluated: Vec<PartialEval> } = 16,
    Ceremony { payload: Bytes, signature: [u8; 64] } = 17,
    /// One ciphertext per column of the database.
    HePirAnswer { columns: Vec<Bytes> } = 18,
    /// `chain` holds the configurations from the first change after genesis
    /// to the one that `checkpoint` was finalized under.
    RootZone { entries: Vec<TopLevel>, checkpoint: Checkpoint, chain: Vec<SignedManifest> } = 19,
    /// One object or none, and its path, for each index asked for.
    Zone { head: SignedHead, found: Vec<(Option<Object>, Path)> } = 20,
    ZoneUpdate { update: ZoneUpdate } = 21,
    Evidence { evidence: Evidence } = 22,
    /// `depth` bits of an index select a row, of fixed length.
    ZonePirIndex { head: SignedHead, depth: u64, row: u64 } = 23,
    /// Positions in the list asked about.
    ZoneNews { changed: Vec<u64> } = 24,
}
}

impl From<Result<Response>> for Response {
    fn from(r: Result<Response>) -> Self {
        r.unwrap_or_else(|e| Response::Failure { code: e.code(), detail: e.detail() })
    }
}

impl Response {
    pub fn ok(self) -> Result<Response> {
        match self {
            Response::Failure { code, detail } => Err(Error::from_code(code, detail)),
            r => Ok(r),
        }
    }
}

const MIB: usize = 1 << 20;

/// Largest request any role accepts, by the first octets of its encoding.
pub const MAX_REQUEST: usize = 32 * MIB;
pub const MAX_RESPONSE: usize = 256 * MIB;

/// Per-method limit, checked before decoding the body.
pub fn request_limit(first: &[u8]) -> usize {
    // [array header, method tag, ...]; tags from 24 on take two octets.
    if let [_, 0x18, tag] = first {
        return match tag {
            24 | 33 => 2 * MIB,
            29 => MAX_REQUEST,
            32 => 4096,
            26 | 27 => 16 << 10,
            34 => 64 << 10,
            _ => 1024,
        };
    }
    match first.get(1) {
        Some(0) => 16 << 10,
        Some(2 | 6 | 23) => 2 * MIB,
        Some(13 | 14 | 15 | 17 | 21) => 3 * MIB,
        Some(18) => 2 * MIB,
        Some(20) => 4096,
        Some(16) => MAX_REQUEST,
        _ => 1024,
    }
}

/// Unexpected response type.
pub fn unexpected<T>() -> Result<T> {
    Err(Error::Malformed("unexpected response".into()))
}
