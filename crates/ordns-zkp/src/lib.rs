//! Proof systems for the relation in [`ordns_core::relation`].
//!
//! * [`Risc0`]: the real thing. The relation runs inside the RISC Zero zkVM
//!   and the proof is a succinct STARK receipt, with no trusted setup. The
//!   verifier pins the image ID of the exact guest program.
//! * [`LabInsecure`]: for tests and local networks only. It checks the
//!   relation natively in the *prover* and signs the statement with a key
//!   that is public. It leaks nothing, but it is **not sound**: anyone can
//!   forge it. Nodes refuse it unless explicitly told otherwise.
#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use ordns_core::cbor::Cbor;
use ordns_core::relation::{check, Statement, Witness};
use ordns_core::{Error, Hash, Result};
use std::sync::Arc;

pub trait ProofSystem: Send + Sync {
    /// Name fixed in the governance manifest.
    fn name(&self) -> &'static str;
    /// Digest of the program or verification key, fixed in the manifest.
    fn circuit_id(&self) -> Hash;
    fn verify(&self, statement: &Statement, proof: &[u8]) -> Result<()>;
    fn prove(&self, statement: &Statement, witness: &Witness) -> Result<Vec<u8>>;
    /// Approximate proof size, for shaping cover traffic.
    fn typical_size(&self) -> usize;
}

/// Selects the backend a manifest demands. There is no per-request
/// negotiation (section 3.1).
pub fn from_manifest(name: &str, circuit_id: &Hash, allow_insecure: bool) -> Result<Arc<dyn ProofSystem>> {
    let ps: Arc<dyn ProofSystem> = match name {
        Risc0::NAME => Arc::new(Risc0),
        LabInsecure::NAME if allow_insecure => Arc::new(LabInsecure),
        LabInsecure::NAME => {
            return Err(Error::InvalidProof(
                "network uses forgeable laboratory proofs; pass --insecure-lab-proofs to accept them".into(),
            ))
        }
        _ => return Err(Error::UnsupportedSuite),
    };
    if ps.circuit_id() != *circuit_id {
        return Err(Error::InvalidProof("manifest pins a different circuit than this build".into()));
    }
    Ok(ps)
}

pub struct LabInsecure;

impl LabInsecure {
    pub const NAME: &'static str = "lab-insecure/v1";
    fn key() -> SigningKey {
        SigningKey::from_bytes(b"ORDNS laboratory key: NOT SECRET")
    }
}

impl ProofSystem for LabInsecure {
    fn name(&self) -> &'static str {
        Self::NAME
    }
    fn circuit_id(&self) -> Hash {
        ordns_core::hash::sha256(Self::NAME.as_bytes())
    }
    fn typical_size(&self) -> usize {
        64
    }
    fn verify(&self, s: &Statement, proof: &[u8]) -> Result<()> {
        let sig = proof.try_into().map_err(|_| Error::InvalidProof("length".into()))?;
        ordns_core::types::verify_sig(&Self::key().verifying_key().to_bytes(), &s.to_cbor(), sig)
    }
    fn prove(&self, s: &Statement, w: &Witness) -> Result<Vec<u8>> {
        check(s, w)?;
        Ok(Self::key().sign(&s.to_cbor()).to_bytes().to_vec())
    }
}

pub struct Risc0;

/// User ELF of the guest, produced by `guest/build.sh`.
pub const GUEST_ELF: &[u8] = include_bytes!("../elf/guest.elf");
/// Its image ID; `tests/image_id.rs` checks that the two agree.
pub const GUEST_ID: Hash = *include_bytes!("../elf/guest.id");

mod risc0 {
    use super::*;
    use risc0_zkvm::{InnerReceipt, Receipt, ReceiptClaim, SuccinctReceipt};

    impl Risc0 {
        pub const NAME: &'static str = "risc0-succinct/v3.2";
    }

    fn invalid(e: impl std::fmt::Display) -> Error {
        Error::InvalidProof(e.to_string())
    }

    impl ProofSystem for Risc0 {
        fn name(&self) -> &'static str {
            Self::NAME
        }
        fn circuit_id(&self) -> Hash {
            GUEST_ID
        }
        fn typical_size(&self) -> usize {
            223_000
        }
        fn verify(&self, s: &Statement, proof: &[u8]) -> Result<()> {
            // `bincode::deserialize` would accept trailing bytes.
            use bincode::Options;
            let inner: SuccinctReceipt<ReceiptClaim> = bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .with_limit(proof.len() as u64)
                .reject_trailing_bytes()
                .deserialize(proof)
                .map_err(invalid)?;
            // The journal is recomputed, never taken from the prover.
            Receipt::new(InnerReceipt::Succinct(inner), s.to_cbor()).verify(GUEST_ID).map_err(invalid)
        }
        #[cfg(not(feature = "prove"))]
        fn prove(&self, _: &Statement, _: &Witness) -> Result<Vec<u8>> {
            Err(Error::Unavailable("built without the `prove` feature".into()))
        }
        #[cfg(feature = "prove")]
        fn prove(&self, s: &Statement, w: &Witness) -> Result<Vec<u8>> {
            use risc0_zkvm::{get_prover_server, MaybePruned, ProverOpts};
            check(s, w)?;
            // Succinct: a single constant-size STARK. A composite receipt
            // would reveal the number of segments and digests of the
            // intermediate memory images, which contain the witness.
            let opts = ProverOpts::succinct();
            let info = get_prover_server(&opts)
                .and_then(|p| p.prove(executor_env(s, w)?, &guest_binary()))
                .map_err(invalid)?;
            let InnerReceipt::Succinct(mut r) = info.receipt.inner else {
                return Err(invalid("prover returned an unexpected receipt kind"));
            };
            let claim = ReceiptClaim::ok(GUEST_ID, s.to_cbor());
            r.claim = MaybePruned::Pruned(risc0_zkvm::sha::Digestible::digest(&claim));
            let proof = bincode::serialize(&r).map_err(invalid)?;
            self.verify(s, &proof)?;
            Ok(proof)
        }
    }

    #[cfg(feature = "prove")]
    pub fn guest_binary() -> Vec<u8> {
        risc0_binfmt::ProgramBinary::new(GUEST_ELF, risc0_zkos_v1compat::V1COMPAT_ELF).encode()
    }

    #[cfg(feature = "prove")]
    pub fn executor_env(
        s: &Statement,
        w: &Witness,
    ) -> std::result::Result<risc0_zkvm::ExecutorEnv<'static>, anyhow::Error> {
        // Smaller segments bound memory use (about 5 GB at 2^19).
        risc0_zkvm::ExecutorEnv::builder()
            .write_slice(&ordns_core::relation::encode_input(s, w))
            .segment_limit_po2(19)
            .build()
    }

    /// Runs the guest without proving; returns its cycle count.
    #[cfg(feature = "prove")]
    pub fn guest_cycles(s: &Statement, w: &Witness) -> Result<u64> {
        let r = executor_env(s, w)
            .and_then(|e| risc0_zkvm::ExecutorImpl::from_elf(e, &guest_binary()))
            .and_then(|mut x| x.run())
            .map_err(invalid)?;
        Ok(r.user_cycles)
    }
}
#[cfg(feature = "prove")]
pub use risc0::guest_cycles;
