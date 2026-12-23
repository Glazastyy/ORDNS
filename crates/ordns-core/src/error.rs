//! Typed protocol errors (paper, section 13.1).

pub type Result<T> = core::result::Result<T, Error>;

/// The first group are the protocol's wire error codes; `Equivocation` is a
/// client-local fatal condition (section 8.3).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("MALFORMED: {0}")]
    Malformed(String),
    #[error("UNSUPPORTED_SUITE")]
    UnsupportedSuite,
    #[error("INVALID_PROOF: {0}")]
    InvalidProof(String),
    #[error("CONFLICT: {0}")]
    Conflict(String),
    #[error("EXPIRED: {0}")]
    Expired(String),
    #[error("QUOTA_EXHAUSTED")]
    QuotaExhausted,
    #[error("STALE_CHECKPOINT: {0}")]
    StaleCheckpoint(String),
    #[error("UNAVAILABLE: {0}")]
    Unavailable(String),
    #[error("REVOKED")]
    Revoked,
    #[error("CORRUPT_RECORD: {0}")]
    CorruptRecord(String),
    #[error("EQUIVOCATION: conflicting finalized checkpoints at height {0}")]
    Equivocation(u64),
}

impl Error {
    pub fn code(&self) -> u64 {
        match self {
            Error::Malformed(_) => 1,
            Error::UnsupportedSuite => 2,
            Error::InvalidProof(_) => 3,
            Error::Conflict(_) => 4,
            Error::Expired(_) => 5,
            Error::QuotaExhausted => 6,
            Error::StaleCheckpoint(_) => 7,
            Error::Unavailable(_) => 8,
            Error::Revoked => 9,
            Error::CorruptRecord(_) => 10,
            Error::Equivocation(_) => 11,
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Error::Malformed(s)
            | Error::InvalidProof(s)
            | Error::Conflict(s)
            | Error::Expired(s)
            | Error::StaleCheckpoint(s)
            | Error::Unavailable(s)
            | Error::CorruptRecord(s) => s.clone(),
            Error::Equivocation(h) => h.to_string(),
            _ => String::new(),
        }
    }

    pub fn from_code(code: u64, detail: String) -> Self {
        match code {
            1 => Error::Malformed(detail),
            2 => Error::UnsupportedSuite,
            3 => Error::InvalidProof(detail),
            4 => Error::Conflict(detail),
            5 => Error::Expired(detail),
            6 => Error::QuotaExhausted,
            7 => Error::StaleCheckpoint(detail),
            9 => Error::Revoked,
            10 => Error::CorruptRecord(detail),
            11 => Error::Equivocation(detail.parse().unwrap_or(0)),
            _ => Error::Unavailable(detail),
        }
    }
}

pub fn malformed<T>(what: impl Into<String>) -> Result<T> {
    Err(Error::Malformed(what.into()))
}
