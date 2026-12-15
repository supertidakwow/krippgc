//! Keep raw shared secrets internal to the encryption engine.
mod hybrid;
pub(crate) use hybrid::{decapsulate, derive, encapsulate};
