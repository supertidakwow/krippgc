//! Shared v1 wire encoding. Only typed operations expose records to callers.
mod decoder;
mod encoder;
mod header;
pub(crate) use decoder::open;
pub(crate) use encoder::seal;
pub(crate) use header::*;
