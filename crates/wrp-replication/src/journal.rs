//! Canonical, bounded, replay-only checkpoints for small applications.
//! Every accepted entry must be fresh. Repeated receipts and rejections never
//! enter the checkpoint. Live proof checks and I/O belong at admission.
use crate::invalid;
use serde::{de::DeserializeOwned, Serialize};
use std::io;

pub(crate) fn encode<E: Serialize>(
    profile: &str,
    entries: &[E],
    limit: usize,
) -> io::Result<Vec<u8>> {
    let bytes =
        postcard::to_stdvec(&(profile, entries)).map_err(|_| invalid("journal encoding"))?;
    if entries.len() > limit || bytes.len() > limit * 1024 + 128 {
        return Err(invalid("journal size"));
    }
    Ok(bytes)
}

pub(crate) fn replay<S: Default, E: DeserializeOwned + Serialize>(
    bytes: &[u8],
    profile: &str,
    limit: usize,
    apply: impl Fn(&mut S, E) -> bool,
    history: impl Fn(&S) -> &[E],
) -> io::Result<S> {
    if bytes.len() > limit * 1024 + 128 {
        return Err(invalid("journal size"));
    }
    let ((name, entries), tail) = postcard::take_from_bytes::<(&str, Vec<E>)>(bytes)
        .map_err(|_| invalid("journal history"))?;
    if profile != name || !tail.is_empty() || entries.len() > limit {
        return Err(invalid("journal framing"));
    }
    let mut state = S::default();
    for entry in entries {
        if !apply(&mut state, entry) {
            return Err(invalid("journal replay"));
        }
    }
    if encode(profile, history(&state), limit)? != bytes {
        return Err(invalid("noncanonical journal"));
    }
    Ok(state)
}
