//! Where warnings go. Never secrets, never what a peer said.

use std::sync::OnceLock;

static SINK: OnceLock<fn(&str)> = OnceLock::new();

/// Send warnings to `f` instead of standard error. Only the first call counts.
pub fn set_log(f: fn(&str)) {
    let _ = SINK.set(f);
}

pub(crate) fn warn(msg: &str) {
    match SINK.get() {
        Some(f) => f(msg),
        None => eprintln!("cxn: {msg}"),
    }
}
