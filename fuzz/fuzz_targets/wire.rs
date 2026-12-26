//! Everything a peer can send once connected: decoding must not panic, and
//! what decodes must encode again to something that decodes.
#![no_main]
use commx_core::wire::{decode, encode};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = decode(data) {
        let again = encode(&msg);
        assert_eq!(encode(&decode(&again).unwrap()), again);
    }
});
