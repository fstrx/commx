//! Stripping photo metadata: no panics, never larger, and done in one pass.
#![no_main]
use commx_core::photo::strip;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(clean) = strip(data) {
        assert!(clean.len() <= data.len());
        assert_eq!(strip(&clean).as_deref(), Some(&*clean));
    }
});
