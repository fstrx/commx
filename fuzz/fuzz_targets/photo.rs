//! Stripping photo metadata: no panics, and done in one pass. It only gets
//! larger if an Exif block was too short to be right: a proper one replaces it.
#![no_main]
use commx_core::photo::strip;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(clean) = strip(data) {
        assert!(clean.len() <= 2 * data.len());
        assert_eq!(strip(&clean).as_deref(), Some(&*clean));
    }
});
