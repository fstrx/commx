//! Invites, names and message text from other people.
#![no_main]
use commx_core::{invite::Invite, text};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|s: &str| {
    if let Ok(i) = Invite::decode(s) {
        assert_eq!(Invite::decode(&i.encode()).unwrap(), i);
    }
    let name = text::safe_file_name(s);
    assert!(!name.is_empty() && !name.contains(['/', '\\', ':', '\0']) && !name.starts_with('.'));
    assert!(name.len() <= text::MAX_FILE_NAME_BYTES);
    assert!(!text::clean(s).chars().any(char::is_control));
    let _ = (text::clean_text(s), text::valid_alias(s));
});
