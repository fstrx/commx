//! What a radio hears: packets, compressed text, and the serial device.
#![no_main]
use commx_radio::compress::{pack, unpack};
use commx_radio::kiss::Deframer;
use commx_radio::packet::EpochChain;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let keys = EpochChain::from_room_key(0, 500_000, &[7; 32]);
    let _ = keys.current().open(data);
    let mut d = Deframer::default();
    data.iter().for_each(|b| {
        d.push(*b);
    });
    if let Some(text) = unpack(data) {
        if !text.contains('\0') {
            assert_eq!(unpack(&pack(&text)).unwrap(), text);
        }
    }
});
