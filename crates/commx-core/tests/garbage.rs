//! Random and damaged input for everything that reads bytes from other people.
//! `fuzz/` digs deeper; this runs with every test run.

use commx_core::chain::{Body, Chain, Payload};
use commx_core::identity::Identity;
use commx_core::invite::Invite;
use commx_core::room::{KillMode, MemberInfo, RoomConfig};
use commx_core::wire::{decode, encode, Caps, WireMsg};
use commx_core::{photo, text};
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};

/// Flip, cut, repeat or insert a few bytes.
fn damage(rng: &mut StdRng, b: &[u8]) -> Vec<u8> {
    let mut b = b.to_vec();
    for _ in 0..rng.gen_range(1..4) {
        let at = rng.gen_range(0..=b.len());
        match rng.gen_range(0..4) {
            0 if at < b.len() => b[at] = rng.gen(),
            1 => b.truncate(at),
            2 => b.insert(at, [0, 0xFF, 0x80, 0x7F][rng.gen_range(0..4)]),
            _ => b.extend_from_within(at..),
        }
    }
    b
}

#[test]
fn damaged_messages_never_panic() {
    let rng = &mut StdRng::seed_from_u64(1);
    let me = Identity::generate("ana");
    let member = MemberInfo { name: "ana".into(), id: me.public() };
    let cfg = RoomConfig::new("lab", KillMode::HostOnly, 15);
    let mut chain = Chain::genesis([1; 16], me.public().sign_pk, &cfg);
    let p = Payload::new(&me, &chain, 0, Body::Msg { nonce: [2; 24], ct: vec![3; 40] });
    let msgs = [
        WireMsg::JoinReq {
            caps: Caps::OURS,
            room_id: [1; 16],
            token: [2; 16],
            member: member.clone(),
            sig: vec![0; 64],
        },
        WireMsg::Submit(p.clone()),
        WireMsg::Block(chain.append(&me, p)),
        WireMsg::HostProof { host: member, sig: vec![0; 64] },
        WireMsg::TunnelOpen { room_id: [1; 16], tunnel: [2; 16], peer: [3; 32], data: vec![4; 50] },
        WireMsg::TunnelCredit { room_id: [1; 16], tunnel: [2; 16], peer: [3; 32], bytes: 70_000 },
    ];
    for m in &msgs {
        let good = encode(m);
        for _ in 0..5_000 {
            if let Ok(m) = decode(&damage(rng, &good)) {
                decode(&encode(&m)).unwrap();
            }
        }
    }
    for _ in 0..20_000 {
        let mut b = vec![0; rng.gen_range(0..200)];
        rng.fill_bytes(&mut b);
        let _ = decode(&b);
        let _ = photo::strip(&b);
        let s = String::from_utf8_lossy(&b);
        assert!(Invite::decode(&format!("cx1:{s}")).is_err());
        let name = text::safe_file_name(&s);
        assert!(!name.is_empty() && !name.contains(['/', '\\', '\0']) && !name.starts_with('.'));
    }
}

/// Random rooms: whatever is said by whomever, honest members agree with the
/// host, and one changed, dropped, repeated or swapped block is noticed.
#[test]
fn every_kind_of_tampering_is_noticed() {
    for seed in 0..60 {
        let rng = &mut StdRng::seed_from_u64(seed);
        let ids: Vec<Identity> = (0..4).map(|i| Identity::generate(format!("m{i}"))).collect();
        let cfg = RoomConfig::new("lab", KillMode::HostOnly, 15);
        let new = || Chain::genesis([9; 16], ids[0].public().sign_pk, &cfg);
        let mut views: Vec<Chain> = (0..4).map(|_| new()).collect();
        let mut blocks = Vec::new();
        for i in 0..rng.gen_range(3..15u8) {
            let who = rng.gen_range(0..4);
            let body = Body::Msg { nonce: [i; 24], ct: vec![rng.gen(); rng.gen_range(16..80)] };
            let p = Payload::new(&ids[who], &views[who], 0, body);
            views[0].check_payload(&p).unwrap();
            let b = views[0].append(&ids[0], p);
            views[1..].iter_mut().for_each(|v| v.verify_append(&b).unwrap());
            blocks.push(b);
        }
        assert!(views.iter().all(|v| v.head == views[0].head));

        let at = rng.gen_range(0..blocks.len() - 1);
        let mut bad = blocks.clone();
        match rng.gen_range(0..5) {
            0 => drop(bad.remove(at)),
            1 => bad.swap(at, at + 1),
            2 => bad.insert(at, blocks[at].clone()),
            3 => bad[at].payload.ts_min ^= 1,
            _ => bad[at].host_sig[rng.gen_range(0..64)] ^= 1 << rng.gen_range(0..8),
        }
        let mut victim = new();
        assert!(bad.iter().any(|b| victim.verify_append(b).is_err()), "seed {seed}");
    }
}
