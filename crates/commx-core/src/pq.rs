//! Hybrid post-quantum key agreement for node-to-node channels (SPEC §7.1).
//!
//! The Noise XX handshake gives an X25519 key agreement. On top of it, the
//! initiator sends an ephemeral ML-KEM-768 public key in message 1, and the
//! responder encapsulates to it inside the encrypted message 2. The channel
//! keys are then derived from both: the X25519-protected random payloads and
//! the ML-KEM shared secret. Recording the traffic and later breaking X25519
//! (with a quantum computer) isn't enough; neither is breaking ML-KEM alone.

use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768KeyPair, MlKem768PublicKey};
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

/// ML-KEM-768 public (encapsulation) key.
pub const KEM_PK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext.
pub const KEM_CT_LEN: usize = 1088;

/// An ephemeral ML-KEM-768 key pair, used for one handshake and dropped.
/// It lives on the heap, which the zero-on-free allocator wipes.
pub struct KemKeyPair(Box<MlKem768KeyPair>);

impl KemKeyPair {
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 64]);
        OsRng.fill_bytes(&mut seed[..]);
        Self(Box::new(mlkem768::generate_key_pair(*seed)))
    }

    pub fn public_bytes(&self) -> &[u8; KEM_PK_LEN] {
        self.0.public_key().as_slice()
    }

    /// The shared secret for a peer's ciphertext. ML-KEM never fails here:
    /// a bad ciphertext yields a pseudorandom secret ("implicit rejection"),
    /// so the channel simply won't decrypt.
    pub fn decapsulate(&self, ct: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let ct: [u8; KEM_CT_LEN] = ct.try_into().ok()?;
        let ct = MlKem768Ciphertext::from(ct);
        Some(Zeroizing::new(mlkem768::decapsulate(self.0.private_key(), &ct)))
    }
}

/// Encapsulate to a peer's public key. `None` if the key is malformed.
pub fn encapsulate(pk: &[u8]) -> Option<([u8; KEM_CT_LEN], Zeroizing<[u8; 32]>)> {
    let pk: [u8; KEM_PK_LEN] = pk.try_into().ok()?;
    let pk = MlKem768PublicKey::from(pk);
    if !mlkem768::validate_public_key(&pk) {
        return None;
    }
    let mut rand = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut rand[..]);
    let (ct, ss) = mlkem768::encapsulate(&pk, *rand);
    Some((*ct.as_slice(), Zeroizing::new(ss)))
}

/// Keys for one channel, derived from the whole hybrid handshake.
pub struct ChannelKeys {
    /// For keys outside Noise (the UDP voice path).
    pub secret: Zeroizing<[u8; 32]>,
    /// Noise transport key for initiator → responder.
    pub i2r: Zeroizing<[u8; 32]>,
    /// Noise transport key for responder → initiator.
    pub r2i: Zeroizing<[u8; 32]>,
}

/// What sets the keys of one kind of channel apart from another's.
pub struct Labels {
    pub secret: &'static str,
    pub i2r: &'static str,
    pub r2i: &'static str,
}

/// A connection between two nodes.
pub const LINK: Labels = Labels {
    secret: "commx channel secret v3",
    i2r: "commx channel i2r v3",
    r2i: "commx channel r2i v3",
};

/// `h` is the Noise handshake hash (public: it binds the transcript, which
/// includes the ML-KEM public key and ciphertext). `responder_rand` and
/// `initiator_rand` travelled encrypted under X25519-derived keys; `kem_ss`
/// never travelled at all.
pub fn derive_keys(
    labels: &Labels,
    h: &[u8],
    responder_rand: &[u8],
    initiator_rand: &[u8],
    kem_ss: &[u8; 32],
) -> ChannelKeys {
    let mut hasher = blake3::Hasher::new_derive_key(labels.secret);
    hasher.update(h);
    hasher.update(responder_rand);
    hasher.update(initiator_rand);
    hasher.update(kem_ss);
    let secret = Zeroizing::new(*hasher.finalize().as_bytes());
    let i2r = Zeroizing::new(blake3::derive_key(labels.i2r, &secret[..]));
    let r2i = Zeroizing::new(blake3::derive_key(labels.r2i, &secret[..]));
    ChannelKeys { secret, i2r, r2i }
}

/// [`derive_keys`] for a connection between two nodes.
pub fn channel_keys(
    h: &[u8],
    responder_rand: &[u8],
    initiator_rand: &[u8],
    kem_ss: &[u8; 32],
) -> ChannelKeys {
    derive_keys(&LINK, h, responder_rand, initiator_rand, kem_ss)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kem_round_trip() {
        let kp = KemKeyPair::generate();
        let (ct, ss) = encapsulate(kp.public_bytes()).unwrap();
        assert_eq!(*kp.decapsulate(&ct).unwrap(), *ss);
        // A different key pair gets a different (implicitly rejected) secret.
        let other = KemKeyPair::generate();
        assert_ne!(*other.decapsulate(&ct).unwrap(), *ss);
    }

    #[test]
    fn malformed_inputs_are_refused() {
        assert!(encapsulate(&[0u8; 10]).is_none());
        assert!(encapsulate(&[0xffu8; KEM_PK_LEN]).is_none(), "out-of-range coefficients");
        assert!(KemKeyPair::generate().decapsulate(&[0u8; 10]).is_none());
    }

    #[test]
    fn every_input_moves_every_key() {
        let base = channel_keys(b"h", &[1; 32], &[2; 32], &[3; 32]);
        for k in [
            channel_keys(b"x", &[1; 32], &[2; 32], &[3; 32]),
            channel_keys(b"h", &[9; 32], &[2; 32], &[3; 32]),
            channel_keys(b"h", &[1; 32], &[9; 32], &[3; 32]),
            channel_keys(b"h", &[1; 32], &[2; 32], &[9; 32]),
        ] {
            assert_ne!(*k.secret, *base.secret);
            assert_ne!(*k.i2r, *base.i2r);
            assert_ne!(*k.r2i, *base.r2i);
        }
        assert_ne!(*base.i2r, *base.r2i);
    }
}
