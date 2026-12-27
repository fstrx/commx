//! The handshake behind every encrypted channel (SPEC §7.1), and the ciphers
//! that come out of it. No I/O here: links run it over a socket, tunnels
//! inside the messages of a link.

use anyhow::{anyhow, bail, Result};
use commx_core::pq::{self, KemKeyPair, Labels, KEM_CT_LEN};
use commx_core::secmem::Locked;
use commx_core::wire::{
    HANDSHAKE_MSG1_PAYLOAD, HANDSHAKE_MSG2_PAYLOAD, HANDSHAKE_MSG3_PAYLOAD, HANDSHAKE_SECRET_LEN,
    REKEY_EVERY,
};
use rand::{rngs::OsRng, RngCore};
use std::sync::{Arc, Mutex, MutexGuard};
use zeroize::Zeroizing;

const PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
pub(crate) const MAX_NOISE_MSG: usize = 65535;
pub(crate) const TAG_LEN: usize = 16;

fn unexpected() -> anyhow::Error {
    anyhow!("unexpected handshake payload (peer runs another commx version?)")
}

/// Three messages, the initiator's first:
///
/// XX: -> e ; <- e, ee, s, es ; -> s, se
///
/// 1 carries the initiator's ML-KEM public key, in the clear but bound into
/// the transcript. 2: the responder's 32 random bytes and the ML-KEM
/// ciphertext, encrypted. 3: the initiator's 32 random bytes, encrypted.
pub(crate) struct Handshake {
    hs: Box<snow::HandshakeState>,
    initiator: bool,
    step: u8,
    mine: Zeroizing<[u8; HANDSHAKE_SECRET_LEN]>,
    theirs: Zeroizing<[u8; HANDSHAKE_SECRET_LEN]>,
    /// Initiator: an ephemeral ML-KEM key pair for this handshake only.
    kem: Option<KemKeyPair>,
    /// Responder: the ciphertext it sends back in message 2.
    kem_ct: Option<[u8; KEM_CT_LEN]>,
    kem_ss: Option<Zeroizing<[u8; 32]>>,
}

impl Handshake {
    pub fn new(initiator: bool, prologue: &[u8]) -> Result<Self> {
        // A new key every time. Nobody relies on it (identities are proven by
        // signing the handshake hash), and one that stayed the same would let
        // anyone who meets us twice, under two aliases, tell we're one person.
        let key = Zeroizing::new(snow::Builder::new(PARAMS.parse()?).generate_keypair()?.private);
        let b = snow::Builder::new(PARAMS.parse()?).prologue(prologue).local_private_key(&key);
        let hs = Box::new(if initiator { b.build_initiator()? } else { b.build_responder()? });
        let mut mine = Zeroizing::new([0u8; HANDSHAKE_SECRET_LEN]);
        OsRng.fill_bytes(&mut mine[..]);
        Ok(Self {
            hs,
            initiator,
            step: 0,
            mine,
            theirs: Zeroizing::new([0u8; HANDSHAKE_SECRET_LEN]),
            kem: initiator.then(KemKeyPair::generate),
            kem_ct: None,
            kem_ss: None,
        })
    }

    pub fn finished(&self) -> bool {
        self.step == 3
    }

    /// Is the next message ours to write?
    pub fn our_turn(&self) -> bool {
        !self.finished() && self.step.is_multiple_of(2) == self.initiator
    }

    pub fn write(&mut self) -> Result<Vec<u8>> {
        if !self.our_turn() {
            bail!("handshake out of turn");
        }
        let mut payload = Zeroizing::new(Vec::new());
        match self.step {
            0 => {
                payload.extend_from_slice(self.kem.as_ref().ok_or_else(unexpected)?.public_bytes())
            }
            1 => {
                payload.extend_from_slice(&self.mine[..]);
                payload.extend_from_slice(&self.kem_ct.ok_or_else(unexpected)?);
            }
            _ => payload.extend_from_slice(&self.mine[..]),
        }
        let mut out = vec![0u8; payload.len() + 256];
        let n = self.hs.write_message(&payload, &mut out)?;
        out.truncate(n);
        self.step += 1;
        Ok(out)
    }

    pub fn read(&mut self, msg: &[u8]) -> Result<()> {
        if self.finished() || self.our_turn() {
            bail!("handshake out of turn");
        }
        let mut buf = Zeroizing::new(vec![0u8; msg.len()]);
        let n = self.hs.read_message(msg, &mut buf)?;
        match (self.step, n) {
            (0, HANDSHAKE_MSG1_PAYLOAD) => {
                let (ct, ss) = pq::encapsulate(&buf[..n])
                    .ok_or_else(|| anyhow!("peer sent a bad ML-KEM key"))?;
                self.kem_ct = Some(ct);
                self.kem_ss = Some(ss);
            }
            (1, HANDSHAKE_MSG2_PAYLOAD) => {
                self.theirs.copy_from_slice(&buf[..HANDSHAKE_SECRET_LEN]);
                let kp = self.kem.as_ref().ok_or_else(unexpected)?;
                self.kem_ss =
                    Some(kp.decapsulate(&buf[HANDSHAKE_SECRET_LEN..n]).ok_or_else(unexpected)?);
            }
            (2, HANDSHAKE_MSG3_PAYLOAD) => self.theirs.copy_from_slice(&buf[..n]),
            _ => return Err(unexpected()),
        }
        self.step += 1;
        Ok(())
    }

    pub fn finish(self, labels: &Labels) -> Result<Session> {
        if !self.finished() || !self.hs.is_handshake_finished() {
            bail!("noise handshake incomplete");
        }
        let hash = self.hs.get_handshake_hash().to_vec();
        let (resp, init) =
            if self.initiator { (&self.theirs, &self.mine) } else { (&self.mine, &self.theirs) };
        let kem_ss = self.kem_ss.ok_or_else(unexpected)?;
        let keys = pq::derive_keys(labels, &hash, &resp[..], &init[..], &kem_ss);
        let secret = Locked::from_bytes(&keys.secret);
        let mut cipher = self.hs.into_stateless_transport_mode()?;
        // Replace Noise's X25519-only keys with the hybrid ones.
        cipher.rekey_manually(Some(&keys.i2r[..]), Some(&keys.r2i[..]));
        let noise: Noise = Arc::new(Mutex::new(cipher));
        Ok(Session {
            sealer: Sealer { noise: noise.clone(), nonce: 0 },
            opener: Opener { noise, nonce: 0 },
            hash,
            secret,
        })
    }
}

pub(crate) struct Session {
    pub sealer: Sealer,
    pub opener: Opener,
    /// Unique per channel; aliases sign it to prove who's on the other end.
    /// Public: anyone who saw the handshake can compute it.
    pub hash: Vec<u8>,
    /// Known only to the two ends (see `pq::derive_keys`).
    pub secret: Locked<32>,
}

/// Both directions share the cipher states; each re-keys only its own.
type Noise = Arc<Mutex<snow::StatelessTransportState>>;

fn noise(n: &Noise) -> MutexGuard<'_, snow::StatelessTransportState> {
    n.lock().unwrap_or_else(|e| e.into_inner())
}

/// Encrypts one direction. Frames are counted, so none can be left out,
/// repeated or moved.
pub(crate) struct Sealer {
    noise: Noise,
    nonce: u64,
}

impl Sealer {
    pub fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0u8; plain.len() + TAG_LEN];
        let mut nz = noise(&self.noise);
        let n = nz.write_message(self.nonce, plain, &mut out)?;
        self.nonce += 1;
        if self.nonce.is_multiple_of(REKEY_EVERY) {
            nz.rekey_outgoing();
        }
        out.truncate(n);
        Ok(out)
    }
}

pub(crate) struct Opener {
    noise: Noise,
    nonce: u64,
}

impl Opener {
    pub fn open(&mut self, frame: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut plain = Zeroizing::new(vec![0u8; frame.len()]);
        let mut nz = noise(&self.noise);
        let n = nz.read_message(self.nonce, frame, &mut plain)?;
        self.nonce += 1;
        if self.nonce.is_multiple_of(REKEY_EVERY) {
            nz.rekey_incoming();
        }
        plain.truncate(n);
        Ok(plain)
    }
}
