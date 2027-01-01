//! commx in the browser: a room *member* compiled to WebAssembly.
//!
//! The page is served by the room's host (`commxd --web`), connects back to
//! it over a WebSocket on the same origin, and speaks the normal commx wire
//! protocol: Noise_XX, signed hash chain, sealed room keys. The invite rides
//! in the URL fragment, which browsers never send to any server.
//!
//! Limits, by the nature of browsers: members only (a page can't accept
//! connections), RAM-only identity, and closing the tab is a node drop.

mod media;
pub mod member;

pub use member::Member;

#[cfg(target_arch = "wasm32")]
mod js {
    use super::Member;
    use wasm_bindgen::prelude::*;

    /// JS handle. Every call returns or queues data; the page moves bytes
    /// between this and the WebSocket.
    #[wasm_bindgen]
    pub struct WebMember {
        inner: Member,
    }

    #[wasm_bindgen]
    impl WebMember {
        #[wasm_bindgen(constructor)]
        /// `password`: for `cx2:` invites; empty string for none.
        pub fn new(invite: &str, alias: &str, password: &str) -> Result<WebMember, JsError> {
            Member::new(invite, alias, (!password.is_empty()).then_some(password))
                .map(|inner| WebMember { inner })
                .map_err(|e| JsError::new(&format!("{e:#}")))
        }

        /// Does this invite (`cx2:`) need a password?
        pub fn needs_password(invite: &str) -> bool {
            commx_core::invite::Invite::decode(invite).is_ok_and(|i| i.password)
        }

        pub fn fingerprint(&self) -> String {
            self.inner.fingerprint()
        }

        /// Bytes to send over the WebSocket (may be empty): control frames,
        /// plus queued voice if `media`, plus file chunks up to about
        /// `bulk_budget` bytes. Send them right away, in this order.
        pub fn outgoing(&mut self, media: bool, bulk_budget: u32) -> Vec<u8> {
            self.inner.take(media, bulk_budget as usize)
        }

        pub fn bulk_pending(&self) -> bool {
            self.inner.bulk_pending()
        }

        /// False: not sent, because it may say where and when it was made.
        pub fn send_file(
            &mut self,
            name: &str,
            data: Vec<u8>,
            as_is: bool,
        ) -> Result<bool, JsError> {
            self.inner.send_file(name, data, as_is).map_err(|e| JsError::new(&format!("{e:#}")))
        }

        /// Verified contents of file `no` (undefined until it's ready).
        pub fn file_bytes(&self, no: u32) -> Option<Vec<u8>> {
            self.inner.file_bytes(no)
        }

        pub fn file_name(&self, no: u32) -> Option<String> {
            self.inner.file_name(no)
        }

        pub fn start_call(&mut self) -> Result<(), JsError> {
            self.inner.start_call().map_err(|e| JsError::new(&format!("{e:#}")))
        }

        pub fn set_in_call(&mut self, joined: bool) -> Result<(), JsError> {
            self.inner.set_in_call(joined).map_err(|e| JsError::new(&format!("{e:#}")))
        }

        /// One 20 ms Opus packet from the microphone.
        pub fn send_voice(&mut self, opus: &[u8]) -> Result<(), JsError> {
            self.inner.send_voice(opus).map_err(|e| JsError::new(&format!("{e:#}")))
        }

        /// Received frames, packed `[u8 name_len][name][u64 seq][u16 len][opus]`.
        pub fn voice(&mut self) -> Vec<u8> {
            self.inner.take_voice()
        }

        /// Feed bytes received from the WebSocket.
        pub fn receive(&mut self, data: &[u8]) {
            self.inner.on_bytes(data);
        }

        pub fn closed(&mut self) {
            self.inner.on_close();
        }

        /// JSON array of UI events since the last call.
        pub fn events(&mut self) -> String {
            serde_json::to_string(&self.inner.take_events()).unwrap_or_else(|_| "[]".into())
        }

        /// `reply_to`: id of the line this answers, 0 for none.
        pub fn send_text(&mut self, text: &str, reply_to: f64) -> Result<(), JsError> {
            let to = (reply_to > 0.0).then_some(reply_to as u64);
            self.inner.send_text(text, to).map_err(|e| JsError::new(&format!("{e:#}")))
        }

        pub fn react(&mut self, id: f64, emoji: &str) -> Result<(), JsError> {
            self.inner.react(id as u64, emoji).map_err(|e| JsError::new(&format!("{e:#}")))
        }

        pub fn edit(&mut self, id: f64, text: &str) -> Result<(), JsError> {
            self.inner.edit(id as u64, text).map_err(|e| JsError::new(&format!("{e:#}")))
        }

        pub fn delete_line(&mut self, id: f64) -> Result<(), JsError> {
            self.inner.delete(id as u64).map_err(|e| JsError::new(&format!("{e:#}")))
        }

        /// Call about once a second.
        pub fn tick(&mut self) {
            self.inner.tick();
        }

        pub fn leave(&mut self) {
            self.inner.leave();
        }
    }
}
