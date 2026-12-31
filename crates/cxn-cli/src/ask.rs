//! What the commands say to the node running in the background: one request
//! per connection, a line of JSON each way.

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

#[derive(Debug, Serialize, Deserialize)]
pub enum Ask {
    // Is it ready? It has its socket a little before that.
    Up,
    New(New),
    OpenPort,
    Join { invite: String, alias: String, call: Option<String>, direct: bool, show_ip: bool },
    Invite { net: Option<String>, uses: Option<u32>, secs: Option<u64> },
    Let { name: String, net: Option<String>, yes: bool },
    Remove { who: String, ban: bool },
    Leave { net: String },
    Rename { net: String, to: String },
    Direct { net: Option<String>, yes: bool, show_ip: bool },
    List { who: Option<String>, long: bool },
    Verify { who: String, matches: Option<bool> },
    Expose(Expose),
    Unexpose { port: u16, net: Option<String>, udp: bool },
    Map { target: String, local: Option<u16>, udp: Option<Life> },
    Open { target: String },
    Who { port: u16, udp: bool },
    Env,
    Watch,
    Stop,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct New {
    pub name: String,
    pub alias: String,
    pub approve: bool,
    pub any_member_ends_it: bool,
    pub direct: bool,
    pub show_ip: bool,
    pub open_port: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Expose {
    pub port: u16,
    pub name: Option<String>,
    pub remote: Option<u16>,
    pub to: Vec<String>,
    pub net: Option<String>,
    pub elsewhere: Option<String>,
    pub udp: Option<Life>,
}

/// Milliseconds: how long a datagram is worth having.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Life(pub u16);

impl Life {
    pub fn parse(s: &str) -> Result<Self, String> {
        let known = cxn::Life::ALL.map(|l| l.time().as_millis().to_string());
        let ok = known.iter().any(|k| k == s).then(|| s.parse().ok()).flatten();
        ok.map(Self).ok_or_else(|| format!("one of {}", known.join(", ")))
    }

    pub fn get(self) -> cxn::Life {
        let same = |l: &cxn::Life| l.time().as_millis() == self.0 as u128;
        cxn::Life::ALL.into_iter().find(same).unwrap_or_default()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Answer {
    /// The result, for stdout.
    Say(String),
    /// A proxy for a browser listens here, and this is the page to start at.
    Browse {
        proxy: SocketAddr,
        page: String,
        site: String,
    },
    /// By the way, for stderr.
    Note(String),
    Fail(String),
    Done,
}
