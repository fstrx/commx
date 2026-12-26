//! Radio links: something that broadcasts packets and hears them.
//!
//! - `rnode:` a LoRa RNode on USB serial (raw LoRa, one hop).
//! - `udp:` UDP datagrams to a fixed set of peers with optional loss, to
//!   run the whole profile on one machine.

use anyhow::{anyhow, bail, Context, Result};
use std::net::SocketAddr;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::airtime::LoRa;
use crate::packet::MTU;
use crate::rnode;

/// Usual limits for unlicensed LoRa in one part of the world. A starting point:
/// rules differ by country and change, and whoever transmits answers for it.
#[derive(Debug, PartialEq)]
pub struct Region {
    pub name: &'static str,
    /// Band the whole signal has to stay in.
    pub lo_hz: u32,
    pub hi_hz: u32,
    pub freq_hz: u32,
    pub bw_hz: u32,
    pub max_txp_dbm: u8,
    /// Most of the time this node may transmit, in percent.
    pub duty_pct: f64,
}

pub const REGIONS: &[Region] = &[
    // The 869.4-869.65 MHz sub-band: 10% duty cycle, 500 mW.
    Region {
        name: "eu868",
        lo_hz: 869_400_000,
        hi_hz: 869_650_000,
        freq_hz: 869_525_000,
        bw_hz: 125_000,
        max_txp_dbm: 22,
        duty_pct: 10.0,
    },
    // On one frequency, without hopping, these want at least 500 kHz.
    Region {
        name: "us915",
        lo_hz: 902_000_000,
        hi_hz: 928_000_000,
        freq_hz: 914_000_000,
        bw_hz: 500_000,
        max_txp_dbm: 22,
        duty_pct: 10.0,
    },
    Region {
        name: "au915",
        lo_hz: 915_000_000,
        hi_hz: 928_000_000,
        freq_hz: 921_000_000,
        bw_hz: 500_000,
        max_txp_dbm: 22,
        duty_pct: 10.0,
    },
    Region {
        name: "in865",
        lo_hz: 865_000_000,
        hi_hz: 867_000_000,
        freq_hz: 866_000_000,
        bw_hz: 125_000,
        max_txp_dbm: 22,
        duty_pct: 10.0,
    },
];

impl Region {
    fn check(&self, freq_hz: u32, lora: &LoRa, txp_dbm: u8) -> Result<()> {
        let half = lora.bw_hz / 2;
        if freq_hz.saturating_sub(half) < self.lo_hz || freq_hz.saturating_add(half) > self.hi_hz {
            bail!(
                "{freq_hz} Hz with {} Hz bandwidth leaves the {} band ({}-{} Hz)",
                lora.bw_hz,
                self.name,
                self.lo_hz,
                self.hi_hz
            );
        }
        if lora.bw_hz < self.bw_hz && self.bw_hz == 500_000 {
            bail!("{} needs bw=500000 on a fixed frequency", self.name);
        }
        if txp_dbm > self.max_txp_dbm {
            bail!("txp={txp_dbm} is over the {} dBm limit for {}", self.max_txp_dbm, self.name);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum LinkSpec {
    /// `rnode:/dev/ttyACM0,region=eu868` or `rnode:COM3,freq=869525000`, then any of
    /// `[,sf=9][,bw=125000][,cr=5][,txp=14]`
    Rnode { path: String, freq_hz: u32, lora: LoRa, txp_dbm: u8, region: Option<&'static Region> },
    /// `udp:127.0.0.1:4801,peer=127.0.0.1:4802[,peer=...][,loss=0.2][,sf=9][,bw=125000]`
    Udp { bind: SocketAddr, peers: Vec<SocketAddr>, loss: f64, lora: LoRa },
}

impl LinkSpec {
    pub fn parse(s: &str) -> Result<Self> {
        let (scheme, rest) = s
            .split_once(':')
            .ok_or_else(|| anyhow!("radio link must start with rnode: or udp:"))?;
        let mut parts = rest.split(',');
        let target = parts
            .next()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| anyhow!("radio link needs a device or address"))?;
        let parts: Vec<&str> = parts.collect();
        let mut region = None;
        if let Some(name) = parts.iter().find_map(|p| p.strip_prefix("region=")) {
            region = Some(REGIONS.iter().find(|r| r.name == name).ok_or_else(|| {
                let known: Vec<&str> = REGIONS.iter().map(|r| r.name).collect();
                anyhow!("unknown region '{name}' (known: {})", known.join(", "))
            })?);
        }
        let mut lora = LoRa::default();
        if let Some(r) = region {
            lora.bw_hz = r.bw_hz;
        }
        let (mut freq, mut txp, mut loss, mut peers) = (None, 14u8, 0.0f64, Vec::new());
        for kv in parts {
            let (k, v) = kv.split_once('=').ok_or_else(|| anyhow!("bad radio option '{kv}'"))?;
            let bad = || anyhow!("bad value for radio option '{k}'");
            match k {
                "region" => {}
                "freq" => freq = Some(v.parse::<u32>().map_err(|_| bad())?),
                "sf" => lora.sf = v.parse().map_err(|_| bad())?,
                "bw" => lora.bw_hz = v.parse().map_err(|_| bad())?,
                "cr" => lora.cr = v.parse().map_err(|_| bad())?,
                "txp" => txp = v.parse().map_err(|_| bad())?,
                "loss" => loss = v.parse().map_err(|_| bad())?,
                "peer" => peers.push(v.parse().map_err(|_| bad())?),
                _ => bail!("unknown radio option '{k}'"),
            }
        }
        if !lora.valid() {
            bail!("LoRa settings out of range (sf 7-12, cr 5-8, bw 7800-500000)");
        }
        match scheme {
            "rnode" => {
                // No default: the legal frequency depends on where you are.
                let freq_hz = freq.or(region.map(|r| r.freq_hz)).ok_or_else(|| {
                    anyhow!("rnode: needs region=<name> (such as eu868) or freq=<Hz>")
                })?;
                if let Some(r) = region {
                    r.check(freq_hz, &lora, txp)?;
                }
                Ok(LinkSpec::Rnode { path: target.into(), freq_hz, lora, txp_dbm: txp, region })
            }
            "udp" => {
                if !(0.0..1.0).contains(&loss) {
                    bail!("loss must be in [0, 1)");
                }
                Ok(LinkSpec::Udp {
                    bind: target.parse().context("udp: bind address")?,
                    peers,
                    loss,
                    lora,
                })
            }
            _ => bail!("unknown radio link '{scheme}' (rnode: or udp:)"),
        }
    }

    /// Airtime share to use when nobody says otherwise, in percent.
    pub fn default_budget_pct(&self) -> f64 {
        match self {
            LinkSpec::Rnode { region: Some(r), .. } => r.duty_pct,
            _ => 1.0,
        }
    }

    pub fn lora(&self) -> LoRa {
        match self {
            LinkSpec::Rnode { lora, .. } | LinkSpec::Udp { lora, .. } => *lora,
        }
    }
}

/// An open link: packets to broadcast in, packets heard out.
pub struct Link {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
    /// News about the device itself, for people.
    pub notices: mpsc::Receiver<String>,
}

pub async fn open(spec: &LinkSpec) -> Result<Link> {
    match spec {
        LinkSpec::Udp { bind, peers, loss, .. } => open_udp(*bind, peers.clone(), *loss).await,
        LinkSpec::Rnode { path, freq_hz, lora, txp_dbm, .. } => {
            let cfg = crate::kiss::RnodeConfig {
                freq_hz: *freq_hz,
                bw_hz: lora.bw_hz,
                sf: lora.sf,
                cr: lora.cr,
                txp_dbm: *txp_dbm,
            };
            let (path, lora) = (path.clone(), *lora);
            // Checking the device takes up to a few seconds of waiting.
            tokio::task::spawn_blocking(move || {
                rnode::start(Box::new(move || rnode::open_port(&path)), cfg, lora)
            })
            .await?
        }
    }
}

async fn open_udp(bind: SocketAddr, peers: Vec<SocketAddr>, loss: f64) -> Result<Link> {
    let sock = std::sync::Arc::new(
        UdpSocket::bind(bind).await.with_context(|| format!("radio udp bind {bind}"))?,
    );
    let (tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    let (in_tx, rx) = mpsc::channel::<Vec<u8>>(256);
    let s = sock.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        // The air is shared: anyone may transmit, so every sender is heard.
        while let Ok((n, _)) = s.recv_from(&mut buf).await {
            if n > MTU {
                continue;
            }
            if in_tx.send(buf[..n].to_vec()).await.is_err() {
                break;
            }
        }
    });
    let to = peers;
    tokio::spawn(async move {
        while let Some(pkt) = out_rx.recv().await {
            for p in &to {
                if loss == 0.0 || rand::random::<f64>() >= loss {
                    let _ = sock.send_to(&pkt, p).await;
                }
            }
        }
    });
    Ok(Link { tx, rx, notices: mpsc::channel(1).1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_specs() {
        let s = LinkSpec::parse("rnode:/dev/ttyACM0,freq=869525000,sf=7").unwrap();
        assert_eq!(
            s,
            LinkSpec::Rnode {
                path: "/dev/ttyACM0".into(),
                freq_hz: 869_525_000,
                lora: LoRa { sf: 7, ..LoRa::default() },
                txp_dbm: 14,
                region: None,
            }
        );
        assert!(LinkSpec::parse("rnode:/dev/ttyACM0").is_err(), "frequency is required");
        for r in REGIONS {
            let s = LinkSpec::parse(&format!("rnode:COM3,region={}", r.name)).unwrap();
            assert_eq!(s.default_budget_pct(), r.duty_pct);
        }
        for bad in [
            "region=mars",
            "region=eu868,freq=915000000",
            "region=eu868,bw=500000",
            "region=eu868,txp=30",
            "region=us915,bw=125000",
            "freq=869400000,region=eu868",
        ] {
            assert!(LinkSpec::parse(&format!("rnode:x,{bad}")).is_err(), "{bad}");
        }
        let u =
            LinkSpec::parse("udp:127.0.0.1:4801,peer=127.0.0.1:4802,peer=127.0.0.1:4803,loss=0.25")
                .unwrap();
        let LinkSpec::Udp { peers, loss, .. } = u else { panic!() };
        assert_eq!((peers.len(), loss), (2, 0.25));
        assert!(LinkSpec::parse("udp:127.0.0.1:1,sf=13").is_err());
        assert!(LinkSpec::parse("tcp:1.2.3.4:5").is_err());
    }

    #[tokio::test]
    async fn udp_link_carries_packets() {
        let a: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let sa = std::net::UdpSocket::bind(a).unwrap();
        let sb = std::net::UdpSocket::bind(a).unwrap();
        let (pa, pb) = (sa.local_addr().unwrap(), sb.local_addr().unwrap());
        drop((sa, sb));
        let la = open_udp(pa, vec![pb], 0.0).await.unwrap();
        let mut lb = open_udp(pb, vec![pa], 0.0).await.unwrap();
        la.tx.send(b"over the air".to_vec()).await.unwrap();
        let got =
            tokio::time::timeout(std::time::Duration::from_secs(5), lb.rx.recv()).await.unwrap();
        assert_eq!(got.as_deref(), Some(&b"over the air"[..]));
    }
}
