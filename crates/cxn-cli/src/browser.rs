//! A browser that reaches cxn and nothing else (CXN.md §8.1).
//!
//! It gets a profile of its own, and sends everything through the node's
//! proxy, which only leads to websites of members. Those have no other way
//! into the browser: if it ignored these settings, it would show nothing,
//! rather than show a member's page without the lock.

use anyhow::{bail, Context, Result};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Chrome,
    Firefox,
}

pub struct Browser {
    path: PathBuf,
    kind: Kind,
}

/// A running one. Closing it deletes all it kept.
pub struct Window {
    child: Child,
    profile: PathBuf,
}

#[cfg(target_os = "macos")]
const KNOWN: &[&str] = &[
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Firefox.app/Contents/MacOS/firefox",
];
#[cfg(windows)]
const KNOWN: &[&str] = &[
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Mozilla Firefox\firefox.exe",
];
#[cfg(not(any(target_os = "macos", windows)))]
const KNOWN: &[&str] = &[
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "brave-browser",
    "microsoft-edge",
    "firefox",
];

/// With this policy WebRTC sends nothing that doesn't go through the proxy,
/// which carries no UDP. So: nothing.
const NO_UDP: &str = "disable_non_proxied_udp";

impl Browser {
    pub fn find(given: Option<PathBuf>) -> Result<Self> {
        let path = match given {
            Some(p) => locate(&p).with_context(|| format!("no browser at {}", p.display()))?,
            None => KNOWN.iter().find_map(|p| locate(Path::new(p))).context(
                "no browser found that can be locked down. Chrome (or one built on it) and \
                 Firefox can; --browser says where yours is",
            )?,
        };
        let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        if name.contains("safari") {
            bail!("Safari can't be locked down for this");
        }
        let kind = if name.contains("firefox") { Kind::Firefox } else { Kind::Chrome };
        Ok(Self { path, kind })
    }

    pub fn name(&self) -> String {
        self.path.file_stem().unwrap_or_default().to_string_lossy().into_owned()
    }

    pub fn open(&self, dir: &Path, proxy: SocketAddr, page: &str) -> Result<Window> {
        let profiles = dir.join("browsers");
        sweep(&profiles);
        let profile = profiles.join(std::process::id().to_string());
        std::fs::create_dir_all(&profile)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o700))?;
        }
        for (file, text) in files(self.kind, proxy) {
            let at = profile.join(file);
            std::fs::create_dir_all(at.parent().unwrap_or(&profile))?;
            std::fs::write(at, text)?;
        }
        let mut c = Command::new(&self.path);
        c.args(arguments(self.kind, &profile, proxy)).args(extra()).arg(page);
        c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        // These would get around some of what we set.
        for v in ["MOZ_REMOTE_SETTINGS_DEVTOOLS", "XRE_PROFILE_PATH", "SSLKEYLOGFILE"] {
            c.env_remove(v);
        }
        // With all its helpers in one group, none is left behind.
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut c, 0);
        match c.spawn() {
            Ok(child) => Ok(Window { child, profile }),
            Err(e) => {
                let _ = std::fs::remove_dir_all(&profile);
                Err(e).with_context(|| format!("start {}", self.path.display()))
            }
        }
    }
}

/// For tests, which have no screen.
fn extra() -> Vec<String> {
    let given = std::env::var("CXN_TEST_BROWSER_ARGS").unwrap_or_default();
    given.split_whitespace().map(str::to_string).collect()
}

fn arguments(kind: Kind, profile: &Path, proxy: SocketAddr) -> Vec<String> {
    let profile = profile.to_string_lossy();
    let fixed: &[&str] = match kind {
        Kind::Chrome => &[
            // Without this, `localhost` skips the proxy.
            "--proxy-bypass-list=<-loopback>",
            // Names are for the proxy to know. Nobody else is asked.
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
            "--disable-quic",
            "--incognito",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--disable-sync",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-domain-reliability",
            "--disable-breakpad",
            // On Linux and macOS it would ask for the keychain.
            "--password-store=basic",
            "--use-mock-keychain",
        ],
        Kind::Firefox => &["--no-remote", "--new-instance"],
    };
    let mut args: Vec<String> = fixed.iter().map(|a| a.to_string()).collect();
    match kind {
        Kind::Chrome => {
            args.push(format!("--user-data-dir={profile}"));
            args.push(format!("--proxy-server=http://{proxy}"));
            args.push(format!("--force-webrtc-ip-handling-policy={NO_UDP}"));
            args.push(format!("--webrtc-ip-handling-policy={NO_UDP}"));
        }
        Kind::Firefox => args.extend(["--profile".to_string(), profile.into_owned()]),
    }
    args
}

/// Settings that are files.
fn files(kind: Kind, proxy: SocketAddr) -> Vec<(&'static str, String)> {
    if kind == Kind::Chrome {
        let prefs = serde_json::json!({
            "webrtc": {
                "ip_handling_policy": NO_UDP,
                "multiple_routes_enabled": false,
                "nonproxied_udp_enabled": false,
            },
            "net": { "network_prediction_options": 2 },
        });
        return vec![("Default/Preferences", prefs.to_string())];
    }
    let (ip, port) = (proxy.ip(), proxy.port());
    let mut s = format!(
        "user_pref(\"network.proxy.http\", \"{ip}\");\n\
         user_pref(\"network.proxy.http_port\", {port});\n\
         user_pref(\"network.proxy.ssl\", \"{ip}\");\n\
         user_pref(\"network.proxy.ssl_port\", {port});\n"
    );
    for (name, value) in [
        ("network.proxy.type", "1"),
        ("network.proxy.no_proxies_on", "\"\""),
        // `localhost` too, and never around the proxy when it says no.
        ("network.proxy.allow_hijacking_localhost", "true"),
        ("network.proxy.failover_direct", "false"),
        ("network.proxy.allow_bypass", "false"),
        ("network.proxy.socks_remote_dns", "true"),
        ("network.dns.disablePrefetch", "true"),
        ("network.dns.disabled", "true"),
        ("network.trr.mode", "5"),
        ("network.http.http3.enable", "false"),
        ("network.webtransport.enabled", "false"),
        ("media.peerconnection.enabled", "false"),
        ("network.captive-portal-service.enabled", "false"),
        ("network.connectivity-service.enabled", "false"),
        // Nothing stays, even if we don't get to delete it.
        ("browser.cache.disk.enable", "false"),
        ("browser.sessionstore.resume_from_crash", "false"),
        ("privacy.clearOnShutdown_v2.cookiesAndStorage", "true"),
        ("privacy.sanitize.sanitizeOnShutdown", "true"),
        ("signon.rememberSignons", "false"),
        ("browser.shell.checkDefaultBrowser", "false"),
        ("browser.aboutwelcome.enabled", "false"),
        ("browser.startup.homepage_override.mstone", "\"ignore\""),
        ("datareporting.policy.dataSubmissionEnabled", "false"),
        ("datareporting.policy.firstRunURL", "\"\""),
        ("toolkit.telemetry.enabled", "false"),
        ("app.normandy.enabled", "false"),
        ("app.update.enabled", "false"),
        ("extensions.update.enabled", "false"),
        ("browser.safebrowsing.malware.enabled", "false"),
        ("browser.safebrowsing.phishing.enabled", "false"),
    ] {
        s.push_str(&format!("user_pref(\"{name}\", {value});\n"));
    }
    vec![("user.js", s)]
}

/// A path as it is, a bare name by looking through PATH.
fn locate(p: &Path) -> Option<PathBuf> {
    if p.components().count() > 1 {
        return p.is_file().then(|| p.to_path_buf());
    }
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(p)).find(|f| f.is_file())
}

/// Profiles of windows whose `cxn open` was killed before it could tidy up.
fn sweep(profiles: &Path) {
    let Ok(all) = std::fs::read_dir(profiles) else { return };
    for e in all.flatten() {
        let pid = e.file_name().to_string_lossy().parse::<u32>();
        if pid.is_ok_and(|p| !alive(p)) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

#[cfg(unix)]
fn alive(pid: u32) -> bool {
    let known = unsafe { libc::kill(pid as i32, 0) } == 0;
    known || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Not worth asking: files that are in use can't be deleted here anyway.
#[cfg(windows)]
fn alive(_: u32) -> bool {
    false
}

/// Waits until the user closes it, if there is one.
pub async fn closed(w: &mut Option<Window>) -> Result<()> {
    let Some(w) = w else { return std::future::pending().await };
    let gone = async {
        loop {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if let Some(status) = w.child.try_wait()? {
                break anyhow::Ok(status);
            }
        }
    };
    tokio::select! {
        status = gone => {
            let status = status?;
            // Killed by the user is fine too.
            if status.code().is_some_and(|c| c != 0) {
                bail!("the browser stopped with an error ({status})");
            }
            Ok(())
        }
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        // If it's over already, the number may be somebody else's by now.
        #[cfg(unix)]
        if matches!(self.child.try_wait(), Ok(None)) {
            unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) };
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        // Helpers may take a moment to let go of their files, and until then
        // they may also put back what we've deleted.
        let mut gone = 0;
        for _ in 0..25 {
            let _ = std::fs::remove_dir_all(&self.profile);
            gone = if self.profile.exists() { 0 } else { gone + 1 };
            if gone == 3 {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        eprintln!("cxn: couldn't delete all of {}", self.profile.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A browser whose helper goes on writing when the browser is gone.
    #[cfg(unix)]
    #[test]
    fn nothing_stays_of_a_window() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cxnw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("browser");
        let helper = "#!/bin/sh\nfor i in $(seq 300); do mkdir -p \"$PLACE/late\"; sleep 0.01; done &\nwait\n";
        let place = dir.join("browsers").join(std::process::id().to_string());
        let helper = helper.replace("$PLACE", &place.to_string_lossy());
        std::fs::write(&path, helper).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let b = Browser { path, kind: Kind::Firefox };
        let window = b.open(&dir, "127.0.0.1:1".parse().unwrap(), "http://x/").unwrap();
        while !place.join("late").exists() {
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(window);
        std::thread::sleep(Duration::from_millis(200));
        assert!(!place.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The settings the lock depends on.
    #[test]
    fn everything_goes_through_the_proxy() {
        let proxy = "127.0.0.1:4000".parse().unwrap();
        let chrome = arguments(Kind::Chrome, Path::new("/p"), proxy);
        for a in ["--proxy-server=http://127.0.0.1:4000", "--proxy-bypass-list=<-loopback>"] {
            assert!(chrome.iter().any(|x| x == a), "{a}");
        }
        assert!(files(Kind::Chrome, proxy)[0].1.contains(NO_UDP));
        let firefox = &files(Kind::Firefox, proxy)[0].1;
        for a in [
            "\"network.proxy.type\", 1)",
            "\"network.proxy.http_port\", 4000)",
            "\"network.proxy.ssl_port\", 4000)",
            "\"network.proxy.allow_hijacking_localhost\", true)",
            "\"media.peerconnection.enabled\", false)",
        ] {
            assert!(firefox.contains(a), "{a}");
        }
    }
}
