//! Throwaway sandboxes for drills (ADR-0030): a [`Runtime`] makes them, a
//! [`Sandbox`] runs commands and moves files in one.
//!
//! [`Docker`] is the real runtime. Every drill container:
//! - runs as an unprivileged user (`1000:1000`), never `--privileged`;
//! - drops every capability and sets `no-new-privileges`;
//! - has a read-only root file system, with `/work` and `/tmp` as size-capped
//!   tmpfs mounts, plus memory, CPU, and process limits;
//! - has no network, or (for `network: registries`) sits on an internal
//!   network whose only way out is an allowlist proxy that accepts HTTPS
//!   CONNECT to the drill's package registries and nothing else;
//! - is removed, with its network and proxy, when the run ends.

use std::{
    io::{Read as _, Write as _},
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use super::spec::{Drill, Network};

/// The user drills run as.
pub const USER: &str = "1000:1000";
/// The working directory inside a sandbox.
pub const WORKDIR: &str = "/work";
/// Largest output kept from one command.
pub const MAX_OUTPUT: usize = 64 * 1024;
/// Largest file read back from a sandbox.
pub const MAX_FILE: usize = 1024 * 1024;
/// The image of the egress proxy (an official Docker image).
pub const PROXY_IMAGE: &str =
    "python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e";
/// The proxy's script.
const PROXY_SCRIPT: &str = include_str!("proxy.py");

/// A command's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exec {
    /// The exit code (`-1` if it was killed or timed out).
    pub exit: i32,
    /// Standard output and error, interleaved, cut to [`MAX_OUTPUT`].
    pub output: String,
}

/// Errors of a sandbox.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The runtime failed.
    #[error("{0}")]
    Runtime(String),
    /// I/O with the runtime's CLI.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// What a runtime says about itself, for provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeInfo {
    /// Name and version, e.g. `docker 29.1.0`.
    pub runtime: String,
    /// The daemon runs rootless.
    pub rootless: bool,
}

/// A running sandbox.
pub trait Sandbox: Send + Sync {
    /// Its name (the container name), for the MCP bridge.
    fn name(&self) -> &str;
    /// Run a shell command in `/work` as the drill user.
    ///
    /// # Errors
    /// The runtime failed (not the command: see [`Exec::exit`]).
    fn exec(&self, cmd: &str, timeout: Duration) -> Result<Exec, Error>;
    /// Read a file (relative to `/work`), if it exists.
    ///
    /// # Errors
    /// The runtime failed.
    fn read(&self, path: &str) -> Result<Option<String>, Error>;
    /// Write a file (relative to `/work`), creating directories.
    ///
    /// # Errors
    /// The runtime failed or the file can't be written.
    fn write(&self, path: &str, content: &str) -> Result<(), Error>;
}

/// Something that makes sandboxes.
pub trait Runtime: Send + Sync {
    /// The sandbox type.
    type Box: Sandbox;
    /// Start a fresh sandbox for `drill`.
    ///
    /// # Errors
    /// The image can't be pulled or the container can't start.
    fn create(&self, drill: &Drill) -> Result<Self::Box, Error>;
    /// The digest of the image a drill runs (after [`Runtime::create`]).
    ///
    /// # Errors
    /// The runtime failed.
    fn image_digest(&self, image: &str) -> Result<String, Error>;
    /// About the runtime.
    fn info(&self) -> RuntimeInfo;
}

fn cut(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut start = s.len() - max;
        while !s.is_char_boundary(start) {
            start += 1;
        }
        s = format!("…{}", &s[start..]);
    }
    s
}

/// Run a host command with a time limit, feeding `stdin`.
fn run_host(cmd: &mut Command, stdin: Option<&str>, timeout: Duration) -> Result<Exec, Error> {
    let mut child = cmd
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        let text = text.to_owned();
        std::thread::spawn(move || {
            let _ = pipe.write_all(text.as_bytes());
        });
    }
    let mut out = child
        .stdout
        .take()
        .ok_or_else(|| Error::Runtime("no stdout".into()))?;
    let mut err = child
        .stderr
        .take()
        .ok_or_else(|| Error::Runtime("no stderr".into()))?;
    let out_t = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = (&mut out).take(8 * MAX_FILE as u64).read_to_end(&mut b);
        b
    });
    let err_t = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = (&mut err).take(MAX_OUTPUT as u64).read_to_end(&mut b);
        b
    });
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break Some(s);
        }
        if started.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut output = String::from_utf8_lossy(&out_t.join().unwrap_or_default()).into_owned();
    output.push_str(&String::from_utf8_lossy(&err_t.join().unwrap_or_default()));
    Ok(Exec {
        exit: status.and_then(|s| s.code()).unwrap_or(-1),
        output,
    })
}

/// The Docker CLI (or a compatible one, such as Podman's).
#[derive(Debug, Clone)]
pub struct Docker {
    /// The program.
    pub bin: PathBuf,
}

impl Default for Docker {
    fn default() -> Self {
        Self {
            bin: PathBuf::from("docker"),
        }
    }
}

impl Docker {
    fn cli(&self, args: &[&str], timeout: Duration) -> Result<Exec, Error> {
        run_host(Command::new(&self.bin).args(args), None, timeout)
    }

    fn ok(&self, args: &[&str], timeout: Duration) -> Result<String, Error> {
        let r = self.cli(args, timeout)?;
        if r.exit != 0 {
            return Err(Error::Runtime(format!(
                "{} {}: {}",
                self.bin.display(),
                args.first().unwrap_or(&""),
                r.output.trim().lines().last().unwrap_or("failed")
            )));
        }
        Ok(r.output)
    }

    /// Whether the runtime answers.
    ///
    /// # Errors
    /// It doesn't.
    pub fn check(&self) -> Result<(), Error> {
        self.ok(
            &["version", "--format", "{{.Server.Version}}"],
            Duration::from_secs(20),
        )
        .map(|_| ())
    }
}

fn unique(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let h = blake3::hash(format!("{prefix}{nanos}{}", std::process::id()).as_bytes());
    format!("{prefix}-{}", &h.to_hex()[..12])
}

/// A Docker container for one drill run, removed (with its network and
/// proxy) when dropped.
#[derive(Debug)]
pub struct DockerBox {
    docker: Docker,
    container: String,
    network: Option<String>,
    proxy: Option<String>,
    /// Remove the container when dropped (false for [`DockerBox::attach`]).
    owned: bool,
}

impl DockerBox {
    /// Use a container another process made (and will remove), such as
    /// the one `ax drill run` hands to `ax drill sandbox-mcp`. Only
    /// containers labeled as drill sandboxes are accepted.
    ///
    /// # Errors
    /// The container doesn't exist or isn't a drill sandbox.
    pub fn attach(docker: Docker, container: &str) -> Result<Self, Error> {
        let label = docker.ok(
            &[
                "container",
                "inspect",
                "--format",
                "{{index .Config.Labels \"agentexchange.drill\"}}",
                container,
            ],
            Duration::from_secs(20),
        )?;
        if label.trim() != "1" {
            return Err(Error::Runtime(format!(
                "{container} is not a drill sandbox"
            )));
        }
        Ok(Self {
            docker,
            container: container.to_owned(),
            network: None,
            proxy: None,
            owned: false,
        })
    }
}

impl Drop for DockerBox {
    fn drop(&mut self) {
        if !self.owned {
            return;
        }
        let t = Duration::from_secs(30);
        let _ = self.docker.cli(&["rm", "-f", &self.container], t);
        if let Some(p) = &self.proxy {
            let _ = self.docker.cli(&["rm", "-f", p], t);
        }
        if let Some(n) = &self.network {
            let _ = self.docker.cli(&["network", "rm", n], t);
        }
    }
}

/// The `docker run` arguments of a drill container (without the image).
#[must_use]
pub fn container_args(
    name: &str,
    drill: &Drill,
    network: &str,
    proxy: Option<&str>,
) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "run".into(),
        "-d".into(),
        "--name".into(),
        name.into(),
        "--label".into(),
        "agentexchange.drill=1".into(),
        "--user".into(),
        USER.into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges".into(),
        "--read-only".into(),
        "--tmpfs".into(),
        format!("{WORKDIR}:rw,exec,uid=1000,gid=1000,mode=0755,size=1g"),
        "--tmpfs".into(),
        "/tmp:rw,exec,mode=1777,size=512m".into(),
        "--pids-limit".into(),
        "512".into(),
        "--memory".into(),
        "2g".into(),
        "--cpus".into(),
        "2".into(),
        "--network".into(),
        network.into(),
        "-w".into(),
        WORKDIR.into(),
        "-e".into(),
        format!("HOME={WORKDIR}/.home"),
    ];
    if let Some(p) = proxy {
        let url = format!("http://{p}:3128");
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            a.push("-e".into());
            a.push(format!("{k}={url}"));
        }
        a.push("-e".into());
        a.push(format!("npm_config_proxy={url}"));
        a.push("-e".into());
        a.push(format!("npm_config_https_proxy={url}"));
    }
    for (k, v) in &drill.env {
        a.push("-e".into());
        a.push(format!("{k}={v}"));
    }
    a
}

impl Runtime for Docker {
    type Box = DockerBox;

    fn create(&self, drill: &Drill) -> Result<DockerBox, Error> {
        let pull = Duration::from_mins(15);
        let t = Duration::from_secs(60);
        if self.cli(&["image", "inspect", &drill.image], t)?.exit != 0 {
            self.ok(&["pull", &drill.image], pull)?;
        }
        let container = unique(&format!("ax-drill-{}", drill.id));
        let mut sandbox = DockerBox {
            docker: self.clone(),
            container: container.clone(),
            network: None,
            proxy: None,
            owned: true,
        };
        let network = match drill.network {
            Network::None => "none".to_owned(),
            Network::Registries => {
                if self.cli(&["image", "inspect", PROXY_IMAGE], t)?.exit != 0 {
                    self.ok(&["pull", PROXY_IMAGE], pull)?;
                }
                let net = unique("ax-drill-net");
                self.ok(&["network", "create", "--internal", &net], t)?;
                sandbox.network = Some(net.clone());
                let proxy = unique("ax-drill-proxy");
                let allow = format!("AX_ALLOW={}", drill.registries.join(","));
                self.ok(
                    &[
                        "run",
                        "-d",
                        "--name",
                        &proxy,
                        "--label",
                        "agentexchange.drill=1",
                        "--user",
                        "65534:65534",
                        "--cap-drop",
                        "ALL",
                        "--security-opt",
                        "no-new-privileges",
                        "--read-only",
                        "--memory",
                        "256m",
                        "--pids-limit",
                        "64",
                        "-e",
                        &allow,
                        "--network",
                        "bridge",
                        PROXY_IMAGE,
                        "python",
                        "-c",
                        PROXY_SCRIPT,
                    ],
                    t,
                )?;
                sandbox.proxy = Some(proxy.clone());
                self.ok(&["network", "connect", &net, &proxy], t)?;
                net
            }
        };
        let mut args = container_args(&container, drill, &network, sandbox.proxy.as_deref());
        args.push(drill.image.clone());
        args.extend(["sleep".into(), "infinity".into()]);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.ok(&refs, t)?;
        Ok(sandbox)
    }

    fn image_digest(&self, image: &str) -> Result<String, Error> {
        // A pinned reference names its digest.
        if let Some((_, hex)) = image.split_once("@sha256:") {
            return Ok(format!("sha256:{hex}"));
        }
        let out = self.ok(
            &[
                "image",
                "inspect",
                "--format",
                "{{json .RepoDigests}} {{.Id}}",
                image,
            ],
            Duration::from_secs(30),
        )?;
        let (digests, id) = out.trim().rsplit_once(' ').unwrap_or((out.trim(), ""));
        let repo: Vec<String> = serde_json::from_str(digests).unwrap_or_default();
        Ok(repo
            .first()
            .and_then(|d| d.split_once('@').map(|(_, h)| h.to_owned()))
            .unwrap_or_else(|| id.to_owned()))
    }

    fn info(&self) -> RuntimeInfo {
        let t = Duration::from_secs(20);
        let version = self
            .ok(&["version", "--format", "{{.Server.Version}}"], t)
            .map_or_else(|_| "unknown".into(), |v| v.trim().to_owned());
        let security = self
            .ok(&["info", "--format", "{{json .SecurityOptions}}"], t)
            .unwrap_or_default();
        let name = self
            .bin
            .file_stem()
            .map_or_else(|| "docker".into(), |s| s.to_string_lossy().into_owned());
        RuntimeInfo {
            runtime: format!("{name} {version}"),
            rootless: security.contains("rootless"),
        }
    }
}

/// Wrap a command for `sh -c`: stderr into stdout, killed after `secs`.
fn wrapped(cmd: &str, secs: u64) -> String {
    format!("exec 2>&1; timeout -s KILL {secs} sh -c {}", sh_quote(cmd))
}

/// Quote for a POSIX shell.
#[must_use]
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

impl Sandbox for DockerBox {
    fn name(&self) -> &str {
        &self.container
    }

    fn exec(&self, cmd: &str, timeout: Duration) -> Result<Exec, Error> {
        let secs = timeout.as_secs().max(1);
        let script = wrapped(cmd, secs);
        let r = run_host(
            Command::new(&self.docker.bin).args([
                "exec",
                "-u",
                USER,
                "-w",
                WORKDIR,
                &self.container,
                "sh",
                "-c",
                &script,
            ]),
            None,
            timeout + Duration::from_secs(15),
        )?;
        Ok(Exec {
            exit: if r.exit == 137 { -1 } else { r.exit },
            output: cut(r.output, MAX_OUTPUT),
        })
    }

    fn read(&self, path: &str) -> Result<Option<String>, Error> {
        if !super::spec::safe_relative(path) {
            return Err(Error::Runtime(format!("{path} is outside {WORKDIR}")));
        }
        let r = run_host(
            Command::new(&self.docker.bin).args([
                "exec",
                "-u",
                USER,
                "-w",
                WORKDIR,
                &self.container,
                "sh",
                "-c",
                "test -f \"$1\" && head -c 1048577 -- \"$1\"",
                "sh",
                path,
            ]),
            None,
            Duration::from_secs(30),
        )?;
        if r.exit != 0 {
            return Ok(None);
        }
        if r.output.len() > MAX_FILE {
            return Err(Error::Runtime(format!(
                "{path} is larger than {MAX_FILE} bytes"
            )));
        }
        Ok(Some(r.output))
    }

    fn write(&self, path: &str, content: &str) -> Result<(), Error> {
        if !super::spec::safe_relative(path) {
            return Err(Error::Runtime(format!("{path} is outside {WORKDIR}")));
        }
        let r = run_host(
            Command::new(&self.docker.bin).args([
                "exec",
                "-i",
                "-u",
                USER,
                "-w",
                WORKDIR,
                &self.container,
                "sh",
                "-c",
                "mkdir -p \"$(dirname -- \"$1\")\" && cat > \"$1\"",
                "sh",
                path,
            ]),
            Some(content),
            Duration::from_secs(30),
        )?;
        if r.exit != 0 {
            return Err(Error::Runtime(format!(
                "could not write {path}: {}",
                r.output.trim()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn containers_are_unprivileged_and_offline_by_default() {
        let d = super::super::spec::Drill::parse(
            "x",
            "title: t\nimage: alpine:3@sha256:0000000000000000000000000000000000000000000000000000000000000000\nsetup: [\"true\"]\ngoal: g\nverify: {cmd: \"true\"}\n\
             reference: {cause: c, steps: []}\n",
        )
        .unwrap();
        let a = container_args("c", &d, "none", None).join(" ");
        for must in [
            "--user 1000:1000",
            "--cap-drop ALL",
            "--security-opt no-new-privileges",
            "--read-only",
            "--network none",
            "--pids-limit 512",
            "--memory 2g",
        ] {
            assert!(a.contains(must), "{must} missing from {a}");
        }
        assert!(!a.contains("--privileged"));
        assert!(!a.contains("PROXY"));
        // The proxy's image is pinned like every drill image.
        assert!(super::super::spec::pinned(PROXY_IMAGE));
        let p = container_args("c", &d, "net", Some("prx")).join(" ");
        assert!(p.contains("HTTPS_PROXY=http://prx:3128"), "{p}");
    }

    #[test]
    fn commands_are_quoted_for_the_shell() {
        assert_eq!(sh_quote("it's"), r"'it'\''s'");
        assert!(
            wrapped("npm test", 5).starts_with("exec 2>&1; timeout -s KILL 5 sh -c 'npm test'")
        );
    }
}
