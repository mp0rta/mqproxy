// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqproxy contributors
//! spec §6.4: the command line.
//! `parse` turns argv into a fully resolved `Resolved` or an `Exit`.

use crate::config::{self, FileConfig};
use clap::error::ErrorKind;
use clap::{ArgAction, Args, CommandFactory, Parser, Subcommand};
use mq_proxy::client::mitm::{MitmTuning, ca::Ca, policy::IgnoreHosts};
use mq_proxy::config::{ClientConfig, GatewayConfig, MitmConfig, ServerConfig};
use mq_proxy::server::origin::HYPER_VERSION;
use mq_proxy::udp::DEFAULT_IDLE;
use mq_runtime::ListenKind;
use mq_transport_api::pin;
use mq_transport_api::{CongestionControl, Scheduler};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// The most `--path` entries kept; extras warn and are ignored.
const MAX_PATHS: usize = 8;
/// xquic's client PING interval (fixed); an idle timeout at or below it still closes.
const XQUIC_PING_SECS: u64 = 15;

/// spec §6.4: what `main` prints (stdout for code 0, stderr otherwise) before exiting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exit {
    pub code: i32,
    pub message: String,
}

/// spec §6.4: the parsed and validated command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// Optional process label appended to log lines.
    pub instance_id: Option<String>,
    pub mode: Mode,
    /// `--config`, already applied (spec §6.4: defaults < file < CLI).
    pub config: Option<PathBuf>,
    /// `--qlog <dir>`.
    pub qlog: Option<PathBuf>,
    pub cc: CongestionControl,
    pub scheduler: Scheduler,
    /// To log as warnings at startup.
    pub warnings: Vec<String>,
    /// To log as info at startup (the server's `mq_origin:` line).
    pub startup_lines: Vec<String>,
}

// Built once per process; boxing the client side would buy nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Server(Server),
    Client(Client),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub config: ServerConfig,
    pub listen: SocketAddr,
    pub cert: PathBuf,
    pub key: PathBuf,
    /// 0 = unlimited.
    pub max_conns: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub config: ClientConfig,
    pub socks5: Option<SocketAddr>,
    pub http_connect: Option<SocketAddr>,
    pub tproxy: Option<SocketAddr>,
    /// `--tproxy-mode`: `Redirect` or `Tproxy`.
    pub tproxy_mode: ListenKind,
    pub tproxy_fwmark: u32,
    pub tproxy_table: u32,
    pub tproxy_dport: u16,
    pub setup_redirect: bool,
    /// Defaults to the effective uid.
    pub tproxy_uid: u32,
}

#[derive(Parser, Debug)]
#[command(
    name = "mqproxy",
    version,
    about = "mqproxy: TCP proxy over multipath QUIC.",
    after_help = "Run 'mqproxy <command> --help' for command-specific options.",
    disable_help_subcommand = true,
    arg_required_else_help = true
)]
struct Cli {
    /// Process label appended to logs (1-64 ASCII letters, digits, dot, underscore or dash).
    #[arg(long, global = true, value_parser = instance_id)]
    instance_id: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
#[allow(clippy::large_enum_variant)] // built once per process
enum Cmd {
    /// Run the mqproxy server (terminates proxied TCP).
    Server(ServerArgs),
    /// Run the mqproxy client with local SOCKS5 / HTTP CONNECT ingress listeners.
    Client(ClientArgs),
    /// Print the mqproxy version and exit.
    #[command(hide = true)]
    Version,
}

#[derive(Args, Debug)]
#[command(
    infer_long_args = true,
    args_override_self = true,
    disable_help_flag = true
)]
struct ServerArgs {
    /// Show this help and exit.
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
    /// UDP address to accept MPQUIC connections on (required).
    #[arg(long, value_name = "ip:port", allow_hyphen_values = true)]
    listen: Option<String>,
    /// Shared auth token clients must present (required).
    #[arg(long, value_name = "token", allow_hyphen_values = true)]
    token: Option<String>,
    /// TLS certificate (PEM) (required).
    #[arg(long, value_name = "path", allow_hyphen_values = true)]
    cert: Option<String>,
    /// TLS private key (PEM) (required).
    #[arg(long, value_name = "path", allow_hyphen_values = true)]
    key: Option<String>,
    /// CA bundle (PEM) used to verify origin TLS for the HTTP gateway. Defaults to the system trust store.
    #[arg(long, value_name = "pem", allow_hyphen_values = true)]
    origin_ca: Option<String>,
    /// Disable the HTTP gateway origin bridge (enabled by default; the server still serves the TCP-proxy core).
    #[arg(long)]
    no_gateway: bool,
    /// Idle timeout for UDP relay sessions in seconds (default: 60; must be > 0).
    #[arg(long, value_name = "sec", allow_hyphen_values = true, value_parser = clap::value_parser!(u64).range(1..))]
    udp_idle_timeout: Option<u64>,
    /// Disable UDP relay (do not advertise MQ_FEAT_UDP_RELAY).
    #[arg(long)]
    no_udp: bool,
    /// Write xquic qlog (EXTRA importance) to <dir>/server.qlog.
    #[arg(long, value_name = "dir", allow_hyphen_values = true)]
    qlog: Option<PathBuf>,
    /// Congestion control: bbr (default) | bbr2 | cubic.
    #[arg(long, value_name = "algo", allow_hyphen_values = true)]
    cc: Option<String>,
    /// Multipath scheduler: minrtt (default) | backup | wlb.
    #[arg(long, value_name = "s", allow_hyphen_values = true)]
    scheduler: Option<String>,
    /// Periodically log per-path stats (mq.conn/mq.path) every <sec>s (must be > 0; omit to disable). Logs the most-recently-accepted TCP and gateway conn.
    #[arg(long, value_name = "sec", allow_hyphen_values = true, value_parser = clap::value_parser!(u64).range(1..))]
    metrics_interval: Option<u64>,
    /// Emit one mq.req logfmt line per gateway request (method/status/target/ttfb/origin_protocol/cache/…). Opt-in; off by default. Independent of --metrics-interval.
    #[arg(long)]
    request_metrics: bool,
    /// Answer unauthenticated requests with a bare 404 (hides mqproxy from probes; gateway only).
    #[arg(long)]
    masquerade: bool,
    /// (ignored with a warning: the response cache was removed) In-memory origin response cache bounded to N bytes (0 = off = default).
    #[arg(long, value_name = "N", allow_hyphen_values = true)]
    cache_max_bytes: Option<u64>,
    /// Max simultaneous QUIC connections (default: 16; 0 = unlimited). Caps established connections; excess are refused (CONNECTION_REFUSED).
    #[arg(long, value_name = "N", allow_hyphen_values = true)]
    max_conns: Option<u32>,
    /// Load settings from an INI file (CLI flags override file values).
    #[arg(long, value_name = "path", allow_hyphen_values = true)]
    config: Option<PathBuf>,
}

#[derive(Args, Debug)]
#[command(
    infer_long_args = true,
    disable_help_flag = true,
    args_override_self = true,
    after_help = "At least one ingress is required: --socks5, --http-connect, --gateway, or --tproxy."
)]
struct ClientArgs {
    /// Show this help and exit.
    #[arg(short, long, action = ArgAction::Help)]
    help: Option<bool>,
    /// UDP address of the mqproxy server (required).
    #[arg(long, value_name = "ip:port", allow_hyphen_values = true)]
    server: Option<String>,
    /// Shared auth token (required).
    #[arg(long, value_name = "token", allow_hyphen_values = true)]
    token: Option<String>,
    /// Accept only a server certificate with this pin, the SHA-256 of its SubjectPublicKeyInfo in base64url, as the server logs it at startup (repeatable). Without one, any certificate is accepted.
    #[arg(long, value_name = "pin", allow_hyphen_values = true)]
    server_pin: Vec<String>,
    /// Local TCP address for the SOCKS5 ingress (UDP ASSOCIATE supported).
    #[arg(long, value_name = "ip:port", allow_hyphen_values = true)]
    socks5: Option<String>,
    /// Local TCP address for the HTTP CONNECT ingress.
    #[arg(long, value_name = "ip:port", allow_hyphen_values = true)]
    http_connect: Option<String>,
    /// Local TCP address for the HTTP gateway fetch ingress (POST /_mqproxy/fetch over its own H3 tunnel; independent of the SOCKS5/CONNECT core).
    #[arg(long, value_name = "ip:port", allow_hyphen_values = true)]
    gateway: Option<String>,
    /// Local IP to bind a path to (repeatable, at most 8). The first is the primary bind; each extra becomes a second/third MPQUIC path once the connection is multipath-ready.
    #[arg(long, value_name = "local ip", allow_hyphen_values = true)]
    path: Vec<String>,
    /// Client identifier sent at auth (default: mqproxy).
    #[arg(long, value_name = "id", allow_hyphen_values = true)]
    client_id: Option<String>,
    /// Write xquic qlog (EXTRA importance) to <dir>/client.qlog.
    #[arg(long, value_name = "dir", allow_hyphen_values = true)]
    qlog: Option<PathBuf>,
    /// Congestion control: bbr (default) | bbr2 | cubic.
    #[arg(long, value_name = "algo", allow_hyphen_values = true)]
    cc: Option<String>,
    /// Multipath scheduler: minrtt (default) | backup | wlb.
    #[arg(long, value_name = "s", allow_hyphen_values = true)]
    scheduler: Option<String>,
    /// QUIC idle timeout in seconds, kept alive by PINGs (default: 30; 0 = disable; <= 15 not useful: xquic's PING interval is fixed at 15 s).
    #[arg(long, value_name = "sec", allow_hyphen_values = true)]
    keepalive_idle: Option<u64>,
    /// Re-establish the server connection on loss (default: enabled).
    #[arg(long, overrides_with = "no_reconnect")]
    reconnect: bool,
    /// Disable automatic reconnect on connection loss.
    #[arg(long, overrides_with = "reconnect")]
    no_reconnect: bool,
    /// Maximum reconnect back-off in seconds (default: 30; must be > 0).
    #[arg(long, value_name = "sec", allow_hyphen_values = true, value_parser = clap::value_parser!(u64).range(1..))]
    reconnect_max_backoff: Option<u64>,
    /// Periodically log per-path stats (mq.conn/mq.path) every <sec>s (must be > 0; omit to disable). Logs the proxy conn (and the gateway conn with --gateway).
    #[arg(long, value_name = "sec", allow_hyphen_values = true, value_parser = clap::value_parser!(u64).range(1..))]
    metrics_interval: Option<u64>,
    /// Load settings from an INI file (CLI flags override file values).
    #[arg(long, value_name = "path", allow_hyphen_values = true)]
    config: Option<PathBuf>,
    /// Local TCP address for the transparent capture ingress (REDIRECT or TPROXY mode).
    #[arg(long, value_name = "ip:port", allow_hyphen_values = true)]
    tproxy: Option<String>,
    /// Kernel capture mechanism (default: redirect). redirect — nft nat REDIRECT (single-host, no CAP_NET_ADMIN on the socket). tproxy — nft mangle TPROXY (router, needs CAP_NET_ADMIN for IP_TRANSPARENT).
    #[arg(long, value_name = "redirect|tproxy", allow_hyphen_values = true)]
    tproxy_mode: Option<String>,
    /// Packet mark for TPROXY routing (default: 1; tproxy mode only).
    #[arg(long, value_name = "n", allow_hyphen_values = true, value_parser = clap::value_parser!(u32).range(1..=i32::MAX as i64))]
    tproxy_fwmark: Option<u32>,
    /// ip routing table for TPROXY (default: 100; tproxy mode only).
    #[arg(long, value_name = "n", allow_hyphen_values = true, value_parser = clap::value_parser!(u32).range(1..=65535))]
    tproxy_table: Option<u32>,
    /// TCP destination port the --setup-redirect rule captures (default: 443).
    #[arg(long, value_name = "port", allow_hyphen_values = true, value_parser = clap::value_parser!(u16).range(1..))]
    tproxy_dport: Option<u16>,
    /// Install nft/ip-rule firewall rules on start and remove them on exit (requires root or CAP_NET_ADMIN; off by default).
    #[arg(long)]
    setup_redirect: bool,
    /// UID whose outbound traffic is NOT redirected (default: geteuid() of the process).
    #[arg(long, value_name = "uid", allow_hyphen_values = true, value_parser = clap::value_parser!(u32).range(0..=i32::MAX as i64))]
    tproxy_uid: Option<u32>,
    /// Terminate TLS on captured flows (HTTPS MITM) and re-encrypt to the origin. Requires --tproxy and --ca-cert/--ca-key. Off by default.
    #[arg(long)]
    mitm: bool,
    /// (accepted, no effect without --mitm) Signing CA certificate (PEM) used to forge per-host leaf certs (required with --mitm).
    #[arg(long, value_name = "pem", allow_hyphen_values = true)]
    ca_cert: Option<String>,
    /// (accepted, no effect without --mitm) Signing CA private key (PEM) (required with --mitm).
    #[arg(long, value_name = "pem", allow_hyphen_values = true)]
    ca_key: Option<String>,
    /// (accepted, no effect without --mitm) Leave the named host OPAQUE (no MITM; pass TLS through). Repeatable. Leading-dot suffix matches subdomains (e.g. .example.com).
    #[arg(long, value_name = "pattern", allow_hyphen_values = true)]
    ignore_host: Vec<String>,
    /// (accepted, no effect without --mitm) Comma-separated form of --ignore-host (union with repeated --ignore-host and [Mitm] IgnoreHosts).
    #[arg(long, value_name = "a,b,c", allow_hyphen_values = true)]
    ignore_hosts: Vec<String>,
}

/// spec §6.4: parse argv (argv[0] included) and classify every flag per the SP1 table.
pub fn parse(argv: &[&str]) -> Result<Resolved, Exit> {
    let cli = Cli::try_parse_from(argv).map_err(|e| Exit {
        code: e.exit_code(),
        message: e.render().to_string(),
    })?;
    let mut resolved = match cli.cmd {
        Cmd::Version => Err(Exit {
            code: 0,
            message: format!("mqproxy {}\n", env!("CARGO_PKG_VERSION")),
        }),
        Cmd::Server(a) => {
            let f = config::load(a.config.as_deref(), true)?;
            server(a, f).map_err(|m| usage_error("server", m))
        }
        Cmd::Client(a) => {
            let f = config::load(a.config.as_deref(), false)?;
            client(a, f).map_err(|m| usage_error("client", m))
        }
    }?;
    resolved.instance_id = cli.instance_id;
    Ok(resolved)
}

fn instance_id(s: &str) -> Result<String, String> {
    if s.is_empty()
        || s.len() > 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(
            "instance ID must be 1-64 ASCII letters, digits, dot, underscore or dash".into(),
        );
    }
    Ok(s.to_owned())
}

/// Exit 2 with the message and the subcommand's usage, like clap's own errors.
fn usage_error(sub: &str, msg: String) -> Exit {
    let mut cmd = Cli::command();
    cmd.build();
    let sub = cmd.find_subcommand_mut(sub).expect("known subcommand");
    let e = sub.error(ErrorKind::ValueValidation, msg);
    Exit {
        code: 2,
        message: e.render().to_string(),
    }
}

// spec §6.4: each value below is `CLI.or(file)`, then the default.
fn server(a: ServerArgs, f: FileConfig) -> Result<Resolved, String> {
    let mut warnings = f.warnings;
    // spec §8: default on; `--no-gateway` only ever turns the file's value off.
    let masquerade = a.masquerade || f.masquerade;
    let request_metrics = a.request_metrics || f.request_metrics;
    let gateway = (!a.no_gateway && f.gateway_enabled.unwrap_or(true)).then(|| GatewayConfig {
        origin_ca: a.origin_ca.or(f.origin_ca).map(PathBuf::from),
        masquerade,
        request_metrics,
        ..GatewayConfig::default()
    });
    // Warning order: request-metrics, cache, masquerade; the gateway-only two are
    // warned and ignored with the gateway off.
    let off = gateway.is_none();
    if off && request_metrics {
        warnings.push(
            "--request-metrics has no effect with --no-gateway (request metrics are \
             gateway-only); ignoring"
                .into(),
        );
    }
    // Warning, ignored: the feature was removed.
    if a.cache_max_bytes.or(f.cache_max_bytes).is_some() {
        warnings.push(
            "--cache-max-bytes ([Gateway] CacheMaxBytes) is ignored: the origin response cache was removed"
                .into(),
        );
    }
    if off && masquerade {
        warnings.push(
            "--masquerade has no effect with --no-gateway (masquerade is gateway-only); ignoring"
                .into(),
        );
    }
    let startup_lines = match gateway {
        Some(_) => vec![format!("mq_origin: hyper {HYPER_VERSION} + rustls")],
        None => Vec::new(),
    };
    let cc = cc(a.cc.or(f.cc).as_deref())?;
    let scheduler = scheduler(a.scheduler.or(f.scheduler).as_deref())?;
    let listen = a.listen.or(f.listen).ok_or("missing required --listen")?;
    let token = a.token.or(f.token).ok_or("missing required --token")?;
    let (Some(cert), Some(key)) = (
        a.cert.or(f.cert).filter(|s| !s.is_empty()),
        a.key.or(f.key).filter(|s| !s.is_empty()),
    ) else {
        return Err("--cert and --key are required".into());
    };
    let listen = ip_port("--listen", &listen)?;
    Ok(Resolved {
        instance_id: None,
        mode: Mode::Server(Server {
            config: ServerConfig {
                token,
                metrics_interval: metrics_interval(a.metrics_interval, f.metrics_interval),
                // `--no-udp` only ever turns the file's value off.
                udp_enabled: !a.no_udp && f.udp_enabled.unwrap_or(true),
                udp_idle_timeout: a
                    .udp_idle_timeout
                    .or(f.udp_idle_timeout)
                    .map_or(DEFAULT_IDLE, Duration::from_secs),
                gateway,
                ..ServerConfig::default()
            },
            listen,
            cert: cert.into(),
            key: key.into(),
            max_conns: a.max_conns.or(f.max_conns).unwrap_or(16),
        }),
        config: a.config,
        qlog: a.qlog.or(f.qlog),
        cc,
        scheduler,
        warnings,
        startup_lines,
    })
}

fn client(a: ClientArgs, f: FileConfig) -> Result<Resolved, String> {
    let cc = cc(a.cc.or(f.cc).as_deref())?;
    let scheduler = scheduler(a.scheduler.or(f.scheduler).as_deref())?;
    let tproxy_mode = match a.tproxy_mode.or(f.tproxy_mode).as_deref() {
        None | Some("redirect") => ListenKind::Redirect,
        Some("tproxy") => ListenKind::Tproxy,
        Some(m) => return Err(format!("invalid --tproxy-mode '{m}' (redirect|tproxy)")),
    };
    let server = a.server.or(f.server).ok_or("missing required --server")?;
    let token = a.token.or(f.token).ok_or("missing required --token")?;
    let socks5 = a.socks5.or(f.socks5);
    let http_connect = a.http_connect.or(f.http_connect);
    let tproxy = a.tproxy.or(f.tproxy);
    let gateway = a.gateway.or(f.gateway);
    let has_tcp_ingress = socks5.is_some() || http_connect.is_some() || tproxy.is_some();
    if !has_tcp_ingress && gateway.is_none() {
        return Err(
            "at least one ingress is required (--socks5, --http-connect, --gateway, or --tproxy)"
                .into(),
        );
    }
    let opt = |flag, s: Option<String>| s.map(|s| ip_port(flag, &s)).transpose();
    let mut warnings = f.warnings;
    let mut paths = Vec::new();
    // spec §6.4: file entries first, then the CLI's.
    for p in f.paths.into_iter().chain(a.path) {
        if paths.len() == MAX_PATHS {
            warnings.push(format!(
                "too many paths (--path / [Multipath] Path, max {MAX_PATHS}); ignoring {p}"
            ));
            continue;
        }
        paths.push(
            p.parse::<IpAddr>()
                .map_err(|_| format!("invalid --path address: {p}"))?,
        );
    }
    // Default 30; 0 disables the idle timeout (and so the PINGs).
    let ka = a.keepalive_idle.or(f.keepalive_idle).unwrap_or(30);
    let keepalive_idle = (ka > 0).then(|| Duration::from_secs(ka));
    if (1..=XQUIC_PING_SECS).contains(&ka) {
        warnings.push(format!(
            "--keepalive-idle {} is not useful: xquic's client PING interval is fixed at \
             {XQUIC_PING_SECS} s, so an idle timeout of {XQUIC_PING_SECS} s or less still closes idle connections",
            ka
        ));
    }
    // File entries first, then the flags, like --path.
    let server_pins = f
        .server_pins
        .into_iter()
        .chain(a.server_pin)
        .map(|p| {
            pin::decode(&p).ok_or_else(|| {
                format!(
                    "invalid --server-pin '{p}' (43 characters of base64url: the SHA-256 of the \
                     server certificate's SubjectPublicKeyInfo, as the server logs it)"
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    // Validation order: server, socks5, http-connect, gateway, tproxy.
    let server = ip_port("--server", &server)?;
    let socks5 = opt("--socks5", socks5)?;
    let http_connect = opt("--http-connect", http_connect)?;
    let gateway = opt("--gateway", gateway)?;
    let tproxy = opt("--tproxy", tproxy)?;
    // SP4 spec §9: without --mitm (or `[Mitm] Enabled`) the CA and ignore
    // settings are accepted and never looked at.
    let mitm = (a.mitm || f.mitm)
        .then(|| {
            // File entries first, then the flags (the comma form skips empty tokens).
            let ignore = f.ignore_hosts.into_iter().chain(a.ignore_host).chain(
                a.ignore_hosts
                    .into_iter()
                    .flat_map(|s| s.split(',').map(String::from).collect::<Vec<_>>())
                    .filter(|s| !s.is_empty()),
            );
            mitm_config(
                tproxy.is_some(),
                a.ca_cert.or(f.ca_cert),
                a.ca_key.or(f.ca_key),
                ignore,
            )
        })
        .transpose()?;
    Ok(Resolved {
        instance_id: None,
        mode: Mode::Client(Client {
            config: ClientConfig {
                server,
                server_pins,
                paths,
                scheduler,
                keepalive_idle,
                client_id: a
                    .client_id
                    .or(f.client_id)
                    .unwrap_or_else(|| "mqproxy".into()),
                token,
                // The last of --reconnect/--no-reconnect wins; neither → the file.
                reconnect: !a.no_reconnect && (a.reconnect || f.reconnect.unwrap_or(true)),
                reconnect_max_backoff: Duration::from_secs(
                    a.reconnect_max_backoff
                        .or(f.reconnect_max_backoff)
                        .unwrap_or(30),
                ),
                metrics_interval: metrics_interval(a.metrics_interval, f.metrics_interval),
                gateway,
                has_tcp_ingress,
                mitm,
                ..ClientConfig::default()
            },
            socks5,
            http_connect,
            tproxy,
            tproxy_mode,
            // Defaults: fwmark 1, table 100, dport 443, uid = geteuid().
            tproxy_fwmark: a.tproxy_fwmark.or(f.tproxy_fwmark).unwrap_or(1),
            tproxy_table: a.tproxy_table.or(f.tproxy_table).unwrap_or(100),
            tproxy_dport: a.tproxy_dport.or(f.tproxy_dport).unwrap_or(443),
            setup_redirect: a.setup_redirect || f.setup_redirect,
            tproxy_uid: a
                .tproxy_uid
                .or(f.tproxy_uid)
                .unwrap_or_else(mq_linux::geteuid),
        }),
        config: a.config,
        qlog: a.qlog.or(f.qlog),
        cc,
        scheduler,
        warnings,
        startup_lines: Vec::new(),
    })
}

/// SP4 spec §9: validate `--mitm`'s prerequisites and load the CA, so a broken
/// setup fails (exit 2) before any socket opens.
fn mitm_config(
    has_tproxy: bool,
    ca_cert: Option<String>,
    ca_key: Option<String>,
    ignore: impl Iterator<Item = String>,
) -> Result<MitmConfig, String> {
    if !has_tproxy {
        return Err("--mitm requires --tproxy".into());
    }
    let need = |v: Option<String>, flag: &str, key: &str| {
        v.filter(|s| !s.is_empty())
            .ok_or_else(|| format!("--mitm requires {flag} ([Mitm] {key})"))
    };
    let cert = need(ca_cert, "--ca-cert", "CACert")?;
    let key = need(ca_key, "--ca-key", "CAKey")?;
    let ignore = IgnoreHosts::parse(ignore.collect::<Vec<_>>().iter().map(String::as_str))?;
    let ca = Ca::load(cert.as_ref(), key.as_ref()).map_err(|e| e.to_string())?;
    Ok(MitmConfig {
        ca: Arc::new(ca),
        ignore,
        tuning: MitmTuning::default(),
    })
}

/// `--metrics-interval`, else the file's `[Metrics] Interval` (0 = off).
fn metrics_interval(cli: Option<u64>, file: Option<u64>) -> Option<Duration> {
    cli.or(file.filter(|&s| s > 0)).map(Duration::from_secs)
}

/// Exact, case-sensitive.
pub fn cc(s: Option<&str>) -> Result<CongestionControl, String> {
    match s {
        None | Some("bbr") => Ok(CongestionControl::Bbr),
        Some("bbr2") => Ok(CongestionControl::Bbr2),
        Some("cubic") => Ok(CongestionControl::Cubic),
        Some(s) => Err(format!("invalid --cc '{s}' (bbr2|bbr|cubic)")),
    }
}

/// Exact, case-sensitive.
pub fn scheduler(s: Option<&str>) -> Result<Scheduler, String> {
    match s {
        None | Some("minrtt") => Ok(Scheduler::MinRtt),
        Some("backup") => Ok(Scheduler::Backup),
        Some("wlb") => Ok(Scheduler::Wlb),
        Some(s) => Err(format!("invalid --scheduler '{s}' (minrtt|backup|wlb)")),
    }
}

/// `[v6]:port`, or `ip:port` split at the last ':'; port 1..=65535.
pub fn ip_port(flag: &str, s: &str) -> Result<SocketAddr, String> {
    let split = match s.strip_prefix('[') {
        Some(rest) => rest.split_once("]:"),
        None => s.rsplit_once(':'),
    };
    split
        .and_then(|(ip, port)| {
            let port = port.parse::<u16>().ok().filter(|&p| p != 0)?;
            Some(SocketAddr::new(ip.parse().ok()?, port))
        })
        .ok_or_else(|| format!("invalid {flag} address: {s}"))
}

/// spec §8: the transport's H3 layer — the server's gateway, or the client's
/// fetch ingress or MITM front (their gateway conn uses ALPN `h3`).
pub fn wants_h3(r: &Resolved) -> bool {
    match &r.mode {
        Mode::Server(s) => s.config.gateway.is_some(),
        Mode::Client(c) => c.config.gateway.is_some() || c.config.mitm.is_some(),
    }
}

/// spec §8: `MQ_GW_ORIGIN_CONNECT_TIMEOUT_S` (test-only): an integer in
/// [1, 600], else 10 s (not clamped). `main` reads the variable.
pub fn origin_connect_timeout(env: Option<&str>) -> Duration {
    let s = env
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|s| (1..=600).contains(s))
        .unwrap_or(10);
    Duration::from_secs(s)
}
