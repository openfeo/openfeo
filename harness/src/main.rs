// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! `openfeo-harness run`: boot the router in the rootless lab with the serial console on this
//! terminal. `openfeo-harness check`: can this machine run the harness at all?

#![forbid(unsafe_code)]

use std::fs::File;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use openfeo_harness::lab::{ISP_HTTP_BODY, ISP0_ADDR, ISP1_ADDR, Lab, workspace_root};
use openfeo_harness::lanclient::{self, DhcpClientArgs};
use openfeo_harness::{daemons, qemu, relay, sandbox};
use openfeo_harness::{nftprobe, scenario, vlanprobe, web};

#[derive(Parser)]
#[command(
    name = "openfeo-harness",
    about = "Rootless QEMU + netns lab for OpenFeO"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Boot the router in the lab with the serial console on this terminal (Ctrl-A x quits).
    Run {
        #[arg(
            long,
            help = "Kernel image (default: $OPENFEO_KERNEL or build/bzImage)"
        )]
        kernel: Option<PathBuf>,
        /// Fault to inject, e.g. `child-exit:3` or `child-hang:3` (harness builds only).
        #[arg(long)]
        chaos: Option<String>,
        /// Configuration for `/state/config.toml` (default: `harness/fixtures/vm-static.toml`).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Boot without a state disk: first-boot defaults (all ports in one LAN).
        #[arg(long)]
        no_config: bool,
        /// Relay the router's panel to this address of the host (`<address>:<port>`), so that
        /// a browser outside the lab can open it at `https://<address>:<port>/`.
        #[arg(long)]
        panel: Option<SocketAddr>,
    },
    /// Report whether this machine can run the harness.
    Check,
    /// Internal: exit 0 if the sandbox can be entered.
    #[command(hide = true)]
    CheckSandbox,
    /// Internal: inside the sandbox, exit 0 if the kernel runs the nft ruleset's expressions,
    /// 3 if it cannot load their modules, 1 on any other error.
    #[command(hide = true)]
    ProbeNft,
    /// Internal: inside the sandbox, exit 0 if the kernel creates 802.1Q VLAN links, 3 if it
    /// cannot load `8021q`, 1 on any other error.
    #[command(hide = true)]
    ProbeVlan,
    /// Internal: inside the sandbox, exit 0 if the kernel takes an nftables chain on a device's
    /// way out (the netdev egress hook), 3 if it does not, 1 on any other error.
    #[command(hide = true)]
    ProbeEgress,
    /// Internal: inside the sandbox, exit 0 if `/dev/ppp` opens (`ppp_generic` wants
    /// `CAP_NET_ADMIN` in the opener's user namespace, so the probe must run where the
    /// scenarios do), 3 if it does not.
    #[command(hide = true)]
    ProbePpp,
    /// Internal: our DHCPv4 client on an interface of the current namespace, one JSON event per
    /// line; the LAN side of the DHCPv4 server scenarios.
    #[command(hide = true)]
    DhcpClient {
        #[arg(long)]
        iface: String,
        /// Start with INIT-REBOOT for this address.
        #[arg(long)]
        request: Option<Ipv4Addr>,
        /// Option 12 to send.
        #[arg(long)]
        hostname: Option<String>,
        /// Exit after the first renewal instead of the first lease.
        #[arg(long)]
        until_renewed: bool,
        /// Send one DHCPINFORM from this address instead of running the client.
        #[arg(long)]
        inform: Option<Ipv4Addr>,
        #[arg(long, default_value_t = 15)]
        timeout_secs: u64,
    },
}

/// Exit code of `probe-nft` for a kernel that cannot load the nft modules.
const PROBE_SKIP: u8 = 3;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.cmd {
        Cmd::Run {
            kernel,
            chaos,
            config,
            no_config,
            panel,
        } => run(kernel, chaos, config, no_config, panel),
        Cmd::Check => check(),
        Cmd::CheckSandbox => sandbox::enter().map(|()| ExitCode::SUCCESS),
        Cmd::ProbeNft => probe_nft(),
        Cmd::ProbeVlan => probe_vlan(),
        Cmd::ProbeEgress => probe_egress(),
        Cmd::ProbePpp => probe_ppp(),
        Cmd::DhcpClient {
            iface,
            request,
            hostname,
            until_renewed,
            inform,
            timeout_secs,
        } => lanclient::run_dhcp_client(&DhcpClientArgs {
            iface,
            request,
            hostname,
            until_renewed,
            inform,
            timeout: Duration::from_secs(timeout_secs),
        }),
    };
    result.unwrap_or_else(|err| {
        eprintln!("error: {err:#}");
        ExitCode::FAILURE
    })
}

/// The router's HTTPS listener as the LAN host reaches it.
const ROUTER_HTTPS: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 443);

fn run(
    kernel: Option<PathBuf>,
    chaos: Option<String>,
    config: Option<PathBuf>,
    no_config: bool,
    panel: Option<SocketAddr>,
) -> Result<ExitCode> {
    // The relay's socket is bound while this process is still in the host's network: once
    // inside the sandbox nothing outside can be listened on.
    let panel = panel
        .map(|listen| relay::bind(listen).map(|listener| (listen, listener)))
        .transpose()?;
    sandbox::enter()?;
    let mut lab = Lab::new("run")?;
    if let Some(kernel) = kernel {
        lab.set_kernel(kernel);
    }
    if !no_config {
        let path =
            config.unwrap_or_else(|| workspace_root().join("harness/fixtures/vm-static.toml"));
        let text =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        lab.with_config(&text)?;
        eprintln!("lab: /state/config.toml from {}", path.display());
    }
    let run_dir = lab.run_dir.clone();
    lab.start_kea()?;
    lab.start_dnsmasq()?;
    let http = daemons::http_server(
        &lab.isp0,
        "203.0.113.1",
        8080,
        &run_dir.join("isp-http"),
        ISP_HTTP_BODY,
    )?;
    lab.daemons.push(http);
    let mut extra = chaos.map_or_else(String::new, |c| format!("openfeo.chaos={c}"));
    if let Some((listen, listener)) = panel {
        // To the router the browser is the LAN host; the host it names is the relay's, which
        // a harness build is told to take as its own.
        lab.lan_side_host()?;
        relay::start(listener, relay::into_ns(&lab.lan0, ROUTER_HTTPS))?;
        extra = format!("{extra} openfeo.panel_host={}", listen.ip());
        eprintln!(
            "lab: the panel is at https://{listen}/ (the certificate is the router's own; \
             compare its fingerprint with the console's)"
        );
    }
    eprintln!(
        "lab: p0 <-> isp0 wan0 {ISP0_ADDR} (kea-dhcp4 60 s leases, dnsmasq for isp.example, \
         http :8080), p1 <-> isp1 wan1 {ISP1_ADDR}, p2 <-> lan0; --config \
         harness/fixtures/vm-dhcp.toml takes the WAN address from Kea; serial console follows, \
         Ctrl-A x quits"
    );
    let status = lab.boot_interactive(&extra)?.wait()?;
    Ok(if status.success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn check() -> Result<ExitCode> {
    let mut all_ok = true;
    let mut report = |name: &str, ok: bool, detail: &str| {
        println!("{name:<30} {}{detail}", if ok { "ok" } else { "MISSING" });
        all_ok &= ok;
    };
    let kvm = qemu::accel() == "kvm";
    println!(
        "{:<30} {}",
        "/dev/kvm",
        if kvm { "ok" } else { "no (tcg fallback: slow)" }
    );
    let tun = File::options()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .is_ok();
    report("/dev/net/tun", tun, "");
    for bin in [
        "qemu-system-x86_64",
        "ip",
        "kea-dhcp4",
        "kea-dhcp6",
        "busybox",
        "dnsmasq",
        "dig",
        "ntpdate",
        "radvd",
        "rdisc6",
        "pppd",
        "pppoe-server",
        "mkfs.ext4",
        "ping",
        "python3",
        "musl-gcc",
        "pkg-config",
        "bison",
        "flex",
    ] {
        report(bin, on_path(bin), "");
    }
    report_web(&mut report);
    for (daemon, rendered) in [
        ("kea-dhcp4", daemons::render_kea_dhcp4("lo")),
        (
            "kea-dhcp6",
            daemons::render_kea_dhcp6(&daemons::Kea6Config {
                iface: "lo".to_owned(),
                ..daemons::Kea6Config::isp("2001:db8:100::/48".parse().ok())
            }),
        ),
    ] {
        let what = format!("{daemon} reads our config");
        match kea_config_check(daemon, &rendered) {
            Ok(()) => report(&what, true, ""),
            Err(detail) => report(
                &what,
                false,
                &format!(
                    " ({detail}; if Kea cannot open the file on Ubuntu: unload \
                     /etc/apparmor.d/usr.sbin.{daemon}, ADR-0006)"
                ),
            ),
        }
    }
    report(
        "busybox udhcpc6 applet",
        busybox_has("udhcpc6"),
        " (the stateless DHCPv6 reference client)",
    );
    let sandbox_ok = sandbox_works()?;
    report(
        "unprivileged user namespaces",
        sandbox_ok,
        if sandbox::is_inside() {
            " (already inside one)"
        } else {
            ""
        },
    );
    // After the row that explains a "no" without user namespaces (#48).
    report_ppp(sandbox_ok)?;
    report_sandbox_probes(&mut report, sandbox_ok)?;
    match Lab::kernel_path() {
        Ok(path) => report("kernel image", true, &format!(" ({})", path.display())),
        Err(err) => report("kernel image", false, &format!(" ({err})")),
    }
    Ok(if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// `kea-dhcp4 -t` on the lab's config written outside `/etc/kea`, as the harness does. Fails
/// under Ubuntu's stock AppArmor profile for Kea, and on a Kea that rejects something in the
/// template; the error carries Kea's own message so the cause is on the console.
fn kea_config_check(daemon: &str, rendered: &str) -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!("openfeo-harness-check-{}", std::process::id()));
    let config = dir.join(format!("{daemon}.json"));
    let result = (|| {
        std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        std::fs::write(&config, rendered)
            .map_err(|e| format!("write {}: {e}", config.display()))?;
        let output = Command::new(daemon)
            .arg("-t")
            .arg(&config)
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .stdout(Stdio::piped())
            .output()
            .map_err(|e| format!("run {daemon}: {e}"))?;
        if output.status.success() {
            return Ok(());
        }
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        Err(kea_error_line(&text))
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

/// The message of Kea's first `ERROR` line without its timestamp and logger tag, else the first
/// non-empty line of the output.
fn kea_error_line(output: &str) -> String {
    let Some(line) = output
        .lines()
        .find(|line| line.contains(" ERROR "))
        .or_else(|| output.lines().find(|line| !line.trim().is_empty()))
    else {
        return "no output".to_owned();
    };
    let message = if line.contains(" ERROR ") {
        line.find("] ").map_or(line, |end| &line[end + 2..])
    } else {
        line
    };
    message.trim().to_owned()
}

/// Whether the installed busybox carries `applet` (Ubuntu's `busybox-static` and Arch's
/// `busybox` both carry `udhcpc6`).
fn busybox_has(applet: &str) -> bool {
    Command::new("busybox")
        .arg("--list")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .any(|line| line.trim() == applet)
        })
}

/// What the web workspace needs: Node and npm for its own checks (`make web-lint`,
/// `make web-test`) and the panel's build, `cargo about` for the notices that build writes, and
/// Playwright's Chromium for the browser scenarios, which skip without it.
fn report_web(report: &mut impl FnMut(&str, bool, &str)) {
    match web::node_version() {
        Ok(version) => report("node >= 22.12", true, &format!(" ({version})")),
        Err(why) => report("node >= 22.12", false, &format!(" ({why})")),
    }
    report("npm", on_path("npm"), "");
    report("web/node_modules", web::installed(), " (make web-install)");
    // `make panel` writes the Rust crates' notices with it, and refuses a version that is not
    // the Makefile's, which `make check-env` hands over.
    let wanted = std::env::var("OPENFEO_CARGO_ABOUT").ok();
    let (ok, detail) = about_row(
        cargo_about().as_deref(),
        wanted.as_deref().filter(|version| !version.is_empty()),
    );
    report("cargo about", ok, &detail);
    match web::chromium() {
        Ok(_) => println!("{:<30} ok", "Playwright's Chromium"),
        Err(why) => println!(
            "{:<30} no ({why}; the browser and client scenarios skip: make panel-browser)",
            "Playwright's Chromium"
        ),
    }
}

/// The `cargo about` row: what the installed tool `said` of itself (`cargo-about 0.9.2`), held
/// to the version `make panel` takes when one was `wanted`. Whether it will do, and the detail
/// to print beside it.
fn about_row(said: Option<&str>, wanted: Option<&str>) -> (bool, String) {
    match (said, wanted) {
        (Some(said), Some(wanted)) if said.split_whitespace().nth(1) == Some(wanted) => {
            (true, format!(" ({said})"))
        }
        (Some(said), Some(wanted)) => (
            false,
            format!(
                " ({said}, and make panel takes {wanted}: cargo install cargo-about --locked --version {wanted})"
            ),
        ),
        (Some(said), None) => (
            true,
            format!(" ({said}; run make check-env to hold it to the Makefile's version)"),
        ),
        (None, Some(wanted)) => (
            false,
            format!(" (cargo install cargo-about --locked --version {wanted})"),
        ),
        (None, None) => (
            false,
            " (cargo install cargo-about --locked, at the Makefile's CARGO_ABOUT_VERSION)"
                .to_owned(),
        ),
    }
}

/// The installed `cargo about`'s version, as it says it: a cargo subcommand, found wherever
/// cargo looks.
fn cargo_about() -> Option<String> {
    let said = std::process::Command::new("cargo")
        .args(["about", "--version"])
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    let version = String::from_utf8_lossy(&said.stdout).trim().to_owned();
    (!version.is_empty()).then_some(version)
}

fn on_path(bin: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(bin).is_file()))
}

/// `probe-nft`: enter the sandbox and ask the kernel.
fn probe_nft() -> Result<ExitCode> {
    sandbox::enter()?;
    probe_exit(nftprobe::require_expressions())
}

/// `probe-vlan`: enter the sandbox and try to create a VLAN link.
fn probe_vlan() -> Result<ExitCode> {
    sandbox::enter()?;
    probe_exit(vlanprobe::require_vlan_links())
}

/// `probe-egress`: enter the sandbox and ask the kernel for a chain on a device's way out.
fn probe_egress() -> Result<ExitCode> {
    sandbox::enter()?;
    probe_exit(nftprobe::require_netdev_egress())
}

/// A probe's answer as an exit code: success, [`PROBE_SKIP`] for a [`scenario::Skip`] (printed
/// on stderr for the parent to show), or the error itself.
fn probe_exit(result: Result<()>) -> Result<ExitCode> {
    match result {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(err) if err.downcast_ref::<scenario::Skip>().is_some() => {
            eprintln!("{err}");
            Ok(ExitCode::from(PROBE_SKIP))
        }
        Err(err) => Err(err),
    }
}

/// Re-run ourselves with `probe-nft` (the probe needs the sandbox, see [`sandbox_works`]):
/// `Ok(Ok(()))` when the kernel runs every expression the ruleset uses, `Ok(Err(reason))` when
/// it cannot load their modules (the sandboxed nft scenarios will skip), `Err` when the probe
/// itself broke.
fn nft_expressions_work() -> Result<Result<(), String>> {
    probe_in_child("probe-nft")
}

fn vlan_links_work() -> Result<Result<(), String>> {
    probe_in_child("probe-vlan")
}

/// The nft and VLAN probes, which run in the sandbox: without user namespaces they are missing,
/// said plainly rather than by an error on the way in (#48).
fn report_sandbox_probes(
    report: &mut impl FnMut(&str, bool, &str),
    sandbox_ok: bool,
) -> Result<()> {
    let needs_userns = " (needs unprivileged user namespaces; see above)";
    if sandbox_ok {
        match nft_expressions_work()? {
            Ok(()) => report("nft ct/fib/nat expressions", true, ""),
            Err(detail) => report("nft ct/fib/nat expressions", false, &format!(" ({detail})")),
        }
        match vlan_links_work()? {
            Ok(()) => report("802.1Q VLAN links", true, ""),
            Err(detail) => report("802.1Q VLAN links", false, &format!(" ({detail})")),
        }
        // The traffic scenarios (SPEC §7.5) skip without it, as the nft ones do above.
        match probe_in_child("probe-egress")? {
            Ok(()) => report("nft netdev egress hook", true, ""),
            Err(detail) => report("nft netdev egress hook", false, &format!(" ({detail})")),
        }
    } else {
        report("nft ct/fib/nat expressions", false, needs_userns);
        report("802.1Q VLAN links", false, needs_userns);
        report("nft netdev egress hook", false, needs_userns);
    }
    Ok(())
}

/// `/dev/ppp` and the PPPoE plugin, reported but not fatal: the PPPoE scenarios (M3) skip without
/// them, as the VLAN ones do without 8021q. The device is opened from the sandbox (`ppp_generic`
/// wants `CAP_NET_ADMIN` in the opener's user namespace), so without user namespaces the row says
/// so instead of failing on the way in (#48).
fn report_ppp(sandbox_ok: bool) -> Result<()> {
    if sandbox_ok {
        match probe_in_child("probe-ppp")? {
            Ok(()) => println!("{:<30} ok", "/dev/ppp"),
            Err(detail) => println!(
                "{:<30} no ({detail}; the PPPoE scenarios skip: load ppp_generic and add udev: KERNEL==\"ppp\", GROUP=\"<your group>\", MODE=\"0660\")",
                "/dev/ppp"
            ),
        }
    } else {
        println!(
            "{:<30} no (needs unprivileged user namespaces; see above)",
            "/dev/ppp"
        );
    }
    match daemons::pppd_plugin() {
        Ok(path) => println!("{:<30} ok ({})", "pppd PPPoE plugin", path.display()),
        Err(err) => println!("{:<30} no ({err:#})", "pppd PPPoE plugin"),
    }
    Ok(())
}

fn probe_ppp() -> Result<ExitCode> {
    sandbox::enter()?;
    probe_exit(
        File::options()
            .read(true)
            .write(true)
            .open("/dev/ppp")
            .map(drop)
            .map_err(|err| scenario::Skip(format!("/dev/ppp: {err}")).into()),
    )
}

/// Re-run ourselves with a hidden probe subcommand (the sandbox is entered in a child, see
/// [`sandbox_works`]): `Ok(Ok(()))` when the kernel can, `Ok(Err(reason))` when the probe
/// skipped, an error when the probe itself failed.
fn probe_in_child(subcommand: &str) -> Result<Result<(), String>> {
    let exe = std::env::current_exe().context("current_exe")?;
    let output = Command::new(exe)
        .arg(subcommand)
        .stdin(Stdio::null())
        .output()
        .context("spawn self")?;
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if output.status.success() {
        Ok(Ok(()))
    } else if output.status.code() == Some(i32::from(PROBE_SKIP)) {
        Ok(Err(stderr))
    } else {
        anyhow::bail!("{subcommand} failed: {stderr}")
    }
}

/// Re-run ourselves with the hidden subcommand: entering a user namespace needs a
/// single-threaded process and is not reversible, so it is tried in a child.
fn sandbox_works() -> Result<bool> {
    let exe = std::env::current_exe().context("current_exe")?;
    let status = Command::new(exe)
        .arg("check-sandbox")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("spawn self")?;
    Ok(status.success())
}

#[cfg(test)]
mod tests {
    use super::{about_row, kea_error_line};

    #[test]
    fn kea_error_line_keeps_the_message_without_the_log_prefix() {
        let output = "2026-10-31 06:51:14.457 INFO  [kea-dhcp4.dhcp4/395.140188485249472] DHCP4_CONFIG_RECEIVED\n\
                      2026-10-31 06:51:14.458 ERROR [kea-dhcp4.dhcp4/395.140188485249472] DHCP4_PARSER_FAIL failed to create or run parser for configuration element subnet4: definition for the option 'dhcp4.classless-static-route' does not exist (/run/kea-dhcp4.json:19:21)\n";
        assert_eq!(
            kea_error_line(output),
            "DHCP4_PARSER_FAIL failed to create or run parser for configuration element subnet4: \
             definition for the option 'dhcp4.classless-static-route' does not exist \
             (/run/kea-dhcp4.json:19:21)"
        );
    }

    #[test]
    fn kea_error_line_falls_back_to_the_first_line_of_output() {
        assert_eq!(
            kea_error_line("\nkea-dhcp4: Permission denied\n"),
            "kea-dhcp4: Permission denied"
        );
        assert_eq!(kea_error_line(""), "no output");
    }

    /// `make panel` takes one version of `cargo about`, the Makefile's: a machine with another
    /// cannot build the image, and the check must not say it can.
    #[test]
    fn the_cargo_about_row_holds_the_tool_to_the_makefiles_version() {
        assert_eq!(
            about_row(Some("cargo-about 0.9.2"), Some("0.9.2")),
            (true, " (cargo-about 0.9.2)".to_owned())
        );
        assert_eq!(
            about_row(Some("cargo-about 0.9.1"), Some("0.9.2")),
            (
                false,
                " (cargo-about 0.9.1, and make panel takes 0.9.2: cargo install cargo-about --locked --version 0.9.2)"
                    .to_owned()
            )
        );
        // 0.9.20 is not 0.9.2.
        assert!(!about_row(Some("cargo-about 0.9.20"), Some("0.9.2")).0);
        assert_eq!(
            about_row(None, Some("0.9.2")),
            (
                false,
                " (cargo install cargo-about --locked --version 0.9.2)".to_owned()
            )
        );
        // Run by hand there is no version to hold it to, and the row says so.
        assert_eq!(
            about_row(Some("cargo-about 0.9.1"), None),
            (
                true,
                " (cargo-about 0.9.1; run make check-env to hold it to the Makefile's version)"
                    .to_owned()
            )
        );
        assert!(!about_row(None, None).0);
    }
}
