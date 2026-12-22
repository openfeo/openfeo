// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! M4 part 1a in QEMU: the router's API (SPEC §8.3, §9, §12) from the LAN side, on the DHCP WAN
//! fixture. The listener and its certificate, the first password and login, the refusals (a
//! foreign `Host`, a foreign `Origin`, no token), state over three transports, events and
//! counters as the WAN goes and comes and traffic flows. `harness = false`: this binary is its
//! own runner; an optional first argument filters scenarios by substring.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{Context as _, ensure};
use openfeo_config::api::{
    ApplyConfigRequest, ErrorCode, GetStateResponse, GetStatusResponse, LogLevel, LogLine,
    LogsRequest, LogsResponse, Request, Route, RouteKind, client_msg, request, server_msg,
};
use openfeo_config::events::Event;
use openfeo_config::state::{
    AddressOrigin, ConfigEffectKind, DeviceTraffic, State, Throttle, ThrottleIdle, Traffic,
    WanKind, WanPhase, WanState,
};
use openfeo_config::{Config, Lan, LanDhcp, PortForward, PppoeWan, Shaping, StaticLease, wan};
use openfeo_harness::apiclient::{Api, Ws};
use openfeo_harness::daemons;
use openfeo_harness::lab::{BOOT_TIMEOUT, ISP_HTTP_BODY, Lab};
use openfeo_harness::lanclient;
use openfeo_harness::lines::{Cursor, Regex};
use openfeo_harness::qmp::Qmp;
use openfeo_harness::sandbox;
use openfeo_harness::scenario::{Scenario, run_all};
use openfeo_harness::traffic::{self, Measured};
use openfeo_harness::web;
use serde_json::json;

const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "the_api_answers_on_the_lan_over_https_and_port_80_redirects",
        run: the_api_answers_on_the_lan_over_https_and_port_80_redirects,
    },
    Scenario {
        name: "the_certificate_is_the_one_the_console_printed",
        run: the_certificate_is_the_one_the_console_printed,
    },
    Scenario {
        name: "a_router_with_no_password_lets_one_lan_client_set_it_once",
        run: a_router_with_no_password_lets_one_lan_client_set_it_once,
    },
    Scenario {
        name: "a_wrong_password_waits_longer_each_time",
        run: a_wrong_password_waits_longer_each_time,
    },
    Scenario {
        name: "a_foreign_host_and_a_foreign_origin_are_refused",
        run: a_foreign_host_and_a_foreign_origin_are_refused,
    },
    Scenario {
        name: "a_websocket_that_says_nothing_for_five_seconds_is_closed",
        run: a_websocket_that_says_nothing_for_five_seconds_is_closed,
    },
    Scenario {
        name: "state_agrees_over_grpc_websocket_and_json",
        run: state_agrees_over_grpc_websocket_and_json,
    },
    Scenario {
        name: "losing_the_wan_carrier_pushes_down_and_its_return_pushes_up",
        run: losing_the_wan_carrier_pushes_down_and_its_return_pushes_up,
    },
    Scenario {
        name: "counters_rise_while_the_lan_fetches_from_the_isp",
        run: counters_rise_while_the_lan_fetches_from_the_isp,
    },
    Scenario {
        name: "changing_the_password_ends_the_other_session",
        run: changing_the_password_ends_the_other_session,
    },
    Scenario {
        name: "nothing_answers_on_the_wan_side",
        run: nothing_answers_on_the_wan_side,
    },
    Scenario {
        name: "a_restart_of_the_router_process_logs_everyone_out",
        run: a_restart_of_the_router_process_logs_everyone_out,
    },
    Scenario {
        name: "the_api_answers_by_name_over_ipv6",
        run: the_api_answers_by_name_over_ipv6,
    },
    Scenario {
        name: "a_refused_config_keeps_its_password",
        run: a_refused_config_keeps_its_password,
    },
    Scenario {
        name: "an_unreadable_config_offers_no_first_password",
        run: an_unreadable_config_offers_no_first_password,
    },
    Scenario {
        name: "a_harness_build_takes_one_extra_host_name",
        run: a_harness_build_takes_one_extra_host_name,
    },
    Scenario {
        name: "the_javascript_client_works_from_the_lan",
        run: the_javascript_client_works_from_the_lan,
    },
    Scenario {
        name: "the_javascript_client_changes_config_from_the_lan",
        run: the_javascript_client_changes_config_from_the_lan,
    },
    Scenario {
        name: "the_panel_in_a_browser_on_the_lan",
        run: the_panel_in_a_browser_on_the_lan,
    },
    Scenario {
        name: "the_panel_changes_config_in_a_browser",
        run: the_panel_changes_config_in_a_browser,
    },
    Scenario {
        name: "a_subnet_change_not_confirmed_is_reverted",
        run: a_subnet_change_not_confirmed_is_reverted,
    },
    Scenario {
        name: "a_subnet_change_is_confirmed_from_the_new_address",
        run: a_subnet_change_is_confirmed_from_the_new_address,
    },
    Scenario {
        name: "an_immediate_apply_stands_at_once",
        run: an_immediate_apply_stands_at_once,
    },
    Scenario {
        name: "a_restart_during_the_window_discards_the_change",
        run: a_restart_during_the_window_discards_the_change,
    },
    Scenario {
        name: "what_the_router_refuses_changes_nothing",
        run: what_the_router_refuses_changes_nothing,
    },
    Scenario {
        name: "a_router_on_defaults_over_a_refused_file_takes_no_apply",
        run: a_router_on_defaults_over_a_refused_file_takes_no_apply,
    },
    Scenario {
        name: "a_validation_says_who_it_moves",
        run: a_validation_says_who_it_moves,
    },
    Scenario {
        name: "no_secret_comes_back",
        run: no_secret_comes_back,
    },
    Scenario {
        name: "a_lan_change_leaves_a_dhcp_wan_alone",
        run: a_lan_change_leaves_a_dhcp_wan_alone,
    },
    Scenario {
        name: "a_lan_change_leaves_a_pppoe_session_alone",
        run: a_lan_change_leaves_a_pppoe_session_alone,
    },
    Scenario {
        name: "a_wan_changes_type_while_running",
        run: a_wan_changes_type_while_running,
    },
    Scenario {
        name: "a_vlan_tag_moves_the_wan",
        run: a_vlan_tag_moves_the_wan,
    },
    Scenario {
        name: "a_lan_is_added_and_removed_while_running",
        run: a_lan_is_added_and_removed_while_running,
    },
    Scenario {
        name: "leases_survive_a_change_that_is_taken_back",
        run: leases_survive_a_change_that_is_taken_back,
    },
    Scenario {
        name: "leases_survive_a_restart_after_the_clock_stepped",
        run: leases_survive_a_restart_after_the_clock_stepped,
    },
    Scenario {
        name: "a_lease_is_listed_and_keeps_its_joined_time",
        run: a_lease_is_listed_and_keeps_its_joined_time,
    },
    Scenario {
        name: "an_hour_of_counters_is_kept_with_nobody_watching",
        run: an_hour_of_counters_is_kept_with_nobody_watching,
    },
    Scenario {
        name: "the_panel_shows_the_hour_and_the_leases_in_a_browser",
        run: the_panel_shows_the_hour_and_the_leases_in_a_browser,
    },
    Scenario {
        name: "the_state_says_which_resolvers_are_in_use",
        run: the_state_says_which_resolvers_are_in_use,
    },
    Scenario {
        name: "the_routes_dump_has_the_default_route_and_each_lans_subnet",
        run: the_routes_dump_has_the_default_route_and_each_lans_subnet,
    },
    Scenario {
        name: "the_panel_shows_the_routes_the_ports_and_the_log_in_a_browser",
        run: the_panel_shows_the_routes_the_ports_and_the_log_in_a_browser,
    },
    Scenario {
        name: "the_javascript_client_reads_the_routes_and_the_log_from_the_lan",
        run: the_javascript_client_reads_the_routes_and_the_log_from_the_lan,
    },
    Scenario {
        name: "the_log_is_read_by_level_and_text_and_followed",
        run: the_log_is_read_by_level_and_text_and_followed,
    },
    Scenario {
        name: "no_line_in_the_log_holds_a_password_or_a_token",
        run: no_line_in_the_log_holds_a_password_or_a_token,
    },
    Scenario {
        name: "a_restart_asked_over_the_api_stops_in_order_and_keeps_the_leases",
        run: a_restart_asked_over_the_api_stops_in_order_and_keeps_the_leases,
    },
    Scenario {
        name: "a_restart_ends_the_pppoe_session_first",
        run: a_restart_ends_the_pppoe_session_first,
    },
    Scenario {
        name: "a_restart_does_not_wait_for_a_concentrator_that_says_nothing",
        run: a_restart_does_not_wait_for_a_concentrator_that_says_nothing,
    },
    Scenario {
        name: "a_restart_asked_while_a_change_is_pending_comes_back_on_the_confirmed_config",
        run: a_restart_asked_while_a_change_is_pending_comes_back_on_the_confirmed_config,
    },
    Scenario {
        name: "the_panel_changes_the_settings_and_restarts_the_router",
        run: the_panel_changes_the_settings_and_restarts_the_router,
    },
    Scenario {
        name: "the_routers_kernel_takes_the_traffic_tables",
        run: the_routers_kernel_takes_the_traffic_tables,
    },
    Scenario {
        name: "a_device_moving_through_the_wan_is_counted_and_one_at_home_is_not",
        run: a_device_moving_through_the_wan_is_counted_and_one_at_home_is_not,
    },
    Scenario {
        name: "a_throttle_holds_a_device_both_ways_and_a_lift_frees_it",
        run: a_throttle_holds_a_device_both_ways_and_a_lift_frees_it,
    },
    Scenario {
        name: "a_new_firewall_leaves_a_held_device_held",
        run: a_new_firewall_leaves_a_held_device_held,
    },
    Scenario {
        name: "a_throttle_for_seconds_ends_by_itself",
        run: a_throttle_for_seconds_ends_by_itself,
    },
    Scenario {
        name: "a_permanent_throttle_outlives_a_restart",
        run: a_permanent_throttle_outlives_a_restart,
    },
    Scenario {
        name: "a_line_speed_taken_out_idles_the_throttle_and_put_back_restores_it",
        run: a_line_speed_taken_out_idles_the_throttle_and_put_back_restores_it,
    },
    Scenario {
        name: "the_smallest_cap_still_passes",
        run: the_smallest_cap_still_passes,
    },
    Scenario {
        name: "one_cap_holds_ipv4_and_ipv6_together",
        run: one_cap_holds_ipv4_and_ipv6_together,
    },
    Scenario {
        name: "a_throttle_holds_over_pppoe",
        run: a_throttle_holds_over_pppoe,
    },
    Scenario {
        name: "a_tagged_lan_and_a_second_lan_are_counted_and_capped",
        run: a_tagged_lan_and_a_second_lan_are_counted_and_capped,
    },
    Scenario {
        name: "the_javascript_client_reads_traffic_and_throttles_from_the_lan",
        run: the_javascript_client_reads_traffic_and_throttles_from_the_lan,
    },
    Scenario {
        name: "the_panel_shows_who_is_using_the_line_in_a_browser",
        run: the_panel_shows_who_is_using_the_line_in_a_browser,
    },
];

// --- who is using the line (M4 part 4a, SPEC §7.5) -------------------------------------------

/// The two traffic tables as the router generates them, on the router's own kernel: the
/// applier says it made them with nobody held, no pass of it failed, and the state names no
/// `traffic` among what is unhealthy. The sandbox suite holds the same tables to whatever
/// kernel the host has; this is the one the image is built with.
fn the_routers_kernel_takes_the_traffic_tables(lab: &mut Lab) -> anyhow::Result<()> {
    let (api, token, _wan) = boot_claimed(lab)?;
    let console = lab.console()?;
    console.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: traffic: tables applied, 0 held"),
        BOOT_TIMEOUT,
    )?;
    ensure!(
        console.count(&re(r"apply traffic failed")) == 0,
        "a pass of the traffic applier failed"
    );
    let system = api.grpc_state(&token)?.system.context("no system")?;
    ensure!(
        !system.unhealthy.iter().any(|name| name == "traffic"),
        "traffic is unhealthy: {:?}",
        system.unhealthy
    );
    ensure!(system.healthy, "unhealthy: {:?}", system.unhealthy);
    no_task_failed(lab)
}

/// The lab's line: 40 Mbit/s down and 8 up, in kbit/s as the config has them.
const LINE_KBIT: (u32, u32) = (40_000, 8_000);
/// The share the scenarios hold a device to, and what it comes to of that line, down and up.
const SHARE: u32 = 25;
const CAPS_BPS: (u64, u64) = (10_000_000, 2_000_000);
const CAPS_MBIT: (f64, f64) = (10.0, 2.0);
/// What a transfer is offered at, down and up: under the line and over the caps.
const OFFERED_MBIT: (u32, u32) = (30, 6);
/// How long a transfer that is judged runs, and how many of its first seconds are not judged.
const FLOW_SECS: u32 = 12;
const SETTLING: usize = 3;
/// The ISP side's end of every transfer.
const TRAFFIC_PORT: u16 = 5201;
const ISP_TRAFFIC: &str = "203.0.113.1:5201";
const ISP_TRAFFIC6: &str = "[2001:db8:ffff::1]:5201";
const RULESET_APPLIED: &str = r"openfeo: ruleset applied: ";

/// A router with a line to share and two hosts on `lan0`.
struct Line {
    api: Api,
    token: String,
    ws: Ws,
    /// The LAN host's hardware address (192.168.1.2, the lab's `lan0` namespace).
    first: String,
    /// The second host's (192.168.1.3, the lab's `lan1` namespace on the router's `p3`).
    second: String,
    /// The ISP side's end; it stops when the line goes.
    _isp: daemons::Daemon,
}

/// `config` with the first WAN's line speed said in both directions.
fn line_speed(config: &Config, down_kbit: u32, up_kbit: u32) -> Config {
    let mut with = config.clone();
    if let Some(wan) = with.wans.first_mut() {
        wan.shaping = Some(Shaping {
            download_kbit: Some(down_kbit),
            upload_kbit: Some(up_kbit),
        });
    }
    with
}

/// Change the running config by `edit`: one apply, and its confirm.
fn changed(ws: &mut Ws, edit: impl FnOnce(&mut Config)) -> anyhow::Result<()> {
    let view = ws.config()?;
    let mut config = view.config.context("no config")?;
    edit(&mut config);
    applied(ws, &config, &view.tag, false, 10)?;
    ws.confirm()?
        .map_err(|error| anyhow::anyhow!("the confirm was refused: {error:?}"))
}

/// The line's speed set, by an apply and a confirm.
fn with_line(ws: &mut Ws, (down_kbit, up_kbit): (u32, u32)) -> anyhow::Result<()> {
    changed(ws, |config| {
        *config = line_speed(config, down_kbit, up_kbit);
    })
}

/// Boot the DHCP fixture with a second host: the password set, the ISP side's end of the
/// transfers listening, `p3` put in `lan0` beside `p2` (and the line's speed said, if one is
/// given) by one apply and its confirm, and the lab's `lan1` namespace placed on `lan0`'s
/// subnet by hand.
fn boot_hosts(lab: &mut Lab, line: Option<(u32, u32)>) -> anyhow::Result<Line> {
    lab.add_lan1()?;
    let (api, token, _wan) = boot_claimed(lab)?;
    let isp = traffic::serve(&lab.isp0, TRAFFIC_PORT)?;
    let mut ws = api.ws_with(&token)?;
    changed(&mut ws, |config| {
        if let Some(lan) = config.lans.first_mut() {
            lan.ports.push("p3".to_owned());
        }
        if let Some((down_kbit, up_kbit)) = line {
            *config = line_speed(config, down_kbit, up_kbit);
        }
    })?;
    let second = lab.lan1.as_ref().context("the lab has no lan1")?;
    Lab::host(second, "lan1", "192.168.1.3/24", "192.168.1.1")?;
    Ok(Line {
        first: traffic::mac_of(&lab.lan0, "lan0")?,
        second: traffic::mac_of(second, "lan1")?,
        api,
        token,
        ws,
        _isp: isp,
    })
}

/// [`boot_hosts`] with the lab's line.
fn boot_line(lab: &mut Lab) -> anyhow::Result<Line> {
    boot_hosts(lab, Some(LINE_KBIT))
}

/// The lab's second host.
fn second_host(lab: &Lab) -> anyhow::Result<&openfeo_harness::netns::NetNs> {
    lab.lan1.as_ref().context("the lab has no lan1")
}

/// A transfer the router holds: within 15% of the cap, over the seconds that are judged.
fn held(what: &str, measured: &Measured, cap_mbit: f64) -> anyhow::Result<()> {
    let rate = measured.mbit_after(SETTLING);
    eprintln!(
        "traffic: {what}: {rate:.2} Mbit/s against a cap of {cap_mbit} ({:?})",
        measured.per_sec
    );
    ensure!(
        (rate - cap_mbit).abs() <= cap_mbit * 0.15,
        "{what} is not held: {rate:.2} Mbit/s against a cap of {cap_mbit}: {:?}",
        measured.per_sec
    );
    Ok(())
}

/// A transfer the router does not hold: above twice the cap.
fn not_held(what: &str, measured: &Measured, cap_mbit: f64) -> anyhow::Result<()> {
    let rate = measured.mbit_after(SETTLING);
    eprintln!(
        "traffic: {what}: {rate:.2} Mbit/s, not held to {cap_mbit} ({:?})",
        measured.per_sec
    );
    ensure!(
        rate > cap_mbit * 2.0,
        "{what} is held: {rate:.2} Mbit/s against a cap of {cap_mbit}: {:?}",
        measured.per_sec
    );
    Ok(())
}

/// A pull from the ISP by a host in `ns`, offered as every judged pull is.
fn pull_of(ns: &openfeo_harness::netns::NetNs) -> anyhow::Result<traffic::Flow> {
    traffic::pull(ns, ISP_TRAFFIC.parse()?, OFFERED_MBIT.0, FLOW_SECS)
}

/// A push to the ISP by a host in `ns`, offered as every judged push is.
fn push_of(ns: &openfeo_harness::netns::NetNs) -> anyhow::Result<traffic::Flow> {
    traffic::push(ns, ISP_TRAFFIC.parse()?, OFFERED_MBIT.1, FLOW_SECS)
}

/// The throttle of `mac` in a state, if it has one.
fn throttle_of<'a>(state: &'a State, mac: &str) -> Option<&'a Throttle> {
    state.throttles.iter().find(|throttle| throttle.mac == mac)
}

/// A throttle in force: the share asked, the caps in the kernel, and nothing idle about it.
fn in_force(throttle: &Throttle, percent: u32, caps_bps: (u64, u64)) -> bool {
    throttle.percent == percent
        && throttle.idle() == ThrottleIdle::Unspecified
        && (throttle.down_bps, throttle.up_bps) == caps_bps
}

/// Hold a device, and take a refusal, or a throttle that is not in force, for a failure of
/// the scenario.
fn hold(
    ws: &mut Ws,
    mac: &str,
    percent: u32,
    secs: u32,
    caps_bps: (u64, u64),
) -> anyhow::Result<Throttle> {
    let throttle = ws
        .throttle(mac, percent, secs)?
        .map_err(|error| anyhow::anyhow!("the throttle was refused: {error:?}"))?;
    ensure!(
        throttle.mac == mac && in_force(&throttle, percent, caps_bps),
        "the throttle is not in force as asked: {throttle:?}"
    );
    Ok(throttle)
}

/// Ask for the state until `wanted` holds of it.
fn state_becomes(
    ws: &mut Ws,
    what: &str,
    wanted: impl Fn(&State) -> bool,
) -> anyhow::Result<State> {
    let deadline = Instant::now() + SOON;
    loop {
        let state = ws.request_state()?;
        if wanted(&state) {
            return Ok(state);
        }
        ensure!(
            Instant::now() < deadline,
            "the state never showed {what}: its throttles are {:?}",
            state.throttles
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// A device's row in a read, if it has one.
fn row<'a>(read: &'a Traffic, mac: &str) -> Option<&'a DeviceTraffic> {
    read.devices.iter().find(|device| device.mac == mac)
}

/// A device's totals in a read, down and up: nothing, for one never seen.
fn totals(read: &Traffic, mac: &str) -> (u64, u64) {
    row(read, mac).map_or((0, 0), |device| (device.down_bytes, device.up_bytes))
}

/// Every push on `traffic` from now until `until`.
fn pushes_until(pushes: &mut Ws, until: Instant) -> anyhow::Result<Vec<Traffic>> {
    let mut reads = Vec::new();
    while Instant::now() < until {
        reads.push(pushes.traffic_push(SOON)?);
    }
    Ok(reads)
}

/// The newest push once these devices' totals have stood still for two pushes running,
/// counted from now: what the socket was sent before is read past first.
fn at_rest(pushes: &mut Ws, macs: &[&str]) -> anyhow::Result<Traffic> {
    while pushes.traffic_push(Duration::from_millis(5)).is_ok() {}
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut last = pushes.traffic_push(SOON)?;
    let mut still = 0;
    loop {
        let next = pushes.traffic_push(SOON)?;
        if macs
            .iter()
            .all(|mac| totals(&next, mac) == totals(&last, mac))
        {
            still += 1;
        } else {
            still = 0;
        }
        last = next;
        if still >= 2 {
            return Ok(last);
        }
        ensure!(
            Instant::now() < deadline,
            "the totals never stood still: {last:?}"
        );
    }
}

/// `counted` is within a tenth of what the receiving end `measured`.
fn within_a_tenth(what: &str, counted: u64, measured: u64) -> anyhow::Result<()> {
    eprintln!("traffic: {what}: the router counted {counted} bytes, the receiver {measured}");
    ensure!(
        measured > 0 && counted.abs_diff(measured) * 10 <= measured,
        "{what}: the router counted {counted} bytes and the receiving end {measured}"
    );
    Ok(())
}

/// Each push of `during`: the device on `lan0`, totals that never fall and do rise both ways,
/// and the moment it was last seen following them, never ahead of the read it is in.
fn rises_in_every_push(during: &[Traffic], mac: &str) -> anyhow::Result<()> {
    let seen: Vec<(u64, &DeviceTraffic)> = during
        .iter()
        .filter_map(|read| Some((read.monotonic_ms, row(read, mac)?)))
        .collect();
    ensure!(seen.len() >= 8, "the device was in {} pushes", seen.len());
    ensure!(
        seen.iter().all(|(_, device)| device.lan == "lan0"),
        "the device is not on lan0 throughout: {seen:?}"
    );
    for (what, pick) in [
        (
            "down",
            (|device| device.down_bytes) as fn(&DeviceTraffic) -> u64,
        ),
        ("up", |device| device.up_bytes),
        ("last seen", |device| {
            device.seen_monotonic_ms.unwrap_or_default()
        }),
    ] {
        let values: Vec<u64> = seen.iter().map(|(_, device)| pick(device)).collect();
        ensure!(
            values.windows(2).all(|pair| pair[0] <= pair[1]) && values.first() < values.last(),
            "{what} does not rise: {values:?}"
        );
    }
    ensure!(
        seen.iter()
            .all(|(read_at, device)| device.seen_monotonic_ms.is_some_and(|at| at <= *read_at)),
        "a device was seen after the read it is in: {seen:?}"
    );
    Ok(())
}

/// The reads of one stretch are about a second apart.
fn a_second_apart(reads: &[Traffic]) -> anyhow::Result<()> {
    let apart: Vec<u64> = reads
        .windows(2)
        .map(|pair| pair[1].monotonic_ms.saturating_sub(pair[0].monotonic_ms))
        .collect();
    ensure!(
        !apart.is_empty() && apart.iter().all(|ms| (500..=2_500).contains(ms)),
        "the pushes are not about a second apart: {apart:?}"
    );
    Ok(())
}

/// At home: the second host reads the router's own page and moves a megabyte to and from its
/// neighbour. Nothing of it went through the WAN, and nothing of it is counted for either.
fn nothing_at_home_is_counted(
    lab: &Lab,
    line: &Line,
    pushes: &mut Ws,
    before: &Traffic,
) -> anyhow::Result<()> {
    let both = [line.first.as_str(), line.second.as_str()];
    let second = second_host(lab)?;
    let page = Api::on(second, ROUTER.parse::<SocketAddr>()?, HOST).get("/", None)?;
    ensure!(page.status == 200, "the router's page: {}", page.status);
    let _home = traffic::serve(&lab.lan0, TRAFFIC_PORT)?;
    let neighbour: SocketAddr = "192.168.1.2:5201".parse()?;
    let fetched = traffic::pull(second, neighbour, 8, 1)?.finish()?;
    let sent = traffic::push(second, neighbour, 8, 1)?.finish()?;
    ensure!(
        fetched.total > 900_000 && sent.total > 900_000,
        "the neighbours moved {} and {} bytes",
        fetched.total,
        sent.total
    );
    let after_home = at_rest(pushes, &both)?;
    for mac in both {
        ensure!(
            totals(&after_home, mac) == totals(before, mac),
            "{mac} was counted at home: {:?} then {:?}",
            totals(before, mac),
            totals(&after_home, mac)
        );
    }
    ensure!(
        totals(&after_home, &line.second) == (0, 0),
        "the second host has totals: {:?}",
        row(&after_home, &line.second)
    );
    Ok(())
}

/// SPEC §7.5, §10: a device that moves something through the WAN is on the topic `traffic`
/// each second with its LAN's name and totals that rise as it moves, both ways, and the
/// totals are what the receiving ends counted, to a tenth. `GetTraffic` says the same on the
/// socket and over gRPC. What a device moves at home (to the router itself, and to its
/// neighbour on the same LAN) is counted for neither of them.
fn a_device_moving_through_the_wan_is_counted_and_one_at_home_is_not(
    lab: &mut Lab,
) -> anyhow::Result<()> {
    let mut line = boot_line(lab)?;
    let isp: SocketAddr = ISP_TRAFFIC.parse()?;
    let both = [line.first.as_str(), line.second.as_str()];
    let mut pushes = line.api.ws_with(&line.token)?;
    let start = at_rest(&mut pushes, &both)?;

    // Down, then up: each direction's total is held to what its own transfer moved.
    let secs = 6;
    let pull = traffic::pull(&lab.lan0, isp, OFFERED_MBIT.0, secs)?;
    let mut during = pushes_until(&mut pushes, Instant::now() + Duration::from_secs(6))?;
    a_second_apart(&during)?;
    let pulled = pull.finish()?;
    eprintln!(
        "traffic: while pulling, each second's totals: {:?}",
        during
            .iter()
            .map(|read| totals(read, &line.first))
            .collect::<Vec<_>>()
    );
    let after_pull = at_rest(&mut pushes, &both)?;
    within_a_tenth(
        "the pull",
        totals(&after_pull, &line.first).0 - totals(&start, &line.first).0,
        pulled.total,
    )?;
    let push = traffic::push(&lab.lan0, isp, OFFERED_MBIT.1, secs)?;
    let while_pushing = pushes_until(&mut pushes, Instant::now() + Duration::from_secs(6))?;
    a_second_apart(&while_pushing)?;
    during.extend(while_pushing);
    let uploaded = push.finish()?;
    let after_push = at_rest(&mut pushes, &both)?;
    within_a_tenth(
        "the push",
        totals(&after_push, &line.first).1 - totals(&after_pull, &line.first).1,
        uploaded.total,
    )?;

    rises_in_every_push(&during, &line.first)?;

    // The same read, asked for both ways.
    let rest = row(&after_push, &line.first).context("the device left the read")?;
    let asked = line.ws.traffic()?.context("no read to ask for")?;
    ensure!(
        row(&asked, &line.first) == Some(rest),
        "GetTraffic has {:?}, the topic {rest:?}",
        row(&asked, &line.first)
    );
    let over_grpc = line
        .api
        .grpc_traffic(Some(&line.token))?
        .map_err(|status| anyhow::anyhow!("GetTraffic over gRPC: {status}"))?
        .context("no read over gRPC")?;
    ensure!(
        row(&over_grpc, &line.first) == Some(rest),
        "gRPC has {:?}, the topic {rest:?}",
        row(&over_grpc, &line.first)
    );
    let stranger = line.api.grpc_traffic(None)?;
    ensure!(
        stranger
            .as_ref()
            .is_err_and(|status| status.code() == tonic::Code::Unauthenticated),
        "a read with no session: {stranger:?}"
    );

    nothing_at_home_is_counted(lab, &line, &mut pushes, &after_push)?;
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// A field of an event; empty for one it does not have.
fn field(event: &Event, name: &str) -> String {
    event.fields.get(name).cloned().unwrap_or_default()
}

/// The line with no carrier, and so no default route, is still the line: the throttle stays
/// in force with its caps, and the device is held when the carrier is back.
fn held_across_a_lost_carrier(lab: &Lab, line: &Line) -> anyhow::Result<()> {
    let mut states = line.api.ws_with(&line.token)?;
    states.subscribe("state", 0)?;
    let mut qmp = lab.qmp()?;
    qmp.set_link("p0", false)?;
    let down = states.state_where(SOON, |state| {
        state
            .wans
            .first()
            .is_some_and(|wan| wan.phase() == WanPhase::Down)
    })?;
    ensure!(
        throttle_of(&down, &line.first).is_some_and(|throttle| in_force(throttle, SHARE, CAPS_BPS)),
        "with the WAN down the throttle is {:?}",
        down.throttles
    );
    ensure!(
        down.wans.first().is_some_and(|wan| wan.line),
        "the WAN is not the line while it is down: {:?}",
        down.wans
    );
    qmp.set_link("p0", true)?;
    states.state_where(Duration::from_secs(60), |state| {
        state
            .wans
            .first()
            .is_some_and(|wan| wan.phase() == WanPhase::Up)
    })?;
    held(
        "the pull after the carrier came back",
        &pull_of(&lab.lan0)?.finish()?,
        CAPS_MBIT.0,
    )?;
    Ok(())
}

/// A lift: the event and the console say who asked, the state has no throttle, and a pull
/// is free.
fn a_lift_frees_it(
    lab: &Lab,
    line: &mut Line,
    events: &mut Ws,
    cur: &mut Cursor,
) -> anyhow::Result<()> {
    line.ws
        .lift(&line.first)?
        .map_err(|error| anyhow::anyhow!("the lift was refused: {error:?}"))?;
    let lifted = events.event(SOON, "traffic.lifted")?;
    ensure!(
        (field(&lifted, "mac"), field(&lifted, "why")) == (line.first.clone(), "asked".to_owned()),
        "{lifted:?}"
    );
    lab.console()?.wait_for(
        cur,
        &re(&format!(
            r"openfeo: traffic: lift of {} asked from 192\.168\.1\.2$",
            line.first
        )),
        SOON,
    )?;
    ensure!(
        line.ws.request_state()?.throttles.is_empty(),
        "a lifted throttle is in the state"
    );
    not_held(
        "the pull after the lift",
        &pull_of(&lab.lan0)?.finish()?,
        CAPS_MBIT.0,
    )?;
    Ok(())
}

/// SPEC §7.5: a throttle needs a line whose speed is said. With one, a device held to a
/// quarter of it is held both ways at once, and its neighbour is not; the answer, the state,
/// the event and the console all say so. The line is still the line with its carrier gone,
/// and the device is held when it is back. A lift frees it.
fn a_throttle_holds_a_device_both_ways_and_a_lift_frees_it(lab: &mut Lab) -> anyhow::Result<()> {
    let mut line = boot_hosts(lab, None)?;
    let said = refused(
        line.ws.throttle(&line.first, SHARE, 3600)?,
        ErrorCode::FailedPrecondition,
    )?;
    ensure!(
        said.message == "the line's speed is not set in both directions",
        "{said:?}"
    );
    ensure!(
        line.ws.request_state()?.throttles.is_empty(),
        "a refused throttle is in the state"
    );
    with_line(&mut line.ws, LINE_KBIT)?;

    let mut events = line.api.ws_with(&line.token)?;
    events.subscribe("events", 0)?;
    let mut cur = Cursor::default();
    let answer = hold(&mut line.ws, &line.first, SHARE, 3600, CAPS_BPS)?;
    let throttled = events.event(SOON, "traffic.throttled")?;
    ensure!(
        (
            field(&throttled, "mac"),
            field(&throttled, "percent"),
            field(&throttled, "secs")
        ) == (line.first.clone(), "25".to_owned(), "3600".to_owned()),
        "{throttled:?}"
    );
    // An hour on, by the clock the event was stamped on a moment later.
    let ends = answer.ends_uptime_ms.context("a throttle with no end")?;
    ensure!(
        (3_590_000..=3_600_000).contains(&ends.saturating_sub(throttled.uptime_ms)),
        "the throttle ends at {ends} ms, asked at about {} ms",
        throttled.uptime_ms
    );
    let state = line.ws.request_state()?;
    ensure!(
        throttle_of(&state, &line.first) == Some(&answer) && state.throttles.len() == 1,
        "the state has {:?}, the answer was {answer:?}",
        state.throttles
    );
    lab.console()?.wait_for(
        &mut cur,
        &re(&format!(
            r"openfeo: traffic: throttle of {} to 25% for 3600 s asked from 192\.168\.1\.2$",
            line.first
        )),
        SOON,
    )?;

    // Both ways at once, and the neighbour beside it.
    let second = second_host(lab)?;
    let (pull, push, beside) = (pull_of(&lab.lan0)?, push_of(&lab.lan0)?, pull_of(second)?);
    held("the held device's pull", &pull.finish()?, CAPS_MBIT.0)?;
    held("the held device's push", &push.finish()?, CAPS_MBIT.1)?;
    not_held("its neighbour's pull", &beside.finish()?, CAPS_MBIT.0)?;

    held_across_a_lost_carrier(lab, &line)?;
    a_lift_frees_it(lab, &mut line, &mut events, &mut cur)?;
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// SPEC §7.5: the traffic tables are beside the firewall's, not in it. A firewall replaced in
/// the middle of a held device's transfer (a port forward added) leaves the device held for
/// every second of it, and no total goes back.
fn a_new_firewall_leaves_a_held_device_held(lab: &mut Lab) -> anyhow::Result<()> {
    let mut line = boot_line(lab)?;
    hold(&mut line.ws, &line.first, SHARE, 0, CAPS_BPS)?;
    let mut pushes = line.api.ws_with(&line.token)?;
    pushes.traffic_push(SOON)?;
    let rulesets = lab.console()?.count(&re(RULESET_APPLIED));

    let secs = 20;
    let pull = traffic::pull(&lab.lan0, ISP_TRAFFIC.parse()?, OFFERED_MBIT.0, secs)?;
    let started = Instant::now();
    let mut during = pushes_until(&mut pushes, started + Duration::from_secs(8))?;
    changed(&mut line.ws, |config| {
        config
            .firewall
            .get_or_insert_with(Default::default)
            .port_forwards
            .push(PortForward {
                name: "second".to_owned(),
                proto: "tcp".to_owned(),
                port: 2223,
                to: "192.168.1.2".to_owned(),
                to_port: 8080,
                ..Default::default()
            });
    })?;
    let deadline = Instant::now() + SOON;
    while lab.console()?.count(&re(RULESET_APPLIED)) <= rulesets {
        ensure!(Instant::now() < deadline, "no new ruleset was applied");
        std::thread::sleep(Duration::from_millis(100));
    }
    let replaced_after = started.elapsed();
    ensure!(
        replaced_after < Duration::from_secs(16),
        "the firewall was replaced {replaced_after:?} into a transfer of {secs} s"
    );
    during.extend(pushes_until(
        &mut pushes,
        started + Duration::from_secs(u64::from(secs)),
    )?);
    let pulled = pull.finish()?;
    eprintln!("traffic: the firewall was replaced {replaced_after:?} into the pull");
    held("the pull across a new firewall", &pulled, CAPS_MBIT.0)?;
    let judged = pulled.per_sec.get(SETTLING..).unwrap_or_default();
    ensure!(
        judged.iter().all(|bytes| *bytes < 2 * 1_250_000),
        "a second of the pull was not held: {:?}",
        pulled.per_sec
    );
    let down: Vec<u64> = during
        .iter()
        .map(|read| totals(read, &line.first).0)
        .collect();
    ensure!(
        down.windows(2).all(|pair| pair[0] <= pair[1]) && down.first() < down.last(),
        "a total went back across the new firewall: {down:?}"
    );
    let state = line.ws.request_state()?;
    ensure!(
        throttle_of(&state, &line.first)
            .is_some_and(|throttle| in_force(throttle, SHARE, CAPS_BPS)),
        "after the new firewall the throttle is {:?}",
        state.throttles
    );
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// SPEC §7.5: a throttle given ten seconds ends by itself, and says so.
fn a_throttle_for_seconds_ends_by_itself(lab: &mut Lab) -> anyhow::Result<()> {
    let mut line = boot_line(lab)?;
    let mut events = line.api.ws_with(&line.token)?;
    events.subscribe("events", 0)?;
    let mut cur = Cursor::default();
    hold(&mut line.ws, &line.first, SHARE, 10, CAPS_BPS)?;
    let asked = Instant::now();
    let lifted = events.event(Duration::from_secs(15), "traffic.lifted")?;
    let lasted = asked.elapsed();
    eprintln!("traffic: a throttle for 10 s ran out after {lasted:?}");
    ensure!(
        lifted.fields.get("mac") == Some(&line.first)
            && lifted.fields.get("why").map(String::as_str) == Some("ran out"),
        "{lifted:?}"
    );
    ensure!(
        lasted >= Duration::from_secs(9),
        "a throttle for 10 s ended after {lasted:?}"
    );
    lab.console()?.wait_for(
        &mut cur,
        &re(&format!(
            "openfeo: traffic: throttle of {} ran out$",
            line.first
        )),
        SOON,
    )?;
    ensure!(
        line.ws.request_state()?.throttles.is_empty(),
        "a throttle that ran out is in the state"
    );
    not_held(
        "the pull after the throttle ran out",
        &pull_of(&lab.lan0)?.finish()?,
        CAPS_MBIT.0,
    )?;
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// SPEC §7.5: a throttle with no end is kept in a file of its own, and a restart finds it
/// there: the device is held again before anyone has logged in.
fn a_permanent_throttle_outlives_a_restart(lab: &mut Lab) -> anyhow::Result<()> {
    let mut line = boot_line(lab)?;
    let before = hold(&mut line.ws, &line.first, SHARE, 0, CAPS_BPS)?;
    ensure!(
        before.ends_uptime_ms.is_none(),
        "a throttle until lifted has an end: {before:?}"
    );
    let listening = lab.console()?.count(&re(LISTENING));
    let mut cur = Cursor::default();
    restart_asked(&mut line.ws)?;
    lab.console()?
        .wait_for(&mut cur, &re(REBOOT_REQUESTED), SOON)
        .context("PID 1 was not asked to restart")?;
    wait_listening_again(lab, listening)?;

    let token = line.api.login(PASSWORD)?;
    let mut ws = line.api.ws_with(&token)?;
    ws.subscribe("state", 0)?;
    let after = ws
        .state_where(BOOT_TIMEOUT, |state| {
            state
                .wans
                .first()
                .is_some_and(|wan| wan.phase() == WanPhase::Up)
                && throttle_of(state, &line.first)
                    .is_some_and(|throttle| in_force(throttle, SHARE, CAPS_BPS))
        })
        .context("the throttle did not come back in force")?;
    ensure!(
        throttle_of(&after, &line.first) == Some(&before) && after.throttles.len() == 1,
        "the throttle came back as {:?}, and was {before:?}",
        after.throttles
    );
    held(
        "the pull after a restart",
        &pull_of(&lab.lan0)?.finish()?,
        CAPS_MBIT.0,
    )?;
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// SPEC §7.5: a share of a line whose speed nobody has said is a share of nothing. With the
/// speeds taken out the throttle stays, says why it is idle, and holds nobody; put back, it
/// is in force again.
fn a_line_speed_taken_out_idles_the_throttle_and_put_back_restores_it(
    lab: &mut Lab,
) -> anyhow::Result<()> {
    let mut line = boot_line(lab)?;
    hold(&mut line.ws, &line.first, SHARE, 0, CAPS_BPS)?;
    changed(&mut line.ws, |config| {
        if let Some(wan) = config.wans.first_mut() {
            wan.shaping = None;
        }
    })?;
    let idle = state_becomes(&mut line.ws, "an idle throttle", |state| {
        throttle_of(state, &line.first)
            .is_some_and(|throttle| throttle.idle() == ThrottleIdle::NoLineSpeed)
    })?;
    let throttle = throttle_of(&idle, &line.first).context("no throttle")?;
    ensure!(
        (throttle.percent, throttle.down_bps, throttle.up_bps) == (SHARE, 0, 0),
        "idle, the throttle is {throttle:?}"
    );
    not_held(
        "the pull with no line speed",
        &pull_of(&lab.lan0)?.finish()?,
        CAPS_MBIT.0,
    )?;
    with_line(&mut line.ws, LINE_KBIT)?;
    state_becomes(&mut line.ws, "the throttle in force again", |state| {
        throttle_of(state, &line.first).is_some_and(|throttle| in_force(throttle, SHARE, CAPS_BPS))
    })?;
    held(
        "the pull with the line speed back",
        &pull_of(&lab.lan0)?.finish()?,
        CAPS_MBIT.0,
    )?;
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// SPEC §7.5: the smallest cap there can be (a tenth of a line of 1 Mbit/s: 12,500 bytes a
/// second) still lets a connection through, and still holds it.
fn the_smallest_cap_still_passes(lab: &mut Lab) -> anyhow::Result<()> {
    let mut line = boot_hosts(lab, Some((1_000, 1_000)))?;
    hold(&mut line.ws, &line.first, 10, 0, (100_000, 100_000))?;
    let pulled = traffic::pull(&lab.lan0, ISP_TRAFFIC.parse()?, 1, FLOW_SECS)?.finish()?;
    let moved: u64 = pulled
        .per_sec
        .get(SETTLING..)
        .unwrap_or_default()
        .iter()
        .sum();
    let rate = pulled.mbit_after(SETTLING);
    eprintln!(
        "traffic: the smallest cap: {moved} bytes in 9 s, {rate:.3} Mbit/s against 0.1 ({:?})",
        pulled.per_sec
    );
    ensure!(
        moved > 60_000,
        "the smallest cap passed {moved} bytes in 9 s: {:?}",
        pulled.per_sec
    );
    ensure!(
        rate < 0.2,
        "the smallest cap did not hold: {rate:.3} Mbit/s: {:?}",
        pulled.per_sec
    );
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// SPEC §7.5: a device is its hardware address, whichever protocol it speaks. Held, what it
/// pulls over IPv4 and over IPv6 at once comes to the one cap between them.
fn one_cap_holds_ipv4_and_ipv6_together(lab: &mut Lab) -> anyhow::Result<()> {
    boot_ipv6(lab)?;
    // The ISP routes the prefix to the router's link-local address, as the console has it.
    let console = lab.console()?;
    let link_local = console
        .wait_for(
            &mut Cursor::default(),
            &re(r"openfeo: wan wan0 ipv6 link-local (fe80:[0-9a-f:]+)"),
            SOON,
        )?
        .groups
        .first()
        .cloned()
        .flatten()
        .context("no link-local address in the line")?;
    lab.isp_route_block6(openfeo_harness::lab::ROUTED_PREFIX6, &link_local)?;
    console.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: wan wan0 ipv6 router fe80::1 \(learned\)"),
        BOOT_TIMEOUT,
    )?;
    let _isp = traffic::serve(&lab.isp0, TRAFFIC_PORT)?;
    let api = api(lab)?;
    let token = api.claim(PASSWORD)?;
    let mut ws = api.ws_with(&token)?;
    with_line(&mut ws, LINE_KBIT)?;
    let mac = traffic::mac_of(&lab.lan0, "lan0")?;

    // Each family reaches the ISP by itself first, at well over the cap.
    let alone = (
        traffic::pull(&lab.lan0, ISP_TRAFFIC.parse()?, OFFERED_MBIT.0, 5)?,
        traffic::pull(&lab.lan0, ISP_TRAFFIC6.parse()?, OFFERED_MBIT.0, 5)?,
    );
    let (four, six) = (alone.0.finish()?, alone.1.finish()?);
    ensure!(
        four.mbit_after(1) > CAPS_MBIT.0 * 2.0 && six.mbit_after(1) > CAPS_MBIT.0 * 2.0,
        "not held, IPv4 moved {:.2} Mbit/s and IPv6 {:.2}",
        four.mbit_after(1),
        six.mbit_after(1)
    );

    hold(&mut ws, &mac, SHARE, 0, CAPS_BPS)?;
    let together = (
        traffic::pull(&lab.lan0, ISP_TRAFFIC.parse()?, OFFERED_MBIT.0, FLOW_SECS)?,
        traffic::pull(&lab.lan0, ISP_TRAFFIC6.parse()?, OFFERED_MBIT.0, FLOW_SECS)?,
    );
    let (four, six) = (together.0.finish()?, together.1.finish()?);
    let (rate4, rate6) = (four.mbit_after(SETTLING), six.mbit_after(SETTLING));
    eprintln!(
        "traffic: one cap of {}: IPv4 {rate4:.2} Mbit/s ({:?}), IPv6 {rate6:.2} ({:?})",
        CAPS_MBIT.0, four.per_sec, six.per_sec
    );
    ensure!(
        (rate4 + rate6 - CAPS_MBIT.0).abs() <= CAPS_MBIT.0 * 0.15,
        "the two families together moved {:.2} Mbit/s against a cap of {}",
        rate4 + rate6,
        CAPS_MBIT.0
    );
    ensure!(
        rate4 > 0.5 && rate6 > 0.5,
        "one family was starved: IPv4 {rate4:.2} Mbit/s, IPv6 {rate6:.2}"
    );
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// SPEC §7.5: the line is whichever WAN carries the default route, a PPPoE session included:
/// a device is held both ways through one.
fn a_throttle_holds_over_pppoe(lab: &mut Lab) -> anyhow::Result<()> {
    boot_pppoe(lab)?;
    let _isp = traffic::serve(&lab.isp0, TRAFFIC_PORT)?;
    let api = api(lab)?;
    let token = api.claim(PASSWORD)?;
    let mut ws = api.ws_with(&token)?;
    with_line(&mut ws, LINE_KBIT)?;
    let mac = traffic::mac_of(&lab.lan0, "lan0")?;
    not_held(
        "the pull over PPPoE before the hold",
        &traffic::pull(&lab.lan0, ISP_TRAFFIC.parse()?, OFFERED_MBIT.0, 5)?.finish()?,
        CAPS_MBIT.0,
    )?;
    hold(&mut ws, &mac, SHARE, 0, CAPS_BPS)?;
    let (pull, push) = (pull_of(&lab.lan0)?, push_of(&lab.lan0)?);
    held("the pull over PPPoE", &pull.finish()?, CAPS_MBIT.0)?;
    held("the push over PPPoE", &push.finish()?, CAPS_MBIT.1)?;
    ensure!(
        lab.console()?.count(&re(PPPOE_SESSION)) == 1,
        "the session was made again"
    );
    no_task_failed(lab)?;
    password_never_logged(lab)
}

const VM_VLANS: &str = include_str!("../fixtures/vm-vlans.toml");

/// Boot the VLAN fixture as the `m2` suite does: the ISP on `wan0.101` with Kea there, `lan0`
/// the main host and the lab's `lan1` namespace the host on `trusted`'s untagged port. The
/// scenario skips where the host's kernel cannot tag.
fn boot_vlans(lab: &mut Lab) -> anyhow::Result<()> {
    openfeo_harness::vlanprobe::require_vlan_links()?;
    lab.add_lan1()?;
    let tagged = lab.isp0_tagged(101)?;
    lab.start_kea_on(&tagged)?;
    lab.with_config(VM_VLANS)?;
    lab.boot("")?;
    let console = lab.console()?;
    console.wait_for(&mut Cursor::default(), &re(LISTENING), BOOT_TIMEOUT)?;
    console.wait_for(&mut Cursor::default(), &re(BOUND), BOOT_TIMEOUT)?;
    lab.lan_side_host()?;
    Lab::host(second_host(lab)?, "lan1", "192.168.3.2/24", "192.168.3.1")?;
    Ok(())
}

/// SPEC §7.5: every LAN's bridge has the counters and the caps, a tagged one and a second
/// one alike. A device on each is listed under its own LAN's name, and each, held, is held.
fn a_tagged_lan_and_a_second_lan_are_counted_and_capped(lab: &mut Lab) -> anyhow::Result<()> {
    boot_vlans(lab)?;
    let _isp = traffic::serve(&lab.isp0, TRAFFIC_PORT)?;
    // A device of its own on `guest`: a sub-interface is born with its parent's hardware
    // address, which is the main host's.
    let guest = lab.vlan_host(&lab.lan0, "lan0", 223, "guest")?;
    guest.ip(&["link", "set", "dev", "lan0.223", "down"])?;
    guest.ip(&[
        "link",
        "set",
        "dev",
        "lan0.223",
        "address",
        "02:00:00:00:02:23",
    ])?;
    Lab::host(&guest, "lan0.223", "192.168.2.50/24", "192.168.2.1")?;
    let trusted = second_host(lab)?;
    let api = api(lab)?;
    let token = api.claim(PASSWORD)?;
    let mut ws = api.ws_with(&token)?;
    with_line(&mut ws, LINE_KBIT)?;
    let devices = [
        ("guest", &guest, traffic::mac_of(&guest, "lan0.223")?),
        ("trusted", trusted, traffic::mac_of(trusted, "lan1")?),
    ];
    ensure!(devices[0].2 == "02:00:00:00:02:23", "{}", devices[0].2);

    let isp: SocketAddr = ISP_TRAFFIC.parse()?;
    let first = (
        traffic::pull(&guest, isp, OFFERED_MBIT.0, 5)?,
        traffic::pull(trusted, isp, OFFERED_MBIT.0, 5)?,
    );
    not_held(
        "the guest's pull before the hold",
        &first.0.finish()?,
        CAPS_MBIT.0,
    )?;
    not_held(
        "the trusted host's pull before the hold",
        &first.1.finish()?,
        CAPS_MBIT.0,
    )?;
    let deadline = Instant::now() + SOON;
    loop {
        let read = ws.traffic()?.unwrap_or_default();
        let listed: Vec<Option<&str>> = devices
            .iter()
            .map(|(_, _, mac)| row(&read, mac).map(|device| device.lan.as_str()))
            .collect();
        if listed == [Some("guest"), Some("trusted")] {
            ensure!(
                devices
                    .iter()
                    .all(|(_, _, mac)| totals(&read, mac).0 > 1_000_000),
                "listed, with little counted: {read:?}"
            );
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "each device under its own LAN's name: {listed:?} in {read:?}"
        );
        std::thread::sleep(Duration::from_millis(300));
    }

    for (_, _, mac) in &devices {
        hold(&mut ws, mac, SHARE, 0, CAPS_BPS)?;
    }
    let pulls = (pull_of(&guest)?, pull_of(trusted)?);
    held("the guest's pull", &pulls.0.finish()?, CAPS_MBIT.0)?;
    held("the trusted host's pull", &pulls.1.finish()?, CAPS_MBIT.0)?;
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// [`lab_verb`], for a test that has the LAN host move something: `pull <mbit> <secs>` begins
/// a paced pull from the ISP side's end ([`traffic::serve`], which the scenario has started)
/// and answers at once. The transfer is kept in `pulls` and runs on while the test watches.
fn traffic_verb(
    lab: &Lab,
    qmp: &mut Qmp,
    pulls: &mut Vec<traffic::Flow>,
    verb: &str,
) -> anyhow::Result<()> {
    let words: Vec<&str> = verb.split_whitespace().collect();
    match words.as_slice() {
        ["pull", mbit, secs] => {
            let (mbit, secs) = (mbit.parse()?, secs.parse()?);
            ensure!(
                (1..=100).contains(&mbit) && (1..=120).contains(&secs),
                "a pull is 1 to 100 Mbit/s for 1 to 120 s"
            );
            pulls.push(traffic::pull(&lab.lan0, ISP_TRAFFIC.parse()?, mbit, secs)?);
            Ok(())
        }
        _ => lab_verb(lab, qmp, verb),
    }
}

/// `@openfeo/client`'s traffic calls (SPEC §7.5, §8.3; M4 part 4a), run by Node inside the
/// LAN namespace against the booted router (`web/client/itest/traffic.test.ts`): the line
/// given its speed by an apply and a confirm, this machine seen pulling on the topic
/// `traffic` at the pace the lab offers, held to a quarter of the line through the client and
/// seen at the cap, and let go. What the router made of it is read on the console. Skipped as
/// the other client scenarios are.
fn the_javascript_client_reads_traffic_and_throttles_from_the_lan(
    lab: &mut Lab,
) -> anyhow::Result<()> {
    web::node_ready()?;
    boot(lab, "")?;
    let _isp = traffic::serve(&lab.isp0, TRAFFIC_PORT)?;
    let ctl = web::LabCtl::new(&lab.run_dir)?;
    let mut qmp = lab.qmp()?;
    let mut pulls = Vec::new();
    let mut vitest = web::tool(&lab.lan0, "vitest")?;
    vitest
        .args([
            "run",
            "--config",
            "client/itest/vitest.config.ts",
            "traffic.test",
        ])
        .env("OPENFEO_ROUTER", "https://192.168.1.1")
        .env("OPENFEO_PASSWORD", PASSWORD)
        .env("OPENFEO_LAB_CTL", ctl.dir())
        .env("NODE_TLS_REJECT_UNAUTHORIZED", "0");
    ctl.serve_while(
        vitest,
        &lab.run_dir.join("client-traffic-itest.log"),
        Duration::from_secs(300),
        |verb| traffic_verb(lab, &mut qmp, &mut pulls, verb),
    )?;
    ensure!(pulls.len() == 1, "the test asked for {} pulls", pulls.len());
    let mac = traffic::mac_of(&lab.lan0, "lan0")?;
    let console = lab.console()?;
    for line in [
        format!(r"openfeo: traffic: throttle of {mac} to 25% for 60 s asked from 192\.168\.1\.2$"),
        format!(r"openfeo: traffic: lift of {mac} asked from 192\.168\.1\.2$"),
    ] {
        ensure!(
            console.count(&re(&line)) >= 1,
            "{line} is not on the console"
        );
    }
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// Who is using the line, in a browser (SPEC §7.5, §7.8, §8.4; M4 part 4a): Chromium inside the
/// LAN namespace opens the panel at the booted router (`web/panel/e2e/traffic.spec.ts`). The
/// LAN host is the device: it takes a lease under a name, is on the Traffic page with nothing
/// to hold it to until the line is given its speed on the WAN page (applied and confirmed in
/// the window the router was booted with), then pulls from the ISP side, is held to a quarter
/// of the line from its row and seen at the cap with the page still answering, is found on
/// the dashboard, and is let go. What the router made of it is read on the console. The new
/// screens' screenshots join the others. Skipped as the other browser scenarios are.
fn the_panel_shows_who_is_using_the_line_in_a_browser(lab: &mut Lab) -> anyhow::Result<()> {
    const WINDOW: u32 = 40;
    web::ready()?;
    boot(lab, &format!("openfeo.confirm_secs={WINDOW}"))?;
    let _isp = traffic::serve(&lab.isp0, TRAFFIC_PORT)?;
    let shots = std::env::var_os("OPENFEO_SHOTS")
        .map_or_else(|| lab.run_dir.join("panel-shots"), std::path::PathBuf::from);
    web::settle(&lab.lan0, "lan0")?;
    let ctl = web::LabCtl::new(&lab.run_dir)?;
    let mut qmp = lab.qmp()?;
    let mut pulls = Vec::new();
    let mut playwright = web::tool(&lab.lan0, "playwright")?;
    playwright
        .args([
            "test",
            "--config",
            "panel/playwright.config.ts",
            "traffic.spec",
        ])
        .env("OPENFEO_PANEL_URL", format!("https://{HOST}"))
        .env("OPENFEO_PANEL_RESOLVE", format!("{HOST} 192.168.1.1"))
        .env("OPENFEO_E2E_OUT", lab.run_dir.join("e2e-traffic"))
        .env("OPENFEO_SHOTS", &shots)
        .env("OPENFEO_PASSWORD", PASSWORD)
        .env("OPENFEO_LAB_CTL", ctl.dir());
    ctl.serve_while(
        playwright,
        &lab.run_dir.join("playwright-traffic.log"),
        Duration::from_secs(360),
        |verb| traffic_verb(lab, &mut qmp, &mut pulls, verb),
    )?;
    // A little to be seen by, then the transfer that is held and let go.
    ensure!(pulls.len() == 2, "the test asked for {} pulls", pulls.len());
    let mac = traffic::mac_of(&lab.lan0, "lan0")?;
    let console = lab.console()?;
    for (line, times) in [
        (r"openfeo: config: confirmed".to_owned(), 1),
        (
            format!(
                r"openfeo: traffic: throttle of {mac} to 25% for 7200 s asked from 192\.168\.1\.2$"
            ),
            1,
        ),
        (
            format!(r"openfeo: traffic: lift of {mac} asked from 192\.168\.1\.2$"),
            1,
        ),
    ] {
        let found = console.count(&re(&line));
        ensure!(
            found == times,
            "{line} is on the console {found} times, not {times}"
        );
    }
    no_task_failed(lab)?;
    password_never_logged(lab)
}

fn main() -> ExitCode {
    if let Err(err) = sandbox::enter() {
        eprintln!("{err:#}");
        return ExitCode::FAILURE;
    }
    run_all(SCENARIOS, std::env::args().nth(1).as_deref())
}

/// The lab's DHCP configuration: WAN A on p0 takes its address from isp0's Kea, LAN on p2.
const VM_DHCP: &str = include_str!("../fixtures/vm-dhcp.toml");
/// The router's LAN address and the API's port.
const ROUTER: &str = "192.168.1.1:443";
/// The router's name.
const HOST: &str = "openfeo.home.arpa";
/// The one password the lab uses.
const PASSWORD: &str = "lab-admin-password";
const SOON: Duration = Duration::from_secs(10);
/// The API is up.
const LISTENING: &str = r"openfeo: api: listening on :443 and :80";
/// The WAN's lease, with the address captured.
const BOUND: &str = r"openfeo: wan wan0 dhcp bound (203\.0\.113\.\d+)/24 ";
/// The certificate's fingerprint as the console prints it.
const FINGERPRINT: &str = r"openfeo: tls: fingerprint sha256 ((?:[0-9A-F]{2}:){31}[0-9A-F]{2})";

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap_or_else(|err| panic!("bad test regex {pattern:?}: {err}"))
}

/// Boot the DHCP fixture with Kea on the ISP side; wait for the API and the lease; make the
/// LAN namespace a LAN host. The leased WAN address.
fn boot(lab: &mut Lab, extra_cmdline: &str) -> anyhow::Result<String> {
    lab.start_kea()?;
    lab.with_config(VM_DHCP)?;
    lab.boot(extra_cmdline)?;
    let console = lab.console()?;
    console.wait_for(&mut Cursor::default(), &re(LISTENING), BOOT_TIMEOUT)?;
    let bound = console.wait_for(&mut Cursor::default(), &re(BOUND), BOOT_TIMEOUT)?;
    lab.lan_side_host()?;
    bound
        .groups
        .first()
        .cloned()
        .flatten()
        .context("no address in the bound line")
}

/// The API as the LAN host reaches it, by the router's name.
fn api(lab: &Lab) -> anyhow::Result<Api> {
    Ok(Api::on(&lab.lan0, ROUTER.parse::<SocketAddr>()?, HOST))
}

/// No console line may carry the password.
fn password_never_logged(lab: &Lab) -> anyhow::Result<()> {
    ensure!(
        lab.console()?.count(&re(PASSWORD)) == 0,
        "the password is on the console"
    );
    Ok(())
}

/// The panel itself (M4 part 1b): an image always carries the real one, never the placeholder
/// a bare `cargo build` embeds (ADR-0025). The page, revalidated and never stale; its hashed
/// files, compressed and cached for good; a file the binary does not hold; a route of the
/// panel; and the notices of what the page bundles.
fn the_panel_and_its_files_are_served(api: &Api) -> anyhow::Result<()> {
    let page = api.get("/", None)?;
    ensure!(
        page.status == 200 && page.text().contains("<div id=\"app\">"),
        "the page: {} {}",
        page.status,
        page.text()
    );
    ensure!(
        !page.text().contains("The panel was not built"),
        "the VM serves the placeholder"
    );
    // The page itself is never used stale (a tab left open across an update): it is kept
    // only to be checked against its tag, and a browser that holds the tag is told so.
    ensure!(
        page.header("cache-control") == Some("no-cache"),
        "the page's cache-control: {:?}",
        page.header("cache-control")
    );
    let tag = page
        .header("etag")
        .context("the page has no ETag")?
        .to_owned();
    let again = api.request(true, "GET", "/", &[("if-none-match", &tag)], &[])?;
    ensure!(
        again.status == 304 && again.text().is_empty(),
        "the page asked for again with its tag: {}",
        again.status
    );
    let script = re(r#"src="(/assets/[^"]+\.js)""#)
        .captures(&page.text())
        .and_then(|found| found.get(1).map(|path| path.as_str().to_owned()))
        .context("the page names no script")?;
    let js = api.request(true, "GET", &script, &[("accept-encoding", "gzip")], &[])?;
    ensure!(
        js.status == 200 && js.header("content-encoding") == Some("gzip"),
        "{script}: {} {:?}",
        js.status,
        js.header("content-encoding")
    );
    ensure!(
        js.header("cache-control")
            .is_some_and(|value| value.contains("immutable")),
        "{script} is not cached for good"
    );
    ensure!(
        api.get("/assets/nothing-00000000.js", None)?.status == 404,
        "a missing asset is not 404"
    );
    ensure!(
        api.get("/wan/wan0", None)?
            .text()
            .contains("<div id=\"app\">"),
        "a route of the panel is not the page"
    );
    let notices = api.get("/licences.txt", None)?;
    ensure!(
        notices.status == 200
            && notices
                .header("content-type")
                .is_some_and(|value| value.starts_with("text/plain")),
        "the notices: {} {:?}",
        notices.status,
        notices.header("content-type")
    );
    // One file for the whole binary (SPEC §13): a Rust crate, the C libraries linked into it
    // (libnftables and the libc among them), an npm package and the fonts.
    for needed in [
        "\nThe router: Rust crates\n",
        "\ntokio ",
        "\nThe router: C libraries\n",
        "\nnftables ",
        "\nmusl libc ",
        "\nThe panel: npm packages\n",
        "@bufbuild/protobuf",
        "\nvue ",
        "SIL OPEN FONT LICENSE",
    ] {
        ensure!(
            notices.text().contains(needed),
            "the notices do not have {needed:?}"
        );
    }
    Ok(())
}

/// HTTPS answers on the LAN address, by the router's name and by its address; port 80 sends a
/// browser to HTTPS; the page is the real panel with its files and its notices.
fn the_api_answers_on_the_lan_over_https_and_port_80_redirects(
    lab: &mut Lab,
) -> anyhow::Result<()> {
    boot(lab, "")?;
    let api = api(lab)?;
    let status = api.get("/api/status?format=json", None)?;
    ensure!(
        status.status == 200,
        "status: {} {}",
        status.status,
        status.text()
    );
    let json: serde_json::Value = status.json()?;
    ensure!(
        json["hostname"] == "openfeo" && json["domain"] == "home.arpa",
        "{json}"
    );
    ensure!(json["needs_password"] == true, "{json}");
    for header in [
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
    ] {
        ensure!(status.header(header).is_some(), "no {header} header");
    }
    let by_address = api.as_host("192.168.1.1").get("/api/status", None)?;
    ensure!(
        by_address.status == 200,
        "by address: {}",
        by_address.status
    );
    the_panel_and_its_files_are_served(&api)?;
    let redirect = api.request(false, "GET", "/somewhere?x=1", &[], &[])?;
    ensure!(redirect.status == 308, "port 80: {}", redirect.status);
    ensure!(
        redirect.header("location") == Some("https://openfeo.home.arpa/somewhere?x=1"),
        "location {:?}",
        redirect.header("location")
    );
    Ok(())
}

/// The certificate the listener presents is the one whose fingerprint the console printed, and
/// one macOS accepts (ADR-0024): the two names, `serverAuth`, no more than 825 days.
fn the_certificate_is_the_one_the_console_printed(lab: &mut Lab) -> anyhow::Result<()> {
    boot(lab, "")?;
    let printed = lab
        .console()?
        .wait_for(&mut Cursor::default(), &re(FINGERPRINT), SOON)?
        .groups
        .first()
        .cloned()
        .flatten()
        .context("no fingerprint on the console")?;
    let reply = api(lab)?.get("/api/status?format=json", None)?;
    let der = reply
        .peer_cert_der
        .clone()
        .context("no certificate presented")?;
    ensure!(
        openfeo_api::cert::fingerprint(&der) == printed,
        "presented {} but the console printed {printed}",
        openfeo_api::cert::fingerprint(&der)
    );
    let json: serde_json::Value = reply.json()?;
    ensure!(
        json["tls_fingerprint"] == printed.as_str(),
        "status says {json}"
    );
    let (_, cert) = x509_parser::parse_x509_certificate(&der)
        .map_err(|err| anyhow::anyhow!("the certificate does not parse: {err}"))?;
    let names: Vec<String> = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .context("no subject alternative name")?
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            x509_parser::extensions::GeneralName::DNSName(dns) => Some((*dns).to_owned()),
            _ => None,
        })
        .collect();
    ensure!(names == ["openfeo", "openfeo.home.arpa"], "names {names:?}");
    ensure!(
        cert.extended_key_usage()
            .ok()
            .flatten()
            .is_some_and(|usage| usage.value.server_auth),
        "no serverAuth"
    );
    let days =
        (cert.validity().not_after.timestamp() - cert.validity().not_before.timestamp()) / 86_400;
    ensure!(days == 825, "valid for {days} days");
    Ok(())
}

/// Before any password the API answers only status and the first-password call; one LAN client
/// sets it and is logged in; a second attempt is refused; the hash is in the config file and
/// survives a reset; the password never reaches the console.
fn a_router_with_no_password_lets_one_lan_client_set_it_once(lab: &mut Lab) -> anyhow::Result<()> {
    boot(lab, "")?;
    let api = api(lab)?;
    ensure!(
        api.get("/api/state", None)?.status == 401,
        "state without a password"
    );
    let early = api.post("/api/login", &json!({ "password": PASSWORD }))?;
    ensure!(
        early.status == 401,
        "login before a password: {}",
        early.status
    );
    let token = api.claim(PASSWORD)?;
    let state = api.get("/api/state?format=json", Some(&token))?;
    ensure!(
        state.status == 200,
        "state with the new session: {}",
        state.status
    );
    let again = api.post("/api/password", &json!({ "password": "another-password" }))?;
    ensure!(
        again.status == 409,
        "a second first password: {}",
        again.status
    );
    lab.console()?.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: admin: password set from 192\.168\.1\.2"),
        SOON,
    )?;
    let status = status(&api)?;
    ensure!(
        !status.needs_password && !status.config_refused,
        "{status:?}"
    );
    // A reset: the session is gone (sessions live in memory), the password is not.
    reset_and_wait(lab)?;
    ensure!(
        api.get("/api/state", Some(&token))?.status == 401,
        "the old session survived a reset"
    );
    let token = api.login(PASSWORD)?;
    let state = state_json(&api, &token)?;
    ensure!(
        state.wans.first().is_some_and(|wan| wan.name == "wan0"),
        "{state:?}"
    );
    password_never_logged(lab)
}

/// Reset the machine and wait for the API to come back.
fn reset_and_wait(lab: &mut Lab) -> anyhow::Result<()> {
    let before = lab.console()?.count(&re(LISTENING));
    lab.qmp()?.system_reset()?;
    wait_listening_again(lab, before)
}

/// Wait until the console has shown the listening line more than `before` times.
fn wait_listening_again(lab: &Lab, before: usize) -> anyhow::Result<()> {
    let deadline = Instant::now() + BOOT_TIMEOUT;
    while lab.console()?.count(&re(LISTENING)) <= before {
        ensure!(Instant::now() < deadline, "the API did not come back");
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// The state as `GET /api/state?format=json` gives it.
fn state_json(api: &Api, token: &str) -> anyhow::Result<State> {
    let reply = api.get("/api/state?format=json", Some(token))?;
    ensure!(
        reply.status == 200,
        "state: {} {}",
        reply.status,
        reply.text()
    );
    reply.json::<GetStateResponse>()?.state.context("no state")
}

/// `GET /api/status`, typed: the canonical JSON leaves out a field that is false.
fn status(api: &Api) -> anyhow::Result<GetStatusResponse> {
    let reply = api.get("/api/status?format=json", None)?;
    ensure!(
        reply.status == 200,
        "status: {} {}",
        reply.status,
        reply.text()
    );
    reply.json()
}

fn retry_after(reply: &openfeo_harness::apiclient::Reply) -> Option<&str> {
    reply.header("retry-after")
}

/// A wrong password is refused, and then even the right one must wait: 1 s after the first
/// failure, 2 s after the second.
fn a_wrong_password_waits_longer_each_time(lab: &mut Lab) -> anyhow::Result<()> {
    boot(lab, "")?;
    let api = api(lab)?;
    api.claim(PASSWORD)?;
    let wrong = json!({ "password": "not-the-password" });
    let right = json!({ "password": PASSWORD });
    for longest in [1u64, 2] {
        let refused = api.post("/api/login", &wrong)?;
        ensure!(
            refused.status == 401,
            "a wrong password: {}",
            refused.status
        );
        let held = api.post("/api/login", &right)?;
        ensure!(
            held.status == 429,
            "the right password at once: {}",
            held.status
        );
        // What is left of the wait, in whole seconds rounded up: the full wait if the retry
        // was prompt, less on a slow runner, never more and never none.
        let left: u64 = retry_after(&held)
            .context("no retry-after")?
            .parse()
            .context("retry-after is not a number")?;
        ensure!(
            (1..=longest).contains(&left),
            "retry-after {left}, expected 1 to {longest}"
        );
        std::thread::sleep(Duration::from_millis(left * 1_000 + 100));
    }
    let token = api.login(PASSWORD)?;
    ensure!(
        api.get("/api/state", Some(&token))?.status == 200,
        "the session works"
    );
    lab.console()?.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: admin: login refused from 192\.168\.1\.2 \(wait 2 s\)"),
        SOON,
    )?;
    password_never_logged(lab)
}

/// SPEC §12's acceptance: a WebSocket upgrade with a foreign `Origin` is refused. So is any
/// request that calls the router by another name; a script, which sends no `Origin`, is taken.
fn a_foreign_host_and_a_foreign_origin_are_refused(lab: &mut Lab) -> anyhow::Result<()> {
    boot(lab, "")?;
    let api = api(lab)?;
    let token = api.claim(PASSWORD)?;
    let foreign = api.request(true, "GET", "/api/status", &[("host", "evil.example")], &[])?;
    ensure!(foreign.status == 421, "a foreign Host: {}", foreign.status);
    match api.ws(Some("https://evil.example"))? {
        Err(403) => {}
        Err(status) => anyhow::bail!("a foreign Origin was answered {status}, not 403"),
        Ok(_) => anyhow::bail!("a foreign Origin was upgraded"),
    }
    ensure!(
        matches!(api.ws(Some("http://openfeo.home.arpa"))?, Err(403)),
        "an http origin was not refused"
    );
    ensure!(
        api.ws(Some("https://openfeo.home.arpa"))?.is_ok(),
        "the router's own origin was refused"
    );
    let mut script = api.ws_with(&token)?;
    let state = script.request_state()?;
    ensure!(
        state.wans.first().is_some_and(|wan| wan.name == "wan0"),
        "{state:?}"
    );
    Ok(())
}

/// A socket that never authenticates is closed with 4401 after five seconds.
fn a_websocket_that_says_nothing_for_five_seconds_is_closed(lab: &mut Lab) -> anyhow::Result<()> {
    boot(lab, "")?;
    let api = api(lab)?;
    let mut ws = api
        .ws(None)?
        .map_err(|status| anyhow::anyhow!("the upgrade was refused with {status}"))?;
    let opened = Instant::now();
    let code = ws.closed_with(Duration::from_secs(12))?;
    let after = opened.elapsed();
    ensure!(code == Some(4401), "closed with {code:?}");
    ensure!(
        (Duration::from_secs(4)..Duration::from_secs(8)).contains(&after),
        "closed after {after:?}"
    );
    Ok(())
}

/// The same state over gRPC, over the WebSocket and as JSON: the WAN up with Kea's lease and
/// the default route, the LAN with its address, the WAN port with the speed the lab gave it.
fn state_agrees_over_grpc_websocket_and_json(lab: &mut Lab) -> anyhow::Result<()> {
    let leased = boot(lab, "")?;
    let api = api(lab)?;
    let token = api.claim(PASSWORD)?;
    let over_grpc = api.grpc_state(&token)?;
    let over_ws = api.ws_with(&token)?.request_state()?;
    let over_json = state_json(&api, &token)?;
    for (name, other) in [("the WebSocket", &over_ws), ("JSON", &over_json)] {
        ensure!(over_grpc.wans == other.wans, "wans differ over {name}");
        ensure!(over_grpc.lans == other.lans, "lans differ over {name}");
        ensure!(over_grpc.ports == other.ports, "ports differ over {name}");
        ensure!(
            over_grpc.addresses == other.addresses,
            "addresses differ over {name}"
        );
    }
    let wan = over_grpc.wans.first().context("no WAN")?;
    ensure!(wan.name == "wan0" && wan.phase() == WanPhase::Up, "{wan:?}");
    ensure!(wan.ipv4 == format!("{leased}/24"), "{wan:?}");
    ensure!(wan.default4 && wan.gateway4 == "203.0.113.1", "{wan:?}");
    ensure!(wan.phase_since_unix_ms.is_some(), "{wan:?}");
    let lan = over_grpc.lans.first().context("no LAN")?;
    ensure!(
        lan.name == "lan0" && lan.interface == "br-lan0" && lan.ipv4 == "192.168.1.1/24",
        "{lan:?}"
    );
    let p0 = over_grpc
        .ports
        .iter()
        .find(|port| port.name == "p0")
        .context("no p0")?;
    ensure!(p0.carrier && p0.speed_mbps == Some(1000), "{p0:?}");
    let p2 = over_grpc
        .ports
        .iter()
        .find(|port| port.name == "p2")
        .context("no p2")?;
    ensure!(p2.carrier && p2.speed_mbps.is_none(), "{p2:?}");
    let origin = |address: &str| {
        over_grpc
            .addresses
            .iter()
            .find(|held| held.address == address)
            .map(openfeo_config::state::AddressState::origin)
    };
    ensure!(
        origin(&format!("{leased}/24")) == Some(openfeo_config::state::AddressOrigin::Dhcp),
        "the lease's address: {:?}",
        over_grpc.addresses
    );
    ensure!(
        origin("192.168.1.1/24") == Some(openfeo_config::state::AddressOrigin::Config),
        "the LAN's address: {:?}",
        over_grpc.addresses
    );
    let system = over_grpc.system.context("no system")?;
    ensure!(system.healthy, "unhealthy: {:?}", system.unhealthy);
    ensure!(
        system.hostname == "openfeo" && !system.version.is_empty(),
        "{system:?}"
    );
    Ok(())
}

/// Taking the WAN port's carrier away pushes `wan.wan0.down` (no carrier) and a state with the
/// WAN down; its return pushes `up`. A subscriber that arrives afterwards gets both from the
/// backlog.
fn losing_the_wan_carrier_pushes_down_and_its_return_pushes_up(
    lab: &mut Lab,
) -> anyhow::Result<()> {
    boot(lab, "")?;
    let api = api(lab)?;
    let token = api.claim(PASSWORD)?;
    let mut events = api.ws_with(&token)?;
    events.subscribe("events", 0)?;
    let mut states = api.ws_with(&token)?;
    states.subscribe("state", 0)?;
    states.state_where(SOON, |state| state.wans[0].phase() == WanPhase::Up)?;
    let mut qmp = lab.qmp()?;
    qmp.set_link("p0", false)?;
    let down = events.event(SOON, "wan.wan0.down")?;
    ensure!(
        down.fields.get("reason").map(String::as_str) == Some("no carrier"),
        "{down:?}"
    );
    ensure!(down.time_unix_ms > 0 && down.uptime_ms > 0, "{down:?}");
    let state = states.state_where(SOON, |state| state.wans[0].phase() == WanPhase::Down)?;
    ensure!(state.wans[0].reason == "no carrier", "{:?}", state.wans[0]);
    qmp.set_link("p0", true)?;
    events.event(Duration::from_secs(60), "wan.wan0.up")?;
    let state = states.state_where(SOON, |state| state.wans[0].phase() == WanPhase::Up)?;
    ensure!(state.wans[0].reason.is_empty(), "{:?}", state.wans[0]);
    let mut late = api.ws_with(&token)?;
    late.subscribe("events", 50)?;
    late.event(SOON, "wan.wan0.down")?;
    late.event(SOON, "wan.wan0.up")?;
    Ok(())
}

/// An HTTP target in the ISP namespace on `203.0.113.1:8080`, up before this returns.
fn isp_http_target(lab: &Lab) -> anyhow::Result<daemons::Daemon> {
    let server = daemons::http_server(
        &lab.isp0,
        "203.0.113.1",
        8080,
        &lab.run_dir.join("http-isp"),
        ISP_HTTP_BODY,
    )?;
    server
        .log
        .wait_for(&mut Cursor::default(), &re(r"Serving HTTP on"), SOON)?;
    Ok(server)
}

/// Counters are pushed about a second apart, and what the LAN host fetches through the router
/// shows on the WAN port; a connection is tracked.
fn counters_rise_while_the_lan_fetches_from_the_isp(lab: &mut Lab) -> anyhow::Result<()> {
    boot(lab, "")?;
    let api = api(lab)?;
    let token = api.claim(PASSWORD)?;
    let _server = isp_http_target(lab)?;
    let mut ws = api.ws_with(&token)?;
    ws.subscribe("counters", 0)?;
    let of = |counters: &openfeo_config::state::Counters, name: &str| {
        counters
            .links
            .iter()
            .find(|link| link.name == name)
            .cloned()
    };
    let first = ws.counters(SOON)?;
    let before = of(&first, "p0").context("no p0 in the counters")?;
    let second = ws.counters(SOON)?;
    let apart = second.monotonic_ms.saturating_sub(first.monotonic_ms);
    ensure!((800..=2_500).contains(&apart), "samples {apart} ms apart");
    for _ in 0..5 {
        let body = lanclient::http_get(
            &lab.lan0,
            "203.0.113.1:8080".parse()?,
            "/",
            Duration::from_secs(5),
        )?;
        ensure!(body == ISP_HTTP_BODY, "unexpected body {body:?}");
    }
    let deadline = Instant::now() + SOON;
    loop {
        let sample = ws.counters(SOON)?;
        let now = of(&sample, "p0").context("no p0 in the counters")?;
        let grew = now.rx_bytes.saturating_sub(before.rx_bytes);
        if grew >= 5 * ISP_HTTP_BODY.len() as u64
            && now.rx_packets > before.rx_packets
            && now.tx_packets > before.tx_packets
            && sample.conntrack >= 1
            && sample.conntrack_max > 0
        {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "the fetches did not show: {before:?} then {now:?}, conntrack {} of {}",
            sample.conntrack,
            sample.conntrack_max
        );
    }
}

/// Changing the password over one session's socket closes the other session's socket with
/// 4401 and ends its token; the caller's stays; the new password logs in and the old does not.
fn changing_the_password_ends_the_other_session(lab: &mut Lab) -> anyhow::Result<()> {
    use openfeo_config::api::{ChangePasswordRequest, request, server_msg};
    boot(lab, "")?;
    let api = api(lab)?;
    let mine = api.claim(PASSWORD)?;
    let other = api.login(PASSWORD)?;
    let mut my_socket = api.ws_with(&mine)?;
    let mut other_socket = api.ws_with(&other)?;
    let reply = my_socket.ask(request::Body::ChangePassword(ChangePasswordRequest {
        old_password: PASSWORD.to_owned(),
        new_password: "lab-admin-password-2".to_owned(),
    }))?;
    ensure!(
        matches!(reply, server_msg::Body::Response(_)),
        "the change: {reply:?}"
    );
    let code = other_socket.closed_with(SOON)?;
    ensure!(code == Some(4401), "the other socket closed with {code:?}");
    ensure!(
        api.get("/api/state", Some(&other))?.status == 401,
        "the other token lives"
    );
    ensure!(
        api.get("/api/state", Some(&mine))?.status == 200,
        "the caller's token died"
    );
    my_socket.request_state()?;
    api.login("lab-admin-password-2")?;
    let old = api.post("/api/login", &json!({ "password": PASSWORD }))?;
    ensure!(old.status == 401, "the old password: {}", old.status);
    lab.console()?.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: admin: password changed from 192\.168\.1\.2"),
        SOON,
    )?;
    ensure!(
        lab.console()?.count(&re("lab-admin-password")) == 0,
        "a password is on the console"
    );
    Ok(())
}

/// From the ISP side nothing answers on 443 or 80 at the WAN address; from the LAN both do.
fn nothing_answers_on_the_wan_side(lab: &mut Lab) -> anyhow::Result<()> {
    let leased = boot(lab, "")?;
    let from_isp = Api::on(&lab.isp0, format!("{leased}:443").parse()?, HOST);
    for port in [443, 80] {
        ensure!(
            !from_isp.connects(port, Duration::from_secs(3))?,
            "port {port} answered from the ISP side"
        );
    }
    let from_lan = api(lab)?;
    for port in [443, 80] {
        ensure!(
            from_lan.connects(port, Duration::from_secs(3))?,
            "port {port} did not answer from the LAN"
        );
    }
    // And the WAN address reached from the LAN is still the router: a LAN client may use it.
    let by_wan_address = Api::on(&lab.lan0, format!("{leased}:443").parse()?, &leased);
    ensure!(
        by_wan_address.get("/api/status", None)?.status == 200,
        "the WAN address from the LAN"
    );
    Ok(())
}

/// Sessions live in memory: when PID 1 restarts the router process, an old token is refused,
/// the API is back, the password still logs in and the certificate is the same one.
fn a_restart_of_the_router_process_logs_everyone_out(lab: &mut Lab) -> anyhow::Result<()> {
    boot(lab, "openfeo.chaos=child-exit:20")?;
    let api = api(lab)?;
    let token = api.claim(PASSWORD)?;
    let fingerprint_of = |api: &Api| -> anyhow::Result<String> {
        let status: serde_json::Value = api.get("/api/status?format=json", None)?.json()?;
        status["tls_fingerprint"]
            .as_str()
            .map(str::to_owned)
            .context("no fingerprint")
    };
    let before = fingerprint_of(&api)?;
    ensure!(
        api.get("/api/state", Some(&token))?.status == 200,
        "the session works"
    );
    lab.console()?.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: chaos child-exit: exiting with status 3"),
        Duration::from_secs(40),
    )?;
    wait_listening_again(lab, 1)?;
    ensure!(
        api.get("/api/state", Some(&token))?.status == 401,
        "the old session survived the restart"
    );
    ensure!(fingerprint_of(&api)? == before, "the certificate changed");
    let token = api.login(PASSWORD)?;
    ensure!(
        api.get("/api/state", Some(&token))?.status == 200,
        "the new session works"
    );
    Ok(())
}

/// The static IPv6 configuration of M2 part 2: lan0 at `2001:db8:1:222::1/64`.
const VM_IPV6: &str = include_str!("../fixtures/vm-ipv6.toml");

/// Boot the IPv6 fixture (a routed /48, `lan0` with its /64 in it) with the ISP advertising,
/// and give the LAN host an address of each family.
fn boot_ipv6(lab: &mut Lab) -> anyhow::Result<()> {
    use openfeo_harness::daemons::RadvdConfig;
    lab.add_lan1()?;
    lab.start_radvd(&RadvdConfig::isp("wan0"))?;
    lab.start_dnsmasq()?;
    lab.with_config(VM_IPV6)?;
    lab.boot("")?;
    lab.console()?
        .wait_for(&mut Cursor::default(), &re(LISTENING), BOOT_TIMEOUT)?;
    lab.console()?.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: ready generation=\d+"),
        BOOT_TIMEOUT,
    )?;
    Lab::host(&lab.lan0, "lan0", "192.168.1.2/24", "192.168.1.1")?;
    Lab::host6(
        &lab.lan0,
        "lan0",
        "2001:db8:1:222::23/64",
        "2001:db8:1:222::1",
    )?;
    // The LAN host's own address has to pass duplicate address detection before it is used.
    std::thread::sleep(Duration::from_secs(3));
    Ok(())
}

/// The router's name resolves to its LAN addresses and its loopback /128s; the API answers on
/// every one of them over IPv6, and by an address literal in brackets.
fn the_api_answers_by_name_over_ipv6(lab: &mut Lab) -> anyhow::Result<()> {
    boot_ipv6(lab)?;
    let answer = lanclient::dig(
        &lab.lan0,
        "192.168.1.1".parse()?,
        HOST,
        "AAAA",
        &[],
        Duration::from_secs(6),
    )?;
    let addresses: Vec<String> = answer
        .answers
        .iter()
        .filter(|(_, _, kind, _)| kind == "AAAA")
        .map(|(_, _, _, address)| address.clone())
        .collect();
    ensure!(
        addresses
            .iter()
            .any(|address| address == "2001:db8:1:222::1"),
        "the name's AAAA records: {addresses:?}"
    );
    for address in &addresses {
        let by_name = Api::on(&lab.lan0, format!("[{address}]:443").parse()?, HOST);
        let reply = by_name
            .get("/api/status", None)
            .with_context(|| format!("by name at {address}"))?;
        ensure!(
            reply.status == 200,
            "by name at {address}: {}",
            reply.status
        );
    }
    let literal = Api::on(
        &lab.lan0,
        "[2001:db8:1:222::1]:443".parse()?,
        "[2001:db8:1:222::1]",
    );
    ensure!(
        literal.get("/api/status", None)?.status == 200,
        "by the address literal"
    );
    let redirect = literal.request(false, "GET", "/x", &[], &[])?;
    ensure!(
        redirect.status == 308
            && redirect.header("location") == Some("https://[2001:db8:1:222::1]/x"),
        "port 80 over IPv6: {} {:?}",
        redirect.status,
        redirect.header("location")
    );
    Ok(())
}

/// Boot `config` with nothing on the ISP side; wait for the API; make the LAN namespace a host.
fn boot_config(lab: &mut Lab, config: &str) -> anyhow::Result<()> {
    lab.with_config(config)?;
    lab.boot("")?;
    lab.console()?
        .wait_for(&mut Cursor::default(), &re(LISTENING), BOOT_TIMEOUT)?;
    lab.lan_side_host()
}

/// A config that is refused for one reason still holds its password: the router runs on
/// first-boot defaults, the owner logs in, the state says what is wrong, and nobody is offered
/// a first password.
fn a_refused_config_keeps_its_password(lab: &mut Lab) -> anyhow::Result<()> {
    let hash = openfeo_api::auth::password::hash(PASSWORD)
        .map_err(|err| anyhow::anyhow!("hashing the lab's password: {err}"))?;
    let config = format!(
        "{}\n[admin]\npassword_hash = \"{hash}\"\n",
        VM_DHCP.replace("ipv4 = \"192.168.1.1/24\"", "ipv4 = \"not-an-address\"")
    );
    ensure!(config != VM_DHCP, "the fixture's LAN address was not found");
    boot_config(lab, &config)?;
    lab.console()?.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: config: invalid \(\d+ errors\); using first-boot defaults"),
        SOON,
    )?;
    let api = api(lab)?;
    let status = status(&api)?;
    ensure!(
        !status.needs_password && status.config_refused && !status.config_unreadable,
        "{status:?}"
    );
    let first = api.post(
        "/api/password",
        &json!({ "password": "someone-elses-password" }),
    )?;
    ensure!(
        first.status == 409,
        "a first password over a refused config: {}",
        first.status
    );
    let token = api.login(PASSWORD)?;
    let state = state_json(&api, &token)?;
    let problem = state
        .system
        .and_then(|system| system.config_problem)
        .context("the state does not say the config was refused")?;
    ensure!(problem.reason.starts_with("invalid ("), "{problem:?}");
    ensure!(
        problem
            .violations
            .iter()
            .any(|violation| violation.path == "lans[0].ipv4" && violation.code == "invalid_cidr"),
        "{problem:?}"
    );
    password_never_logged(lab)
}

/// A config file that is not TOML has no password to honour, and none may be set over it.
fn an_unreadable_config_offers_no_first_password(lab: &mut Lab) -> anyhow::Result<()> {
    boot_config(lab, "config_version = = 1\n")?;
    let api = api(lab)?;
    let status = status(&api)?;
    ensure!(
        !status.needs_password && status.config_refused && status.config_unreadable,
        "{status:?}"
    );
    let first = api.post("/api/password", &json!({ "password": PASSWORD }))?;
    ensure!(first.status == 409, "a first password: {}", first.status);
    let login = api.post("/api/login", &json!({ "password": PASSWORD }))?;
    ensure!(login.status == 401, "a login: {}", login.status);
    Ok(())
}

/// The panel in a real browser (SPEC §11, §12): Chromium inside the LAN namespace opens the
/// router by its name and goes from the first visit (the fingerprint on the page is the
/// console's) through setting the password, a reload, logging out and in, to the WAN's carrier
/// lost and returned with the page left as it stood. Screenshots of each screen in both themes
/// go to `OPENFEO_SHOTS` (the Makefile points it at `$(BUILD)/panel-shots`). Skipped, with the
/// reason, on a machine without Node or Playwright's Chromium.
fn the_panel_in_a_browser_on_the_lan(lab: &mut Lab) -> anyhow::Result<()> {
    web::ready()?;
    boot(lab, "")?;
    let fingerprint = lab
        .console()?
        .wait_for(&mut Cursor::default(), &re(FINGERPRINT), SOON)?
        .groups
        .first()
        .cloned()
        .flatten()
        .context("no fingerprint on the console")?;
    let shots = std::env::var_os("OPENFEO_SHOTS")
        .map_or_else(|| lab.run_dir.join("panel-shots"), std::path::PathBuf::from);
    // The LAN host's interface came up a moment ago. Chromium gives up what it has in flight
    // when the host's addresses change, so it is started once they have settled.
    web::settle(&lab.lan0, "lan0")?;
    let ctl = web::LabCtl::new(&lab.run_dir)?;
    let mut qmp = lab.qmp()?;
    let mut playwright = web::tool(&lab.lan0, "playwright")?;
    playwright
        .args([
            "test",
            "--config",
            "panel/playwright.config.ts",
            "panel.spec",
        ])
        .env("OPENFEO_PANEL_URL", format!("https://{HOST}"))
        .env("OPENFEO_PANEL_RESOLVE", format!("{HOST} 192.168.1.1"))
        .env("OPENFEO_E2E_OUT", lab.run_dir.join("e2e"))
        .env("OPENFEO_SHOTS", &shots)
        .env("OPENFEO_PASSWORD", PASSWORD)
        .env("OPENFEO_FINGERPRINT", fingerprint)
        .env("OPENFEO_LAB_CTL", ctl.dir());
    ctl.serve_while(
        playwright,
        &lab.run_dir.join("playwright.log"),
        Duration::from_secs(360),
        |verb| lab_verb(lab, &mut qmp, verb),
    )?;
    password_never_logged(lab)
}

/// The lab's relay (`make run PANEL=`) puts the panel on a host the router does not know. A
/// harness build is told that host on the kernel command line and takes it as its own; any
/// other host is still refused, and a release build has no such knob (a unit test of the
/// binary says so).
fn a_harness_build_takes_one_extra_host_name(lab: &mut Lab) -> anyhow::Result<()> {
    boot(lab, "openfeo.panel_host=panel.test")?;
    let api = api(lab)?;
    // (No port here: this client sends the host as the TLS server name too. A host with a
    // port is the gate's unit test.)
    let relayed = api.as_host("panel.test").get("/api/status", None)?;
    ensure!(relayed.status == 200, "the extra host: {}", relayed.status);
    let other = api.as_host("other.test").get("/api/status", None)?;
    ensure!(other.status == 421, "another host: {}", other.status);
    let own = api.get("/api/status", None)?;
    ensure!(own.status == 200, "the router's own name: {}", own.status);
    Ok(())
}

/// What a test inside the lab may ask of it (`web/scripts/labctl.mjs`): the WAN port's carrier
/// and the LAN port's, taken away and given back as the link-flap scenarios do, the LAN
/// host moved to another subnet (`lan-to <cidr> <gateway>`: [`rehome`]), as a person follows a
/// router whose address they changed, and a device that joins the LAN (`join <hostname>`:
/// [`join`]).
fn lab_verb(lab: &Lab, qmp: &mut Qmp, verb: &str) -> anyhow::Result<()> {
    let words: Vec<&str> = verb.split_whitespace().collect();
    match words.as_slice() {
        ["wan-down"] => qmp.set_link("p0", false),
        ["wan-up"] => qmp.set_link("p0", true),
        ["lan-down"] => qmp.set_link("p2", false),
        ["lan-up"] => qmp.set_link("p2", true),
        ["lan-to", cidr, gateway] => rehome(lab, cidr, gateway),
        ["join", hostname] => join(lab, hostname),
        _ => anyhow::bail!("no such verb: {verb}"),
    }
}

/// A device joins `lan0`: the harness's own DHCP client takes a lease there under `hostname`.
/// Unlike udhcpc's script it puts no address on the interface, so whatever else runs in the
/// namespace (a browser, Node) keeps the address it had.
fn join(lab: &Lab, hostname: &str) -> anyhow::Result<()> {
    let events = lanclient::dhcp_client(
        env!("CARGO_BIN_EXE_openfeo-harness"),
        &lab.lan0,
        "lan0",
        &["--hostname", hostname],
        Duration::from_secs(15),
    )?;
    ensure!(
        events.iter().any(|event| event["event"] == "bound"),
        "{hostname} was given no lease: {events:?}"
    );
    Ok(())
}

/// `@openfeo/client`'s own tests (SPEC §11), run by Node inside the LAN namespace against the
/// booted router: the first password, login, state, counters and rates, the history that was
/// kept before anyone asked, a device that joins and is pushed in the lease table, a WAN that
/// goes and comes, a LAN link that goes silent and returns, and a session ended from elsewhere.
/// Skipped, with the reason, on a machine without Node or the workspace's packages.
fn the_javascript_client_works_from_the_lan(lab: &mut Lab) -> anyhow::Result<()> {
    web::node_ready()?;
    boot(lab, "")?;
    let ctl = web::LabCtl::new(&lab.run_dir)?;
    let mut qmp = lab.qmp()?;
    let mut vitest = web::tool(&lab.lan0, "vitest")?;
    vitest
        .args([
            "run",
            "--config",
            "client/itest/vitest.config.ts",
            "lab.test",
        ])
        .env("OPENFEO_ROUTER", "https://192.168.1.1")
        .env("OPENFEO_PASSWORD", PASSWORD)
        .env("OPENFEO_LAB_CTL", ctl.dir())
        // The certificate is the router's own; another scenario compares its fingerprint.
        .env("NODE_TLS_REJECT_UNAUTHORIZED", "0");
    ctl.serve_while(
        vitest,
        &lab.run_dir.join("client-itest.log"),
        Duration::from_secs(300),
        |verb| lab_verb(lab, &mut qmp, verb),
    )?;
    password_never_logged(lab)?;
    ensure!(
        lab.console()?.count(&re("lab-other-password")) == 0,
        "the changed password is on the console"
    );
    Ok(())
}

/// `@openfeo/client`'s config calls (SPEC §8.3, M4 part 2b), run by Node inside the LAN
/// namespace against the booted router (`web/client/itest/config.test.ts`): the config without
/// its secrets, a validation, an apply that is confirmed, one that is reverted, an immediate
/// one, a stale tag, and a change that moves the router's own address, which the test follows
/// by asking the lab to re-home the LAN host and confirms from the new address. What the
/// router made of each is read on the console. Skipped as the other client scenario is.
fn the_javascript_client_changes_config_from_the_lan(lab: &mut Lab) -> anyhow::Result<()> {
    web::node_ready()?;
    boot(lab, "")?;
    let ctl = web::LabCtl::new(&lab.run_dir)?;
    let mut qmp = lab.qmp()?;
    let mut vitest = web::tool(&lab.lan0, "vitest")?;
    vitest
        .args([
            "run",
            "--config",
            "client/itest/vitest.config.ts",
            "config.test",
        ])
        .env("OPENFEO_ROUTER", "https://192.168.1.1")
        .env("OPENFEO_PASSWORD", PASSWORD)
        .env("OPENFEO_LAB_CTL", ctl.dir())
        .env("NODE_TLS_REJECT_UNAUTHORIZED", "0");
    ctl.serve_while(
        vitest,
        &lab.run_dir.join("client-config-itest.log"),
        Duration::from_secs(300),
        |verb| lab_verb(lab, &mut qmp, verb),
    )?;
    let console = lab.console()?;
    for (line, times) in [
        (r"openfeo: config: confirmed", 2),
        (r"openfeo: config: reverted \(asked\)", 1),
        (APPLIED_IMMEDIATELY, 1),
    ] {
        let found = console.count(&re(line));
        ensure!(
            found == times,
            "{line} is on the console {found} times, not {times}"
        );
    }
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// The panel changing the router's config, in a real browser (SPEC §8.4, §12; M4 part 2b,
/// `web/panel/e2e/config.spec.ts`). The router is booted with a 40 s window to confirm in,
/// since the panel always uses the router's own: long enough to re-home the LAN host and log
/// in again where the router went, short enough to wait out once. Chromium, inside the LAN
/// namespace and by the router's name, edits the pool and adds a reservation, applies and
/// confirms; applies a WAN change and reverts it by hand; lets one window run out with the
/// page open; adds a LAN and removes it with no going back; then moves `lan0`'s subnet from
/// under itself, asks the lab to re-home the LAN host, goes to the router's new address,
/// logs in there and confirms. What the router made of each is read on the console, and what
/// it ended up with from its config at the new address. Screenshots of the new screens join
/// part 1's. Skipped as the other browser scenario is.
fn the_panel_changes_config_in_a_browser(lab: &mut Lab) -> anyhow::Result<()> {
    const WINDOW: u32 = 40;
    web::ready()?;
    boot(lab, &format!("openfeo.confirm_secs={WINDOW}"))?;
    let shots = std::env::var_os("OPENFEO_SHOTS")
        .map_or_else(|| lab.run_dir.join("panel-shots"), std::path::PathBuf::from);
    web::settle(&lab.lan0, "lan0")?;
    let ctl = web::LabCtl::new(&lab.run_dir)?;
    let mut qmp = lab.qmp()?;
    let mut playwright = web::tool(&lab.lan0, "playwright")?;
    playwright
        .args([
            "test",
            "--config",
            "panel/playwright.config.ts",
            "config.spec",
        ])
        .env("OPENFEO_PANEL_URL", format!("https://{HOST}"))
        .env("OPENFEO_PANEL_RESOLVE", format!("{HOST} 192.168.1.1"))
        .env("OPENFEO_E2E_OUT", lab.run_dir.join("e2e-config"))
        .env("OPENFEO_SHOTS", &shots)
        .env("OPENFEO_PASSWORD", PASSWORD)
        .env("OPENFEO_LAB_CTL", ctl.dir());
    ctl.serve_while(
        playwright,
        &lab.run_dir.join("playwright-config.log"),
        Duration::from_secs(360),
        |verb| lab_verb(lab, &mut qmp, verb),
    )?;
    let console = lab.console()?;
    let ran_out = format!(r"openfeo: config: reverted \(not confirmed in {WINDOW} s\)");
    for (line, times) in [
        (r"openfeo: config: confirmed", 2),
        (r"openfeo: config: reverted \(asked\)", 1),
        (ran_out.as_str(), 1),
        (APPLIED_IMMEDIATELY, 2),
    ] {
        let found = console.count(&re(line));
        ensure!(
            found == times,
            "{line} is on the console {found} times, not {times}"
        );
    }
    no_task_failed(lab)?;
    password_never_logged(lab)?;
    // What the router ended up with, asked where it now is: the subnet that was confirmed
    // from there, and the reservation the first change added, carried into it.
    let there = Api::on(&lab.lan0, MOVED_ROUTER.parse::<SocketAddr>()?, HOST);
    let token = there.login(PASSWORD)?;
    let config = there
        .ws_with(&token)?
        .config()?
        .config
        .context("no config")?;
    let lan = config.lans.first().context("no LAN in the config")?;
    ensure!(lan.ipv4 == "192.168.2.1/24", "lan0 is at {}", lan.ipv4);
    let reserved: Vec<(&str, &str)> = lan
        .dhcp
        .iter()
        .flat_map(|dhcp| &dhcp.r#static)
        .map(|lease| (lease.hostname.as_str(), lease.ip.as_str()))
        .collect();
    ensure!(
        reserved.contains(&("printer", "192.168.2.20")),
        "the reservations are {reserved:?}"
    );
    ensure!(
        config.lans.len() == 1,
        "the LAN that was added and removed is still there: {:?}",
        config.lans.iter().map(|lan| &lan.name).collect::<Vec<_>>()
    );
    Ok(())
}

// ---- M4 part 2a: changing config (SPEC §5.5, §8.3) ----

/// The window given to a change that is meant to run out.
const SHORT_WINDOW: u32 = 20;
/// The router once `lan0` has moved to `192.168.2.1/24`.
const MOVED_ROUTER: &str = "192.168.2.1:443";
const APPLIED_IMMEDIATELY: &str = r"openfeo: config: applied immediately";
const DISCARDED: &str = r"openfeo: config: an unconfirmed change was discarded";

/// Boot the DHCP fixture and set the password: the API by name, a session's token, and the
/// WAN's leased address.
fn boot_claimed(lab: &mut Lab) -> anyhow::Result<(Api, String, String)> {
    let wan = boot(lab, "")?;
    let api = api(lab)?;
    let token = api.claim(PASSWORD)?;
    Ok((api, token, wan))
}

/// `config` with `lan0` at `192.168.2.1/24`, and every address of the old subnet moved with
/// it: the pool, the reservations and the port forwards' targets, as the panel's draft does.
fn moved(config: &Config) -> Config {
    moved_to(config, "192.168.2.")
}

/// As [`moved`], to the /24 that begins `subnet` (`192.168.5.`).
fn moved_to(config: &Config, subnet: &str) -> Config {
    let mut config = config.clone();
    let renumber = |address: &mut String| *address = address.replace("192.168.1.", subnet);
    if let Some(lan) = config.lans.first_mut() {
        renumber(&mut lan.ipv4);
        if let Some(dhcp) = &mut lan.dhcp {
            dhcp.range.iter_mut().for_each(renumber);
            dhcp.r#static
                .iter_mut()
                .for_each(|lease| renumber(&mut lease.ip));
        }
    }
    if let Some(firewall) = &mut config.firewall {
        firewall
            .port_forwards
            .iter_mut()
            .for_each(|forward| renumber(&mut forward.to));
    }
    config
}

/// `config` with one more reservation on `lan0`.
fn with_reservation(config: &Config) -> Config {
    let mut config = config.clone();
    if let Some(dhcp) = config.lans.first_mut().and_then(|lan| lan.dhcp.as_mut()) {
        dhcp.r#static.push(StaticLease {
            mac: "02:00:00:00:00:77".to_owned(),
            ip: "192.168.1.77".to_owned(),
            hostname: "printer".to_owned(),
            client_id: String::new(),
        });
    }
    config
}

/// Give the LAN host another IPv4 address and gateway, and take the old one away: what a
/// person does to follow a router that moved.
fn rehome(lab: &Lab, cidr: &str, gateway: &str) -> anyhow::Result<()> {
    lab.lan0.ip(&["-4", "addr", "flush", "dev", "lan0"])?;
    Lab::host(&lab.lan0, "lan0", cidr, gateway)
}

/// Apply, and take a refusal for a failure of the scenario. The tag of the config now running.
fn applied(
    ws: &mut Ws,
    config: &Config,
    tag: &str,
    immediate: bool,
    timeout_secs: u32,
) -> anyhow::Result<String> {
    ws.apply(config, tag, immediate, timeout_secs)?
        .map_err(|error| anyhow::anyhow!("the apply was refused: {error:?}"))
}

/// Apply a change that takes away the address this socket arrived at, and do not wait for
/// the answer: the router answers once the config is published, and its old address may be
/// gone before the answer is out. A validation says beforehand that the connection will drop
/// (SPEC §8.3); that the change was taken is read on the console, and `cur` is left after
/// the line.
fn applied_moving(
    lab: &Lab,
    ws: &mut Ws,
    config: &Config,
    tag: &str,
    timeout_secs: u32,
    cur: &mut Cursor,
) -> anyhow::Result<()> {
    ws.send(client_msg::Body::Request(Request {
        body: Some(request::Body::ApplyConfig(ApplyConfigRequest {
            config: Some(config.clone()),
            tag: tag.to_owned(),
            immediate: false,
            timeout_secs,
        })),
    }))?;
    let taken = re(&format!(
        "openfeo: config: applied; confirm within {timeout_secs} s"
    ));
    lab.console()?
        .wait_for(cur, &taken, SOON)
        .with_context(|| {
            format!(
                "the apply was not taken; the socket said {:?}",
                ws.msg(Duration::from_secs(1))
            )
        })?;
    Ok(())
}

/// A change of config is the config changing and a failure of nothing (SPEC §5.5): no task
/// may have died anywhere on the console.
fn no_task_failed(lab: &Lab) -> anyhow::Result<()> {
    let failed = lab.console()?.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: task \S+ failed"),
        Duration::from_millis(1),
    );
    match failed {
        Ok(found) => anyhow::bail!("a task failed across the change: {}", found.line),
        Err(_) => Ok(()),
    }
}

/// The router refused, with `code`.
fn refused<T: std::fmt::Debug>(
    answer: Result<T, openfeo_config::api::Error>,
    code: ErrorCode,
) -> anyhow::Result<openfeo_config::api::Error> {
    match answer {
        Err(error) if error.code() == code => Ok(error),
        other => anyhow::bail!("expected {code:?}, got {other:?}"),
    }
}

/// The running config's first LAN address, and the config's tag.
fn lan0_of(ws: &mut Ws) -> anyhow::Result<(String, String)> {
    let view = ws.config()?;
    let config = view.config.context("no config")?;
    let lan = config.lans.first().context("no LAN")?;
    Ok((lan.ipv4.clone(), view.tag))
}

/// SPEC §12: the LAN's subnet changed and not confirmed. The router is at the new address
/// while the change stands (and the port forward follows it there), then back at the old one
/// by itself; nothing of the change is left on disk.
fn a_subnet_change_not_confirmed_is_reverted(lab: &mut Lab) -> anyhow::Result<()> {
    let (api, token, wan) = boot_claimed(lab)?;
    let mut ws = api.ws_with(&token)?;
    let view = ws.config()?;
    ensure!(view.confirm_secs == 120, "the default window: {view:?}");
    let config = view.config.context("no config")?;
    let mut cur = Cursor::default();
    applied_moving(
        lab,
        &mut ws,
        &moved(&config),
        &view.tag,
        SHORT_WINDOW,
        &mut cur,
    )?;
    let console = lab.console()?;
    console.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: config: effect lan0 address moves"),
        SOON,
    )?;
    // Follow it: the same session, by the same name, at the new address.
    rehome(lab, "192.168.2.2/24", "192.168.2.1")?;
    let there = Api::on(&lab.lan0, MOVED_ROUTER.parse::<SocketAddr>()?, HOST);
    let state = state_json(&there, &token)?;
    let pending = state
        .system
        .and_then(|system| system.pending_config)
        .context("the state does not say a change is pending")?;
    ensure!(
        pending.window_secs == SHORT_WINDOW
            && pending.effects.len() == 1
            && pending.effects[0].kind() == ConfigEffectKind::LanAddressMoves,
        "{pending:?}"
    );
    // The forward was moved with the LAN and works where the host now is.
    let dir = lab.run_dir.join("moved-http");
    let target = daemons::http_server(&lab.lan0, "192.168.2.2", 8080, &dir, "moved lan host\n")?;
    target
        .log
        .wait_for(&mut Cursor::default(), &re(r"Serving HTTP on"), SOON)?;
    let body = lanclient::http_get(
        &lab.isp0,
        format!("{wan}:2222").parse()?,
        "/",
        Duration::from_secs(5),
    )?;
    ensure!(body == "moved lan host\n", "through the forward: {body:?}");
    // Nobody confirms.
    console.wait_for(
        &mut cur,
        &re(&format!(
            r"openfeo: config: reverted \(not confirmed in {SHORT_WINDOW} s\)"
        )),
        Duration::from_secs(u64::from(SHORT_WINDOW) + 10),
    )?;
    rehome(lab, "192.168.1.2/24", "192.168.1.1")?;
    let mut back = api.ws_with(&token)?;
    let (ipv4, tag) = lan0_of(&mut back)?;
    ensure!(
        ipv4 == "192.168.1.1/24" && tag == view.tag,
        "after the revert: {ipv4} {tag}"
    );
    let state = state_json(&api, &token)?;
    ensure!(
        state
            .system
            .is_some_and(|system| system.pending_config.is_none()),
        "still pending after the revert"
    );
    back.subscribe("events", 16)?;
    let reverted = back.event(SOON, "config.reverted")?;
    ensure!(
        reverted.fields.get("why").map(String::as_str) == Some("timeout"),
        "{reverted:?}"
    );
    no_task_failed(lab)?;
    // Nothing of it is on disk: a reset finds no pending file and the old config.
    reset_and_wait(lab)?;
    let token = api.login(PASSWORD)?;
    let (ipv4, _) = lan0_of(&mut api.ws_with(&token)?)?;
    ensure!(ipv4 == "192.168.1.1/24", "after the reset: {ipv4}");
    // Looked for once the API has answered: the line, if any, follows the listening one.
    ensure!(
        lab.console()?.count(&re(DISCARDED)) == 0,
        "a pending file was left behind"
    );
    password_never_logged(lab)
}

/// The same change, confirmed from where it put the router: the session and the name carry
/// over, and the new config is what a reset comes up on.
fn a_subnet_change_is_confirmed_from_the_new_address(lab: &mut Lab) -> anyhow::Result<()> {
    let (api, token, _) = boot_claimed(lab)?;
    let mut ws = api.ws_with(&token)?;
    let view = ws.config()?;
    let config = view.config.context("no config")?;
    applied_moving(
        lab,
        &mut ws,
        &moved(&config),
        &view.tag,
        60,
        &mut Cursor::default(),
    )?;
    rehome(lab, "192.168.2.2/24", "192.168.2.1")?;
    let there = Api::on(&lab.lan0, MOVED_ROUTER.parse::<SocketAddr>()?, HOST);
    let mut ws = there.ws_with(&token)?;
    // The answer to the apply may never have come: the tag is read where the router now is.
    let (ipv4, tag) = lan0_of(&mut ws)?;
    ensure!(
        ipv4 == "192.168.2.1/24" && tag != view.tag,
        "while pending: {ipv4} {tag}"
    );
    ws.confirm()?
        .map_err(|error| anyhow::anyhow!("the confirm was refused: {error:?}"))?;
    lab.console()?.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: config: confirmed"),
        SOON,
    )?;
    let (ipv4, now) = lan0_of(&mut ws)?;
    ensure!(ipv4 == "192.168.2.1/24" && now == tag, "{ipv4} {now}");
    refused(ws.revert()?, ErrorCode::FailedPrecondition)?;
    no_task_failed(lab)?;
    reset_and_wait(lab)?;
    let token = there.login(PASSWORD)?;
    let (ipv4, _) = lan0_of(&mut there.ws_with(&token)?)?;
    ensure!(ipv4 == "192.168.2.1/24", "after the reset: {ipv4}");
    ensure!(
        lab.console()?.count(&re(DISCARDED)) == 0,
        "a confirmed change left a pending file"
    );
    password_never_logged(lab)
}

/// An immediate apply has no window and no pending file: it is the config at once.
fn an_immediate_apply_stands_at_once(lab: &mut Lab) -> anyhow::Result<()> {
    let (api, token, _) = boot_claimed(lab)?;
    let mut ws = api.ws_with(&token)?;
    let view = ws.config()?;
    let config = view.config.context("no config")?;
    applied(&mut ws, &with_reservation(&config), &view.tag, true, 0)?;
    let console = lab.console()?;
    console.wait_for(&mut Cursor::default(), &re(APPLIED_IMMEDIATELY), SOON)?;
    ensure!(
        console.count(&re(r"openfeo: config: applied; confirm within")) == 0,
        "an immediate apply was given a window"
    );
    let state = state_json(&api, &token)?;
    ensure!(
        state
            .system
            .is_some_and(|system| system.pending_config.is_none()),
        "an immediate apply is pending"
    );
    refused(ws.confirm()?, ErrorCode::FailedPrecondition)?;
    no_task_failed(lab)?;
    reset_and_wait(lab)?;
    let token = api.login(PASSWORD)?;
    let config = api.ws_with(&token)?.config()?.config.context("no config")?;
    ensure!(
        lab.console()?.count(&re(DISCARDED)) == 0,
        "an immediate apply left a pending file"
    );
    let kept = config
        .lans
        .first()
        .and_then(|lan| lan.dhcp.as_ref())
        .is_some_and(|dhcp| dhcp.r#static.iter().any(|lease| lease.ip == "192.168.1.77"));
    ensure!(
        kept,
        "the reservation did not survive the reset: {config:?}"
    );
    Ok(())
}

/// A router that restarts with a change unconfirmed comes up on the confirmed config: the
/// pending file is deleted, never applied, and that is said.
fn a_restart_during_the_window_discards_the_change(lab: &mut Lab) -> anyhow::Result<()> {
    let (api, token, _) = boot_claimed(lab)?;
    let mut ws = api.ws_with(&token)?;
    let view = ws.config()?;
    let config = view.config.context("no config")?;
    applied_moving(
        lab,
        &mut ws,
        &moved(&config),
        &view.tag,
        600,
        &mut Cursor::default(),
    )?;
    no_task_failed(lab)?;
    reset_and_wait(lab)?;
    lab.console()?
        .wait_for(&mut Cursor::default(), &re(DISCARDED), SOON)?;
    // Still where it was: the LAN host never moved.
    let token = api.login(PASSWORD)?;
    let mut ws = api.ws_with(&token)?;
    let (ipv4, tag) = lan0_of(&mut ws)?;
    ensure!(
        ipv4 == "192.168.1.1/24" && tag == view.tag,
        "after the restart: {ipv4} {tag}"
    );
    ws.subscribe("events", 16)?;
    ws.event(SOON, "config.discarded")?;
    Ok(())
}

/// Everything the router refuses, it refuses whole: the running config and its tag are what
/// they were.
fn what_the_router_refuses_changes_nothing(lab: &mut Lab) -> anyhow::Result<()> {
    let (api, token, _) = boot_claimed(lab)?;
    let mut ws = api.ws_with(&token)?;
    let view = ws.config()?;
    let config = view.config.context("no config")?;
    // A LAN moved without its pool: invalid, and said by its path.
    let mut invalid = config.clone();
    if let Some(lan) = invalid.lans.first_mut() {
        "192.168.2.1/24".clone_into(&mut lan.ipv4);
    }
    let error = refused(
        ws.apply(&invalid, &view.tag, false, 0)?,
        ErrorCode::InvalidArgument,
    )?;
    ensure!(error.message.contains("lans[0].dhcp"), "{error:?}");
    let said = ws.validate(&invalid)?;
    ensure!(
        !said.violations.is_empty() && said.effects.is_empty() && said.caller.is_none(),
        "{said:?}"
    );
    // A window out of range.
    refused(
        ws.apply(&with_reservation(&config), &view.tag, false, 9)?,
        ErrorCode::InvalidArgument,
    )?;
    ensure!(lan0_of(&mut ws)?.1 == view.tag, "a refusal moved the tag");
    // A tag from before another change.
    let newer = applied(&mut ws, &with_reservation(&config), &view.tag, true, 0)?;
    ensure!(newer != view.tag, "a change kept the tag");
    refused(
        ws.apply(&moved(&config), &view.tag, false, 0)?,
        ErrorCode::FailedPrecondition,
    )?;
    // With one pending: no second apply, no password change; then nothing to settle twice.
    let pending = applied(&mut ws, &config, &newer, false, 60)?;
    ensure!(pending == view.tag, "back to the first config, its tag");
    refused(
        ws.apply(&with_reservation(&config), &pending, true, 0)?,
        ErrorCode::FailedPrecondition,
    )?;
    let change = ws.answered(openfeo_config::api::request::Body::ChangePassword(
        openfeo_config::api::ChangePasswordRequest {
            old_password: PASSWORD.to_owned(),
            new_password: "another-lab-password".to_owned(),
        },
    ))?;
    refused(change, ErrorCode::FailedPrecondition)?;
    ws.revert()?
        .map_err(|error| anyhow::anyhow!("the revert was refused: {error:?}"))?;
    refused(ws.revert()?, ErrorCode::FailedPrecondition)?;
    refused(ws.confirm()?, ErrorCode::FailedPrecondition)?;
    ensure!(lan0_of(&mut ws)?.1 == newer, "after the revert");
    // The password is the one it was.
    api.login(PASSWORD)?;
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// A router running on defaults because it refused its file shows its config and takes no
/// change: a confirm would put defaults where the owner's file is.
fn a_router_on_defaults_over_a_refused_file_takes_no_apply(lab: &mut Lab) -> anyhow::Result<()> {
    let hash = openfeo_api::auth::password::hash(PASSWORD)
        .map_err(|err| anyhow::anyhow!("hashing the lab's password: {err}"))?;
    let config = format!(
        "{}\n[admin]\npassword_hash = \"{hash}\"\n",
        VM_DHCP.replace("ipv4 = \"192.168.1.1/24\"", "ipv4 = \"not-an-address\"")
    );
    ensure!(config != VM_DHCP, "the fixture's LAN address was not found");
    boot_config(lab, &config)?;
    let api = api(lab)?;
    let token = api.login(PASSWORD)?;
    let mut ws = api.ws_with(&token)?;
    let view = ws.config()?;
    let running = view.config.context("no config")?;
    ensure!(
        running.wans.is_empty() && running.lans.len() == 1,
        "not the first-boot defaults: {running:?}"
    );
    for immediate in [false, true] {
        let error = refused(
            ws.apply(&running, &view.tag, immediate, 0)?,
            ErrorCode::FailedPrecondition,
        )?;
        ensure!(error.message.contains("refused"), "{error:?}");
    }
    // It still says what a change would do.
    let said = ws.validate(&running)?;
    ensure!(said.violations.is_empty(), "{said:?}");
    // The file is as it was: the same refusal after a reset.
    reset_and_wait(lab)?;
    let status = status(&api)?;
    ensure!(
        status.config_refused && !status.needs_password,
        "{status:?}"
    );
    password_never_logged(lab)
}

/// What a change means for whoever asks, by the address the question arrived at: over IPv4 at
/// the LAN's own address the connection goes with it; over IPv6 the connection stays and the
/// LAN still changes under the caller.
fn a_validation_says_who_it_moves(lab: &mut Lab) -> anyhow::Result<()> {
    boot_ipv6(lab)?;
    let over4 = api(lab)?;
    let token = over4.claim(PASSWORD)?;
    let mut ws4 = over4.ws_with(&token)?;
    let config = ws4.config()?.config.context("no config")?;
    let said = ws4.validate(&moved(&config))?;
    ensure!(said.violations.is_empty(), "{:?}", said.violations);
    ensure!(
        said.effects.len() == 1
            && said.effects[0].subject == "lan0"
            && said.effects[0].kind() == ConfigEffectKind::LanAddressMoves,
        "{:?}",
        said.effects
    );
    let caller = said.caller.context("no caller")?;
    ensure!(
        caller.connection_drops
            && caller.lan_changes
            && caller.lan == "lan0"
            && caller.router_after == "192.168.2.1",
        "over IPv4: {caller:?}"
    );
    let over6 = Api::on(
        &lab.lan0,
        "[2001:db8:1:222::1]:443".parse::<SocketAddr>()?,
        HOST,
    );
    let mut ws6 = over6.ws_with(&token)?;
    let caller = ws6.validate(&moved(&config))?.caller.context("no caller")?;
    ensure!(
        !caller.connection_drops
            && caller.lan_changes
            && caller.lan == "lan0"
            && caller.router_after == "192.168.2.1",
        "over IPv6: {caller:?}"
    );
    // A change that leaves the LAN alone moves nobody, whichever way it is asked.
    for ws in [&mut ws4, &mut ws6] {
        let caller = ws
            .validate(&with_reservation(&config))?
            .caller
            .context("no caller")?;
        ensure!(
            !caller.connection_drops && !caller.lan_changes && caller.lan == "lan0",
            "{caller:?}"
        );
    }
    // Asking changed nothing.
    ensure!(
        ws4.config()?.config.as_ref() == Some(&config),
        "a validation changed the config"
    );
    Ok(())
}

/// Boot the PPPoE fixture against the lab's access concentrator and wait for IPv4 over the
/// session; the scenario skips where the concentrator cannot run.
fn boot_pppoe(lab: &mut Lab) -> anyhow::Result<()> {
    use openfeo_harness::daemons::{Auth, PppoeServerConfig};
    daemons::require_access_concentrator()?;
    lab.start_pppoe_server(&PppoeServerConfig::isp("wan0", Auth::Chap))?;
    lab.with_config(VM_PPPOE)?;
    lab.boot("")?;
    let console = lab.console()?;
    console.wait_for(&mut Cursor::default(), &re(LISTENING), BOOT_TIMEOUT)?;
    console.wait_for(&mut Cursor::default(), &re(PPPOE_UP), BOOT_TIMEOUT)?;
    lab.lan_side_host()
}

const VM_PPPOE: &str = include_str!("../fixtures/vm-pppoe.toml");
const PPPOE_UP: &str = r"openfeo: pppoe wan0 ipcp up ";
const PPPOE_SESSION: &str = r"openfeo: pppoe wan0 session 0x";

/// The config is read without its secrets and written back without them: the PPPoE password
/// that was not sent is the one kept, and the session never notices.
fn no_secret_comes_back(lab: &mut Lab) -> anyhow::Result<()> {
    boot_pppoe(lab)?;
    let api = api(lab)?;
    let token = api.claim(PASSWORD)?;
    let mut ws = api.ws_with(&token)?;
    let view = ws.config()?;
    let config = view.config.context("no config")?;
    let Some(wan::Kind::Pppoe(account)) = config.wans.first().and_then(|wan| wan.kind.as_ref())
    else {
        anyhow::bail!("the WAN is not PPPoE: {config:?}");
    };
    ensure!(
        account.username == daemons::PPP_USERNAME && account.password.is_empty(),
        "the account as read: {} / {} characters of password",
        account.username,
        account.password.len()
    );
    ensure!(
        config
            .admin
            .as_ref()
            .is_none_or(|admin| admin.password_hash.is_empty()),
        "the password hash was read back"
    );
    let sessions = lab.console()?.count(&re(PPPOE_SESSION));
    // Back as it was read, with a reservation: the password is not in it.
    applied(&mut ws, &with_reservation(&config), &view.tag, true, 0)?;
    lab.console()?
        .wait_for(&mut Cursor::default(), &re(APPLIED_IMMEDIATELY), SOON)?;
    std::thread::sleep(Duration::from_secs(5));
    let console = lab.console()?;
    ensure!(
        console.count(&re(r"openfeo: pppoe wan0 stopped")) == 0
            && console.count(&re(PPPOE_SESSION)) == sessions,
        "a LAN change with no password in it disturbed the session"
    );
    let state = state_json(&api, &token)?;
    ensure!(
        state
            .wans
            .first()
            .is_some_and(|wan| wan.phase() == WanPhase::Up),
        "{:?}",
        state.wans
    );
    ensure!(
        console.count(&re(daemons::PPP_PASSWORD)) == 0,
        "the PPPoE password is on the console"
    );
    no_task_failed(lab)?;
    password_never_logged(lab)
}

// ---- M4 part 2a: a change restarts only what it touches (SPEC §5.5) ----

/// udhcpc's four tries of three seconds, with margin.
const UDHCPC_TIMEOUT: Duration = Duration::from_secs(20);
const LAN0_DHCP_STOPPED: &str = r"openfeo: lan lan0 dhcp stopped";
const WAN0_DHCP_STOPPED: &str = r"openfeo: wan wan0 dhcp stopped";
const PPPOE_STOPPED: &str = r"openfeo: pppoe wan0 stopped";
const INIT_REBOOT: &str = r"openfeo: wan wan0 dhcp init-reboot";
/// How long a scenario watches for something that must not happen.
const QUIET: Duration = Duration::from_secs(5);

/// One variable udhcpc set for its `bound` event.
fn udhcpc_env<'a>(events: &'a [lanclient::UdhcpcEvent], key: &str) -> anyhow::Result<&'a str> {
    let bound = events
        .iter()
        .find(|event| event.kind == "bound")
        .with_context(|| format!("udhcpc never bound: {events:?}"))?;
    bound
        .env
        .get(key)
        .map(String::as_str)
        .with_context(|| format!("udhcpc bound without {key}: {:?}", bound.env))
}

/// Every event pushed to `ws` up to the end of `window`, those already waiting among them.
fn events_during(ws: &mut Ws, window: Duration) -> Vec<Event> {
    let deadline = Instant::now() + window;
    let mut events = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return events;
        }
        match ws.msg(left) {
            Ok(message) => {
                if let Some(server_msg::Body::Event(event)) = message.body {
                    events.push(event);
                }
            }
            // Nothing in what was left of the window, or a socket that closed: the caller asks
            // something of the socket afterwards, which tells the two apart.
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// The state, once it is as `wanted`.
fn state_when(
    api: &Api,
    token: &str,
    what: &str,
    wanted: impl Fn(&State) -> bool,
) -> anyhow::Result<State> {
    let deadline = Instant::now() + SOON;
    loop {
        let state = state_json(api, token)?;
        if wanted(&state) {
            return Ok(state);
        }
        ensure!(
            Instant::now() < deadline,
            "the state never showed {what}: {state:?}"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// The state's first WAN.
fn wan0_of(state: &State) -> anyhow::Result<&WanState> {
    state.wans.first().context("no WAN in the state")
}

/// The lab's Kea.
fn kea(lab: &Lab) -> anyhow::Result<&daemons::Daemon> {
    lab.daemons
        .iter()
        .find(|daemon| daemon.name == "kea-dhcp4")
        .context("Kea is not running")
}

/// How many lines of the ISP's `pppd` log on `wan0` contain `needle`.
fn pppd_log_count(lab: &Lab, needle: &str) -> usize {
    std::fs::read_to_string(lab.pppd_log("wan0"))
        .unwrap_or_default()
        .lines()
        .filter(|line| line.contains(needle))
        .count()
}

/// Wait until the ISP's `pppd` log on `wan0` has a line containing `needle`.
fn pppd_log_shows(lab: &Lab, needle: &str) -> anyhow::Result<()> {
    let deadline = Instant::now() + SOON;
    while pppd_log_count(lab, needle) == 0 {
        ensure!(
            Instant::now() < deadline,
            "pppd's log never showed {needle:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// A reservation added to the LAN restarts that LAN's DHCP server and nothing else: the
/// WAN's lease, its phase and its address are what they were, and no event speaks of a WAN.
fn a_lan_change_leaves_a_dhcp_wan_alone(lab: &mut Lab) -> anyhow::Result<()> {
    let (api, token, _) = boot_claimed(lab)?;
    let mut ws = api.ws_with(&token)?;
    let view = ws.config()?;
    let config = view.config.context("no config")?;
    let before = state_json(&api, &token)?;
    let before = wan0_of(&before)?.clone();
    ensure!(before.phase() == WanPhase::Up, "{before:?}");
    let bound = lab.console()?.count(&re(BOUND));
    // A client holds a lease on the LAN whose server is about to be restarted.
    let leased = lanclient::udhcpc(&lab.lan0, "lan0", &lab.run_dir, &[], UDHCPC_TIMEOUT)?;
    udhcpc_env(&leased, "ip")?;
    // A socket of its own for the events: a request discards the pushes that arrive before
    // its answer.
    let mut watch = api.ws_with(&token)?;
    watch.subscribe("events", 0)?;
    applied(&mut ws, &with_reservation(&config), &view.tag, true, 0)?;
    let console = lab.console()?;
    console.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: config: effect lan0 dhcp restarts"),
        SOON,
    )?;
    console.wait_for(&mut Cursor::default(), &re(LAN0_DHCP_STOPPED), SOON)?;
    let events = events_during(&mut watch, QUIET);
    watch.config()?;
    ensure!(
        events.iter().any(|event| event.topic == "config.applied"),
        "the watching socket saw no config.applied: {events:?}"
    );
    ensure!(
        !events.iter().any(|event| event.topic.starts_with("wan.")),
        "a LAN change made news of a WAN: {events:?}"
    );
    // Nor of a lease: the server that comes back has the leases the one that went had.
    ensure!(
        !events.iter().any(|event| event.topic.contains(".lease.")),
        "a restarted server's leases were released and granted again: {events:?}"
    );
    ensure!(
        state_json(&api, &token)?
            .lans
            .first()
            .is_some_and(|lan| lan.leases == 1),
        "the lease is not in the state after the restart"
    );
    let after = state_json(&api, &token)?;
    let after = wan0_of(&after)?;
    ensure!(
        after.phase() == WanPhase::Up
            && after.phase_since_unix_ms == before.phase_since_unix_ms
            && after.ipv4 == before.ipv4,
        "the WAN before {before:?} and after {after:?}"
    );
    ensure!(
        console.count(&re(BOUND)) == bound && console.count(&re(WAN0_DHCP_STOPPED)) == 0,
        "the WAN's DHCP client was restarted"
    );
    no_task_failed(lab)
}

/// The same change on a PPPoE line: the session is the one it was, on the router's console
/// and in the access concentrator's own account.
fn a_lan_change_leaves_a_pppoe_session_alone(lab: &mut Lab) -> anyhow::Result<()> {
    boot_pppoe(lab)?;
    let api = api(lab)?;
    let token = api.claim(PASSWORD)?;
    let mut ws = api.ws_with(&token)?;
    let view = ws.config()?;
    let config = view.config.context("no config")?;
    let before = state_json(&api, &token)?;
    let before = wan0_of(&before)?.clone();
    ensure!(before.phase() == WanPhase::Up, "{before:?}");
    let sessions = lab.console()?.count(&re(PPPOE_SESSION));
    ensure!(
        pppd_log_count(lab, "Using interface ") == 1,
        "pppd's sessions before the change"
    );
    applied(&mut ws, &with_reservation(&config), &view.tag, true, 0)?;
    let console = lab.console()?;
    console.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: config: effect lan0 dhcp restarts"),
        SOON,
    )?;
    console.wait_for(&mut Cursor::default(), &re(LAN0_DHCP_STOPPED), SOON)?;
    std::thread::sleep(QUIET);
    ensure!(
        console.count(&re(PPPOE_SESSION)) == sessions && console.count(&re(PPPOE_STOPPED)) == 0,
        "the PPPoE session was restarted"
    );
    ensure!(
        pppd_log_count(lab, "Using interface ") == 1,
        "pppd saw a second session"
    );
    let after = state_json(&api, &token)?;
    let after = wan0_of(&after)?;
    ensure!(
        after.phase() == WanPhase::Up
            && after.phase_since_unix_ms == before.phase_since_unix_ms
            && after.ipv4 == before.ipv4,
        "the WAN before {before:?} and after {after:?}"
    );
    no_task_failed(lab)
}

/// A WAN changed from DHCP to PPPoE and back while the router runs: the lease is given back
/// to the ISP before the session starts, the session is ended with a Terminate-Request before
/// the lease is taken again, and the state holds nothing of the type that went.
fn a_wan_changes_type_while_running(lab: &mut Lab) -> anyhow::Result<()> {
    use openfeo_harness::daemons::{Auth, PppoeServerConfig};
    daemons::require_access_concentrator()?;
    lab.start_pppoe_server(&PppoeServerConfig::isp("wan0", Auth::Chap))?;
    let (api, token, _) = boot_claimed(lab)?;
    let mut ws = api.ws_with(&token)?;
    let view = ws.config()?;
    let dhcp = view.config.context("no config")?;
    let mut pppoe = dhcp.clone();
    pppoe.wans.first_mut().context("no WAN")?.kind = Some(wan::Kind::Pppoe(PppoeWan {
        username: daemons::PPP_USERNAME.to_owned(),
        password: daemons::PPP_PASSWORD.to_owned(),
        ..Default::default()
    }));
    let mut cur = Cursor::default();
    let tag = applied(&mut ws, &pppoe, &view.tag, true, 0)?;
    let console = lab.console()?;
    console.wait_for(
        &mut cur,
        &re(r"openfeo: config: effect wan0 reconnects"),
        SOON,
    )?;
    console.wait_for(&mut cur, &re(WAN0_DHCP_STOPPED), SOON)?;
    kea(lab)?
        .log
        .wait_for(&mut Cursor::default(), &re("DHCP4_RELEASE "), SOON)
        .context("Kea did not log the release")?;
    console.wait_for(&mut cur, &re(PPPOE_UP), Duration::from_secs(30))?;
    let state = state_when(&api, &token, "a PPPoE WAN that is up", |state| {
        state.wans.first().is_some_and(|wan| {
            wan.kind() == WanKind::Pppoe && wan.phase() == WanPhase::Up && !wan.ipv4.is_empty()
        })
    })?;
    ensure!(
        !state
            .addresses
            .iter()
            .any(|address| address.origin() == AddressOrigin::Dhcp),
        "an address of the lease is still held: {:?}",
        state.addresses
    );
    ensure!(wan0_of(&state)?.interface == "ppp-wan0", "{:?}", state.wans);
    // And back. The two families work side by side: the DHCP client may have its lease
    // before the session has finished ending, so each line is looked for from here.
    let from_here = cur;
    applied(&mut ws, &dhcp, &tag, true, 0)?;
    console.wait_for(&mut { from_here }, &re(PPPOE_STOPPED), SOON)?;
    pppd_log_shows(lab, "LCP terminated by peer")?;
    console.wait_for(&mut { from_here }, &re(BOUND), Duration::from_secs(30))?;
    let state = state_when(&api, &token, "a DHCP WAN that is up", |state| {
        state.wans.first().is_some_and(|wan| {
            wan.kind() == WanKind::Dhcp && wan.phase() == WanPhase::Up && !wan.ipv4.is_empty()
        })
    })?;
    ensure!(
        !state.addresses.iter().any(
            |address| address.origin() == AddressOrigin::Ppp || address.interface == "ppp-wan0"
        ),
        "something of the session is still held: {:?}",
        state.addresses
    );
    ensure!(wan0_of(&state)?.interface == "p0", "{:?}", state.wans);
    // The lease was given back when the WAN became PPPoE: the client that came after began
    // with a DISCOVER, not by asking for a lease it no longer holds.
    ensure!(
        console.count(&re(INIT_REBOOT)) == 0,
        "a DHCP client started from a lease its predecessor had given back"
    );
    ensure!(
        console.count(&re(daemons::PPP_PASSWORD)) == 0,
        "the PPPoE password is on the console"
    );
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// A WAN whose ISP wants a tag: untagged it finds no server; with `vlan = 101` it leases on
/// `p0.101`; with the tag taken away again the sub-interface goes and the WAN is down.
fn a_vlan_tag_moves_the_wan(lab: &mut Lab) -> anyhow::Result<()> {
    openfeo_harness::vlanprobe::require_vlan_links()?;
    let tagged = lab.isp0_tagged(101)?;
    lab.start_kea_on(&tagged)?;
    boot_config(lab, VM_DHCP)?;
    let api = api(lab)?;
    let token = api.claim(PASSWORD)?;
    let console = lab.console()?;
    console.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: wan wan0 dhcp discover"),
        Duration::from_secs(30),
    )?;
    let mut ws = api.ws_with(&token)?;
    let view = ws.config()?;
    let untagged = view.config.context("no config")?;
    let mut with_tag = untagged.clone();
    with_tag.wans.first_mut().context("no WAN")?.vlan = 101;
    ensure!(
        console.count(&re(BOUND)) == 0,
        "an untagged WAN leased from a server that only hears tag 101"
    );
    let mut cur = Cursor::default();
    let tag = applied(&mut ws, &with_tag, &view.tag, true, 0)?;
    console.wait_for(
        &mut cur,
        &re(r"openfeo: config: effect wan0 reconnects"),
        SOON,
    )?;
    console.wait_for(&mut cur, &re(BOUND), Duration::from_secs(30))?;
    let state = state_when(&api, &token, "the WAN up on p0.101", |state| {
        state
            .wans
            .first()
            .is_some_and(|wan| wan.phase() == WanPhase::Up && wan.interface == "p0.101")
    })?;
    ensure!(wan0_of(&state)?.vlan == 101, "{:?}", state.wans);
    // The tag taken away: the client stops, the sub-interface goes, nobody answers. (The
    // lease is not always given back: the sub-interface can go before the release is out.)
    applied(&mut ws, &untagged, &tag, true, 0)?;
    console.wait_for(&mut cur, &re(WAN0_DHCP_STOPPED), SOON)?;
    let state = state_when(&api, &token, "the WAN down on p0", |state| {
        state.wans.first().is_some_and(|wan| {
            wan.phase() != WanPhase::Up && wan.interface == "p0" && wan.ipv4.is_empty()
        }) && !state
            .addresses
            .iter()
            .any(|address| address.interface == "p0.101")
    })?;
    ensure!(
        !serde_json::to_string(&state)?.contains("p0.101"),
        "the state still names p0.101: {state:?}"
    );
    // The client on the untagged port starts from nothing: the lease it would otherwise ask
    // for again was given on another network.
    console.wait_for(&mut cur, &re(r"openfeo: wan wan0 dhcp discover"), SOON)?;
    ensure!(
        console.count(&re(INIT_REBOOT)) == 0,
        "a DHCP client started from the lease of the network it left"
    );
    no_task_failed(lab)
}

/// With `two` running (`lan0` and `lan1`): asked from `lan1`, a change that moves `lan0`
/// moves neither the caller's connection nor the caller's LAN; asked from `lan0` (`ws`) it
/// moves both.
fn a_change_moves_only_those_on_the_lan_it_moves(
    lan1: &openfeo_harness::netns::NetNs,
    ws: &mut Ws,
    token: &str,
    two: &Config,
) -> anyhow::Result<()> {
    let elsewhere = moved_to(two, "192.168.5.");
    let from_lan1 = Api::on(lan1, "192.168.2.1:443".parse::<SocketAddr>()?, HOST);
    let caller = from_lan1
        .ws_with(token)?
        .validate(&elsewhere)?
        .caller
        .context("no caller")?;
    ensure!(
        !caller.connection_drops
            && !caller.lan_changes
            && caller.lan == "lan1"
            && caller.router_after == "192.168.2.1",
        "asked from lan1: {caller:?}"
    );
    let caller = ws.validate(&elsewhere)?.caller.context("no caller")?;
    ensure!(
        caller.connection_drops
            && caller.lan_changes
            && caller.lan == "lan0"
            && caller.router_after == "192.168.5.1",
        "asked from lan0: {caller:?}"
    );
    Ok(())
}

/// A second LAN added while the router runs serves its clients at once, DHCP and the
/// router's own name; taken away again, its bridge and its server go.
fn a_lan_is_added_and_removed_while_running(lab: &mut Lab) -> anyhow::Result<()> {
    lab.add_lan1()?;
    let (api, token, _) = boot_claimed(lab)?;
    let mut ws = api.ws_with(&token)?;
    let view = ws.config()?;
    let one = view.config.context("no config")?;
    let mut two = one.clone();
    two.lans.push(Lan {
        name: "lan1".to_owned(),
        ports: vec!["p3".to_owned()],
        ipv4: "192.168.2.1/24".to_owned(),
        dhcp: Some(LanDhcp {
            range: vec!["192.168.2.100".to_owned(), "192.168.2.200".to_owned()],
            ..Default::default()
        }),
        ..Default::default()
    });
    let mut cur = Cursor::default();
    let tag = applied(&mut ws, &two, &view.tag, true, 0)?;
    let console = lab.console()?;
    console.wait_for(
        &mut cur,
        &re(r"openfeo: config: effect lan1 is added"),
        SOON,
    )?;
    let lan1 = lab.lan1.as_ref().context("the lab has no lan1")?;
    lan1.ip(&["link", "set", "lan1", "up"])?;
    let events = lanclient::udhcpc(lan1, "lan1", &lab.run_dir, &[], UDHCPC_TIMEOUT)?;
    let ip = udhcpc_env(&events, "ip")?;
    ensure!(
        re(r"^192\.168\.2\.(?:1\d\d|200)$").is_match(ip),
        "leased {ip}, not in lan1's pool"
    );
    ensure!(
        udhcpc_env(&events, "router")? == "192.168.2.1",
        "{events:?}"
    );
    let answer = lanclient::dig(lan1, "192.168.2.1".parse()?, HOST, "A", &[], SOON)?;
    ensure!(
        answer.status == "NOERROR"
            && answer
                .answers
                .iter()
                .any(|(_, _, kind, data)| kind == "A" && data == "192.168.2.1"),
        "the router's name on lan1: {answer:?}"
    );
    let state = state_json(&api, &token)?;
    ensure!(
        state
            .lans
            .iter()
            .any(|lan| lan.name == "lan1" && lan.interface == "br-lan1" && lan.dhcp),
        "{:?}",
        state.lans
    );
    // The first LAN's server was not touched by a neighbour arriving.
    ensure!(
        console.count(&re(LAN0_DHCP_STOPPED)) == 0,
        "adding lan1 restarted lan0's DHCP server"
    );
    a_change_moves_only_those_on_the_lan_it_moves(lan1, &mut ws, &token, &two)?;
    // And away again.
    applied(&mut ws, &one, &tag, true, 0)?;
    console.wait_for(
        &mut cur,
        &re(r"openfeo: config: effect lan1 is removed"),
        SOON,
    )?;
    console.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: lan lan1 dhcp stopped"),
        SOON,
    )?;
    let state = state_when(&api, &token, "no lan1", |state| {
        !state.lans.iter().any(|lan| lan.name == "lan1")
            && !state
                .addresses
                .iter()
                .any(|address| address.interface == "br-lan1")
    })?;
    ensure!(
        !serde_json::to_string(&state)?.contains("br-lan1"),
        "the state still names br-lan1: {state:?}"
    );
    ensure!(
        console.count(&re(LAN0_DHCP_STOPPED)) == 0,
        "removing lan1 restarted lan0's DHCP server"
    );
    no_task_failed(lab)
}

/// A lease given before a change is there again when the change is taken back: while the
/// change stands a client is given the new subnet for no longer than the window, and after
/// the revert the first client has the address it had.
fn leases_survive_a_change_that_is_taken_back(lab: &mut Lab) -> anyhow::Result<()> {
    const WINDOW: u32 = 30;
    let (api, token, _) = boot_claimed(lab)?;
    let first = lanclient::udhcpc(&lab.lan0, "lan0", &lab.run_dir, &[], UDHCPC_TIMEOUT)?;
    let ip = udhcpc_env(&first, "ip")?.to_owned();
    ensure!(
        re(r"^192\.168\.1\.(?:1\d\d|200)$").is_match(&ip),
        "leased {ip}, not in the pool"
    );
    let mut ws = api.ws_with(&token)?;
    let view = ws.config()?;
    let config = view.config.context("no config")?;
    let mut cur = Cursor::default();
    applied_moving(lab, &mut ws, &moved(&config), &view.tag, WINDOW, &mut cur)?;
    let console = lab.console()?;
    let since_applied = cur;
    console.wait_for(&mut cur, &re(LAN0_DHCP_STOPPED), SOON)?;
    // Another client while the change stands: the new subnet, for no longer than the window.
    let second = lanclient::udhcpc(
        &lab.lan0,
        "lan0",
        &lab.run_dir,
        &["-x", "0x3d:01020000000042"],
        UDHCPC_TIMEOUT,
    )?;
    let there = udhcpc_env(&second, "ip")?;
    ensure!(
        there.starts_with("192.168.2."),
        "leased {there} from a LAN at 192.168.2.1/24"
    );
    let lease: u32 = udhcpc_env(&second, "lease")?.parse()?;
    ensure!(
        (1..=WINDOW).contains(&lease),
        "a lease of {lease} s under a change that may be gone in {WINDOW} s"
    );
    // Nobody confirms: the server comes back on the old subnet with what it had given.
    console.wait_for(
        &mut cur,
        &re(&format!(
            r"openfeo: config: reverted \(not confirmed in {WINDOW} s\)"
        )),
        Duration::from_secs(u64::from(WINDOW) + 10),
    )?;
    let restored = console.wait_for(
        &mut { since_applied },
        &re(r"openfeo: lan lan0 dhcp restored (\d+) leases"),
        SOON,
    )?;
    let count: u32 = restored
        .groups
        .first()
        .cloned()
        .flatten()
        .context("no count in the restored line")?
        .parse()?;
    ensure!(count >= 1, "{:?}", restored.line);
    let again = lanclient::udhcpc(
        &lab.lan0,
        "lan0",
        &lab.run_dir,
        &["-r", &ip],
        UDHCPC_TIMEOUT,
    )?;
    ensure!(
        udhcpc_env(&again, "ip")? == ip,
        "after the revert the first client was given {:?}, not {ip}",
        udhcpc_env(&again, "ip")
    );
    no_task_failed(lab)
}

/// A router whose clock SNTP sets a year forward after a client took its lease, as a box with
/// no clock of its own does at every boot: a change of config that restarts the LAN's DHCP
/// server still finds the lease. The file carries wall-clock times, and the server writes it
/// as it stops, on the clock of that moment.
fn leases_survive_a_restart_after_the_clock_stepped(lab: &mut Lab) -> anyhow::Result<()> {
    const YEAR: i64 = 31_536_000;
    let (api, _, _) = boot_claimed(lab)?;
    let first = lanclient::udhcpc(&lab.lan0, "lan0", &lab.run_dir, &[], UDHCPC_TIMEOUT)?;
    let ip = udhcpc_env(&first, "ip")?.to_owned();
    // The first write of the database follows the lease at once; give the disk a moment.
    std::thread::sleep(Duration::from_secs(2));
    // The ISP's time server comes to life a year ahead; the router steps at its next poll.
    lab.start_sntp(YEAR)?;
    let console = lab.console()?;
    console.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: time step \+3153\d{4}\.\d{3}s from 203\.0\.113\.1"),
        Duration::from_secs(90),
    )?;
    // A session need not outlive a year.
    let token = api.login(PASSWORD)?;
    let mut ws = api.ws_with(&token)?;
    // The lease table follows the clock (M4 part 3a): the device is still listed, running
    // and joined a moment ago, by the table's own clock. Stamped once on the old clock, its
    // lease would have run out a year ago and the table would be empty until the next lease.
    let deadline = Instant::now() + SOON;
    let table = loop {
        let table = ws.leases()?;
        if !table.leases.is_empty() {
            break table;
        }
        ensure!(
            Instant::now() < deadline,
            "after the clock stepped the lease is not in the table: {table:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    let host_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    ensure!(
        table.time_unix.abs_diff(host_now + YEAR.unsigned_abs()) <= 120,
        "the table's clock is {}, not a year on from {host_now}",
        table.time_unix
    );
    let listed = &table.leases[0];
    ensure!(
        listed.address == ip
            && listed.expires_unix > table.time_unix
            && listed.joined_unix <= table.time_unix
            && table.time_unix - listed.joined_unix <= 180,
        "on the new clock the lease should be running and a few minutes old: {listed:?} at {}",
        table.time_unix
    );
    let view = ws.config()?;
    let config = view.config.context("no config")?;
    let mut cur = Cursor::default();
    applied(&mut ws, &with_reservation(&config), &view.tag, true, 0)?;
    console.wait_for(&mut cur, &re(APPLIED_IMMEDIATELY), SOON)?;
    console.wait_for(&mut cur, &re(LAN0_DHCP_STOPPED), SOON)?;
    console
        .wait_for(
            &mut cur,
            &re(r"openfeo: lan lan0 dhcp restored 1 leases"),
            SOON,
        )
        .context("the restarted server did not restore the lease")?;
    ensure!(
        console.count(&re(r"openfeo: lan lan0 dhcp ignoring lease")) == 0,
        "the restarted server read a lease as expired"
    );
    let again = lanclient::udhcpc(
        &lab.lan0,
        "lan0",
        &lab.run_dir,
        &["-r", &ip],
        UDHCPC_TIMEOUT,
    )?;
    ensure!(
        udhcpc_env(&again, "ip")? == ip,
        "after the restart the client was given {:?}, not {ip}",
        udhcpc_env(&again, "ip")
    );
    no_task_failed(lab)
}

/// SPEC §7.6 and §8.3 (M4 part 3a): a device that takes a lease is in the lease table, pushed
/// to a subscriber and answered to a call, with the name it gave and when it joined. Asking
/// again for the address it holds moves the lease's end and not its joined time; and the
/// joined time outlives a restart of the LAN's server, which reads it back from the lease
/// file.
fn a_lease_is_listed_and_keeps_its_joined_time(lab: &mut Lab) -> anyhow::Result<()> {
    const NAMED: &[&str] = &["-x", "hostname:plug-kitchen"];
    let (api, token, _) = boot_claimed(lab)?;
    let mut ws = api.ws_with(&token)?;
    ws.subscribe("leases", 0)?;
    let empty = ws.leases_where(SOON, |_| true)?;
    ensure!(
        empty.leases.is_empty() && !empty.truncated,
        "a table before anyone took a lease: {empty:?}"
    );
    let host_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    ensure!(
        empty.time_unix.abs_diff(host_now) <= 30,
        "the table's clock is {}, and the VM's clock chip follows this host's {host_now}",
        empty.time_unix
    );
    let first = lanclient::udhcpc(&lab.lan0, "lan0", &lab.run_dir, NAMED, UDHCPC_TIMEOUT)?;
    let ip = udhcpc_env(&first, "ip")?.to_owned();
    let table = ws.leases_where(SOON, |table| !table.leases.is_empty())?;
    ensure!(table.leases.len() == 1, "one client, one lease: {table:?}");
    let lease = table.leases[0].clone();
    ensure!(
        lease.lan == "lan0" && lease.address == ip && lease.hostname == "plug-kitchen",
        "the lease udhcpc was given, with its name: {lease:?}"
    );
    ensure!(
        re(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$").is_match(&lease.mac),
        "a hardware address: {lease:?}"
    );
    ensure!(
        lease.joined_unix.abs_diff(table.time_unix) <= 5 && lease.expires_unix > table.time_unix,
        "joined just now and still running, by the table's own clock: {table:?}"
    );
    let asked = ws.leases()?;
    ensure!(
        asked.leases == table.leases,
        "the call and the push disagree: {asked:?}"
    );
    // The same client asks afresh for the address it holds, as a device plugged in again
    // does: the lease's end moves on, and when it joined does not.
    std::thread::sleep(Duration::from_secs(2));
    let again = lanclient::udhcpc(
        &lab.lan0,
        "lan0",
        &lab.run_dir,
        &["-r", &ip, "-x", "hostname:plug-kitchen"],
        UDHCPC_TIMEOUT,
    )?;
    ensure!(
        udhcpc_env(&again, "ip")? == ip,
        "another address: {again:?}"
    );
    let renewed = ws.leases_where(SOON, |table| {
        table
            .leases
            .first()
            .is_some_and(|now| now.expires_unix > lease.expires_unix)
    })?;
    ensure!(
        renewed.leases[0].joined_unix == lease.joined_unix,
        "asking again moved the joined time from {} to {}",
        lease.joined_unix,
        renewed.leases[0].joined_unix
    );
    // A reservation for some other device restarts the LAN's server, which starts from the
    // lease file: the joined time is in it.
    let view = ws.config()?;
    let config = view.config.context("no config")?;
    applied(&mut ws, &with_reservation(&config), &view.tag, true, 0)?;
    lab.console()?.wait_for(
        &mut Cursor::default(),
        &re(r"openfeo: lan lan0 dhcp restored 1 leases"),
        SOON,
    )?;
    let deadline = Instant::now() + SOON;
    let restored = loop {
        let table = ws.leases()?;
        if let Some(found) = table.leases.first() {
            break found.clone();
        }
        ensure!(Instant::now() < deadline, "no lease after the restart");
        std::thread::sleep(Duration::from_millis(200));
    };
    ensure!(
        restored.address == ip && restored.joined_unix == lease.joined_unix,
        "after the server restarted: {restored:?}, joined {} before",
        lease.joined_unix
    );
    no_task_failed(lab)
}

/// SPEC §10 (M4 part 3a): the router reads its counters every second whether or not anyone
/// is subscribed, and keeps the last hour of each link's bytes. Traffic that passed while no
/// socket was open is in the history asked for afterwards, a sample a second; a link the
/// router has none of is left out; and a request that names no link is refused.
fn an_hour_of_counters_is_kept_with_nobody_watching(lab: &mut Lab) -> anyhow::Result<()> {
    let (api, token, _) = boot_claimed(lab)?;
    let _server = isp_http_target(lab)?;
    // No socket is open and nothing is subscribed while the LAN fetches from the ISP.
    for _ in 0..5 {
        let body = lanclient::http_get(
            &lab.lan0,
            "203.0.113.1:8080".parse()?,
            "/",
            Duration::from_secs(5),
        )?;
        ensure!(body == ISP_HTTP_BODY, "unexpected body {body:?}");
        std::thread::sleep(Duration::from_secs(1));
    }
    let mut ws = api.ws_with(&token)?;
    let links = ws
        .history(&["p0", "nope"])?
        .map_err(|error| anyhow::anyhow!("the history was refused: {error:?}"))?;
    ensure!(
        links.len() == 1 && links[0].name == "p0",
        "only the link the router has: {:?}",
        links.iter().map(|link| &link.name).collect::<Vec<_>>()
    );
    let p0 = &links[0];
    ensure!(
        p0.monotonic_ms.len() >= 5
            && p0.rx_bytes.len() == p0.monotonic_ms.len()
            && p0.tx_bytes.len() == p0.monotonic_ms.len(),
        "{} samples of p0, with {} and {} byte counts",
        p0.monotonic_ms.len(),
        p0.rx_bytes.len(),
        p0.tx_bytes.len()
    );
    for pair in p0.monotonic_ms.windows(2) {
        let apart = pair[1].saturating_sub(pair[0]);
        ensure!(
            (800..=2_500).contains(&apart),
            "samples {apart} ms apart: {:?}",
            p0.monotonic_ms
        );
    }
    ensure!(
        p0.rx_bytes.is_sorted() && p0.tx_bytes.is_sorted(),
        "a counter fell: {p0:?}"
    );
    // The five fetches lie within the last eight samples or so, read while nobody watched.
    let recent = &p0.rx_bytes[p0.rx_bytes.len().saturating_sub(10)..];
    let grew = recent[recent.len() - 1] - recent[0];
    ensure!(
        grew >= 5 * ISP_HTTP_BODY.len() as u64,
        "five bodies were fetched and p0 received {grew} bytes in that time: {recent:?}"
    );
    refused(ws.history(&[])?, ErrorCode::InvalidArgument)?;
    no_task_failed(lab)
}

/// Status and leases in a real browser (SPEC §7.6, §8.4, §10, M4 part 3a;
/// `web/panel/e2e/leases.spec.ts`): the router runs for a while before the browser is started,
/// and the dashboard's chart is drawn back into that time; a device that joins (the lab's
/// `join` verb) appears in Newest leases without a reload; on the Leases page it is reserved,
/// the change applied and confirmed; and the chart marks where the WAN came back. The config
/// the router ends up with has the reservation. Skipped as the other browser scenarios are.
fn the_panel_shows_the_hour_and_the_leases_in_a_browser(lab: &mut Lab) -> anyhow::Result<()> {
    const WINDOW: u32 = 40;
    web::ready()?;
    boot(lab, &format!("openfeo.confirm_secs={WINDOW}"))?;
    let shots = std::env::var_os("OPENFEO_SHOTS")
        .map_or_else(|| lab.run_dir.join("panel-shots"), std::path::PathBuf::from);
    web::settle(&lab.lan0, "lan0")?;
    // Nobody looks for a while. What the chart then draws of this time is what the router
    // kept of it, read with no subscriber.
    std::thread::sleep(Duration::from_secs(20));
    let ctl = web::LabCtl::new(&lab.run_dir)?;
    let mut qmp = lab.qmp()?;
    let mut playwright = web::tool(&lab.lan0, "playwright")?;
    playwright
        .args([
            "test",
            "--config",
            "panel/playwright.config.ts",
            "leases.spec",
        ])
        .env("OPENFEO_PANEL_URL", format!("https://{HOST}"))
        .env("OPENFEO_PANEL_RESOLVE", format!("{HOST} 192.168.1.1"))
        .env("OPENFEO_E2E_OUT", lab.run_dir.join("e2e-leases"))
        .env("OPENFEO_SHOTS", &shots)
        .env("OPENFEO_PASSWORD", PASSWORD)
        .env("OPENFEO_LAB_CTL", ctl.dir());
    ctl.serve_while(
        playwright,
        &lab.run_dir.join("playwright-leases.log"),
        Duration::from_secs(360),
        |verb| lab_verb(lab, &mut qmp, verb),
    )?;
    let confirmed = lab.console()?.count(&re(r"openfeo: config: confirmed"));
    ensure!(
        confirmed == 1,
        "the change was confirmed {confirmed} times on the console, not once"
    );
    no_task_failed(lab)?;
    password_never_logged(lab)?;
    // What the router ended up with: the device that joined, reserved at the address it took.
    let api = api(lab)?;
    let token = api.login(PASSWORD)?;
    let mut ws = api.ws_with(&token)?;
    let config = ws.config()?.config.context("no config")?;
    let reserved: Vec<(&str, &str)> = config
        .lans
        .first()
        .and_then(|lan| lan.dhcp.as_ref())
        .into_iter()
        .flat_map(|dhcp| &dhcp.r#static)
        .map(|lease| (lease.hostname.as_str(), lease.ip.as_str()))
        .collect();
    let table = ws.leases()?;
    let lease = table
        .leases
        .iter()
        .find(|lease| lease.hostname == "plug-kitchen")
        .with_context(|| format!("no lease named plug-kitchen in {table:?}"))?;
    ensure!(
        reserved.contains(&("plug-kitchen", lease.address.as_str())),
        "the reservations are {reserved:?}, and the lease is {lease:?}"
    );
    Ok(())
}

/// The resolvers the state names, in order, each with the WAN it came from.
fn resolvers_of(state: &openfeo_config::state::State) -> Vec<(String, String)> {
    state
        .dns
        .iter()
        .flat_map(|dns| &dns.resolvers)
        .map(|resolver| (resolver.address.clone(), resolver.wan.clone()))
        .collect()
}

/// SPEC §8.3 (M4 part 3b): the state says which resolvers the forwarder is asking, in the
/// order it asks, and where each came from: the WAN's lease, the ones the owner typed, and
/// the switch that leaves the WAN's out.
fn the_state_says_which_resolvers_are_in_use(lab: &mut Lab) -> anyhow::Result<()> {
    let (api, token, _) = boot_claimed(lab)?;
    let mut ws = api.ws_with(&token)?;
    ws.subscribe("state", 0)?;
    let learned = ("203.0.113.1".to_owned(), "wan0".to_owned());
    let typed = ("198.51.100.53".to_owned(), String::new());
    // The lab's Kea gives one resolver with the lease.
    ws.state_where(SOON, |state| resolvers_of(state) == [learned.clone()])
        .context("the lease's resolver is not in the state")?;
    let view = ws.config()?;
    let mut config = view.config.context("no config")?;
    let mut dns = config.dns.take().unwrap_or_default();
    dns.upstreams = vec![typed.0.clone()];
    config.dns = Some(dns);
    let tag = applied(&mut ws, &config, &view.tag, true, 0)?;
    ws.state_where(SOON, |state| {
        resolvers_of(state) == [typed.clone(), learned.clone()]
    })
    .context("a typed resolver is not first, with no WAN to its name")?;
    if let Some(dns) = config.dns.as_mut() {
        dns.use_wan_dns = Some(false);
    }
    applied(&mut ws, &config, &tag, true, 0)?;
    ws.state_where(SOON, |state| resolvers_of(state) == [typed.clone()])
        .context("with the switch off the WAN's resolver is still in use")?;
    no_task_failed(lab)
}

/// The IPv4 default routes of the main table that forward: what a WAN that is up carries.
fn defaults4(routes: &[Route]) -> Vec<&Route> {
    routes
        .iter()
        .filter(|route| {
            !route.v6
                && route.table == "main"
                && route.destination.is_empty()
                && route.kind() == RouteKind::Unicast
        })
        .collect()
}

/// SPEC §8.3 (M4 part 3c): `DumpRoutes` answers what the kernel holds, on the socket and over
/// gRPC, for a session: the default route by the WAN, the LAN's subnet on its bridge, and the
/// kernel's own entry for the router's address in the local table. With the WAN's carrier
/// taken, the dump and the state agree on whether the WAN still carries a default route.
fn the_routes_dump_has_the_default_route_and_each_lans_subnet(lab: &mut Lab) -> anyhow::Result<()> {
    let (api, token, _) = boot_claimed(lab)?;
    let mut ws = api.ws_with(&token)?;
    let mut states = api.ws_with(&token)?;
    states.subscribe("state", 0)?;
    let up = states.state_where(SOON, |state| {
        state.wans[0].phase() == WanPhase::Up && state.wans[0].default4
    })?;
    let wan = up.wans[0].clone();
    let routes = ws.routes()?;
    let found = defaults4(&routes);
    ensure!(
        found.len() == 1
            && found[0].gateway == wan.gateway4
            && !wan.gateway4.is_empty()
            && found[0].interface == wan.interface
            && found[0].protocol == "openfeo",
        "the IPv4 default route of main is not wan0's ({} via {}): {found:?}, of {routes:?}",
        wan.interface,
        wan.gateway4
    );
    ensure!(
        routes.iter().any(|route| !route.v6
            && route.table == "main"
            && route.destination == "192.168.1.0/24"
            && route.gateway.is_empty()
            && route.interface == "br-lan0"
            && route.protocol == "kernel"
            && route.kind() == RouteKind::Unicast),
        "lan0's subnet is not on its bridge: {routes:?}"
    );
    ensure!(
        routes.iter().any(|route| route.table == "local"
            && route.destination == "192.168.1.1/32"
            && route.interface == "br-lan0"
            && route.kind() == RouteKind::Local),
        "the router's own address is not in the local table as the kernel's entry: {routes:?}"
    );
    ensure!(
        routes
            .iter()
            .all(|route| route.kind() != RouteKind::Unspecified),
        "a route of no kind: {routes:?}"
    );
    // The same over gRPC, and not for a stranger.
    let over_grpc = api
        .grpc_dump_routes(Some(&token))?
        .map_err(|status| anyhow::anyhow!("DumpRoutes over gRPC: {status}"))?;
    let main4 = |routes: &[Route]| -> Vec<Route> {
        routes
            .iter()
            .filter(|route| !route.v6 && route.table == "main")
            .cloned()
            .collect()
    };
    ensure!(
        main4(&over_grpc) == main4(&routes),
        "gRPC answers other routes: {over_grpc:?}"
    );
    match api.grpc_dump_routes(None)? {
        Err(refusal) if refusal.code() == tonic::Code::Unauthenticated => {}
        other => anyhow::bail!("DumpRoutes without a session: {other:?}"),
    }
    // The ISP goes. Whatever the router makes of its default route, the dump says what the
    // state says.
    let agree = |ws: &mut Ws, phase: WanPhase| -> anyhow::Result<bool> {
        let deadline = Instant::now() + SOON;
        loop {
            let state = ws.request_state()?;
            let routes = ws.routes()?;
            let carried = defaults4(&routes)
                .iter()
                .any(|route| route.interface == wan.interface);
            if state.wans[0].phase() == phase && carried == state.wans[0].default4 {
                return Ok(carried);
            }
            ensure!(
                Instant::now() < deadline,
                "wan0 is {:?} and the state says default4 = {}, while the dump {} a default \
                 route through {}",
                state.wans[0].phase(),
                state.wans[0].default4,
                if carried { "has" } else { "has not" },
                wan.interface
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    let mut qmp = lab.qmp()?;
    qmp.set_link("p0", false)?;
    states.state_where(SOON, |state| state.wans[0].phase() == WanPhase::Down)?;
    agree(&mut ws, WanPhase::Down)?;
    qmp.set_link("p0", true)?;
    states.state_where(Duration::from_secs(60), |state| {
        state.wans[0].phase() == WanPhase::Up && state.wans[0].default4
    })?;
    ensure!(
        agree(&mut ws, WanPhase::Up)?,
        "wan0 is up again and the dump has no default route through it"
    );
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// SPEC §8.3 (M4 part 3c): `Logs` reads the log back by level and by text and reaches back
/// page by page without a gap or a repeat; a subscriber to `logs` is sent the line the router
/// writes when the ISP is cut, and the call then finds that same line.
fn the_log_is_read_by_level_and_text_and_followed(lab: &mut Lab) -> anyhow::Result<()> {
    let (api, token, _) = boot_claimed(lab)?;
    api.login(PASSWORD)?;
    let mut ws = api.ws_with(&token)?;
    let asked = |ws: &mut Ws, ask: LogsRequest| -> anyhow::Result<LogsResponse> {
        ws.logs(ask)?
            .map_err(|error| anyhow::anyhow!("Logs was refused: {error:?}"))
    };
    let logins = asked(
        &mut ws,
        LogsRequest {
            level: LogLevel::Info.into(),
            contains: "ADMIN: LOGIN FROM".to_owned(),
            ..LogsRequest::default()
        },
    )?;
    ensure!(
        !logins.lines.is_empty()
            && logins.lines.iter().all(|line| {
                line.text.contains("admin: login from 192.168.1.") && line.level() == LogLevel::Info
            }),
        "the login's own line, found by a text in another case: {logins:?}"
    );
    ensure!(
        logins.time_unix_ms > 0
            && logins
                .lines
                .iter()
                .all(|line| line.uptime_ms > 0 && line.uptime_ms <= logins.uptime_ms),
        "the clocks of the answer and of its lines: {logins:?}"
    );
    let errors = asked(
        &mut ws,
        LogsRequest {
            level: LogLevel::Error.into(),
            ..LogsRequest::default()
        },
    )?;
    ensure!(
        errors
            .lines
            .iter()
            .all(|line| line.level() == LogLevel::Error),
        "asked for errors: {errors:?}"
    );
    let upto = the_log_reads_back_the_same_by_pages(&mut ws)?;
    // Followed: the line the router writes when the ISP is cut is pushed, and is then in the
    // log under the same number.
    let mut feed = api.ws_with(&token)?;
    feed.subscribe("logs", 0)?;
    let mut qmp = lab.qmp()?;
    qmp.set_link("p0", false)?;
    let pushed = feed.log_line(SOON, &re(r"^link p0 down$"))?;
    ensure!(
        pushed.level() == LogLevel::Info && pushed.seq > upto,
        "the pushed line: {pushed:?}, after {upto}"
    );
    let cut = LogsRequest {
        contains: "link p0 down".to_owned(),
        ..LogsRequest::default()
    };
    let read_back = asked(&mut ws, cut.clone())?;
    ensure!(
        read_back.lines.contains(&pushed),
        "the line that was pushed is not the one read back: {pushed:?}, {read_back:?}"
    );
    let over_grpc = api
        .grpc_logs(Some(&token), cut.clone())?
        .map_err(|status| anyhow::anyhow!("Logs over gRPC: {status}"))?;
    ensure!(
        over_grpc.lines.contains(&pushed),
        "gRPC reads other lines: {over_grpc:?}"
    );
    match api.grpc_logs(None, cut)? {
        Err(status) if status.code() == tonic::Code::Unauthenticated => {}
        other => anyhow::bail!("Logs without a session: {other:?}"),
    }
    qmp.set_link("p0", true)?;
    feed.log_line(Duration::from_secs(60), &re(r"^link p0 up$"))?;
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// The whole log, five lines at a time and a thousand at a time: the same lines, their
/// numbers rising by one from 1, at DEBUG as well as INFO. The number of the newest line read.
fn the_log_reads_back_the_same_by_pages(ws: &mut Ws) -> anyhow::Result<u64> {
    let by_fives = ws.whole_log(5)?;
    let by_thousands = ws.whole_log(1000)?;
    let newest = |lines: &[LogLine]| lines.last().map_or(0, |line| line.seq);
    let upto = newest(&by_fives).min(newest(&by_thousands));
    let until = |lines: Vec<LogLine>| -> Vec<LogLine> {
        lines.into_iter().filter(|line| line.seq <= upto).collect()
    };
    let (by_fives, by_thousands) = (until(by_fives), until(by_thousands));
    ensure!(
        by_fives.len() > 20 && by_fives == by_thousands,
        "read back {} lines by fives and {} by thousands",
        by_fives.len(),
        by_thousands.len()
    );
    ensure!(
        by_fives
            .iter()
            .zip(1u64..)
            .all(|(line, number)| line.seq == number),
        "the numbers do not rise by one from 1: {:?}",
        by_fives.iter().map(|line| line.seq).collect::<Vec<_>>()
    );
    ensure!(
        by_fives.iter().any(|line| line.level() == LogLevel::Debug)
            && by_fives.iter().any(|line| line.level() == LogLevel::Info),
        "the log has no line at DEBUG, or none at INFO"
    );
    Ok(upto)
}

/// The design's anti-goal, a secret on a new road: after a first password, a wrong login, a
/// right one, a socket and a gRPC call, no line anywhere in the log, at any level, holds a
/// password or a token. The console shows INFO and up; the log sent to the panel is all of it.
fn no_line_in_the_log_holds_a_password_or_a_token(lab: &mut Lab) -> anyhow::Result<()> {
    const WRONG: &str = "lab-wrong-password";
    let (api, first, _) = boot_claimed(lab)?;
    ensure!(api.login(WRONG).is_err(), "a wrong password logged in");
    // The wait a wrong password earns.
    std::thread::sleep(Duration::from_secs(2));
    let second = api.login(PASSWORD)?;
    let mut ws = api.ws_with(&second)?;
    ws.subscribe("state", 0)?;
    ws.subscribe("logs", 0)?;
    api.grpc_state(&first)?;
    api.grpc_logs(Some(&first), LogsRequest::default())?
        .map_err(|status| anyhow::anyhow!("Logs over gRPC: {status}"))?;
    let lines = ws.whole_log(1000)?;
    for said in ["admin: login from", "admin: login refused from"] {
        ensure!(
            lines.iter().any(|line| line.text.contains(said)),
            "the log has no line saying {said:?}: it holds {} lines",
            lines.len()
        );
    }
    for (what, secret) in [
        ("the password", PASSWORD),
        ("the wrong password", WRONG),
        ("the first session's token", first.as_str()),
        ("the second session's token", second.as_str()),
    ] {
        let held: Vec<&LogLine> = lines
            .iter()
            .filter(|line| line.text.contains(secret))
            .collect();
        ensure!(
            held.is_empty(),
            "{what} is in the log: line {}",
            held[0].seq
        );
    }
    ensure!(
        lab.console()?.count(&re(WRONG)) == 0,
        "the wrong password is on the console"
    );
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// `@openfeo/client`'s calls for the routes and the log (SPEC §8.3, M4 part 3c), run by Node
/// inside the LAN namespace against the booted router (`web/client/itest/views.test.ts`): the
/// dump with the default route and the LAN, the log read back by level, by text and by page,
/// and a subscription to `logs` that is sent the line of a cut ISP, which the client's own
/// rule then matches as the router's does. Skipped as the other client scenarios are.
fn the_javascript_client_reads_the_routes_and_the_log_from_the_lan(
    lab: &mut Lab,
) -> anyhow::Result<()> {
    web::node_ready()?;
    boot(lab, "")?;
    let ctl = web::LabCtl::new(&lab.run_dir)?;
    let mut qmp = lab.qmp()?;
    let mut vitest = web::tool(&lab.lan0, "vitest")?;
    vitest
        .args([
            "run",
            "--config",
            "client/itest/vitest.config.ts",
            "views.test",
        ])
        .env("OPENFEO_ROUTER", "https://192.168.1.1")
        .env("OPENFEO_PASSWORD", PASSWORD)
        .env("OPENFEO_LAB_CTL", ctl.dir())
        .env("NODE_TLS_REJECT_UNAUTHORIZED", "0");
    ctl.serve_while(
        vitest,
        &lab.run_dir.join("client-views-itest.log"),
        Duration::from_secs(300),
        |verb| lab_verb(lab, &mut qmp, verb),
    )?;
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// The views in a real browser (SPEC §8.4, M4 part 3c; `web/panel/e2e/views.spec.ts`): Routes
/// shows the default route as the WAN's and the LAN's subnet on its bridge; Ports shows the
/// WAN's port up and a LAN port whose counter moves when the page fetches something; on Logs
/// the line of a cut ISP appears without a reload, Errors hides it, a text in another case
/// finds it, Pause holds what arrives while the ISP returns, and Download saves a file of
/// every level that has the line. Skipped as the other browser scenarios are.
fn the_panel_shows_the_routes_the_ports_and_the_log_in_a_browser(
    lab: &mut Lab,
) -> anyhow::Result<()> {
    web::ready()?;
    boot(lab, "")?;
    let shots = std::env::var_os("OPENFEO_SHOTS")
        .map_or_else(|| lab.run_dir.join("panel-shots"), std::path::PathBuf::from);
    web::settle(&lab.lan0, "lan0")?;
    let ctl = web::LabCtl::new(&lab.run_dir)?;
    let mut qmp = lab.qmp()?;
    let mut playwright = web::tool(&lab.lan0, "playwright")?;
    playwright
        .args([
            "test",
            "--config",
            "panel/playwright.config.ts",
            "views.spec",
        ])
        .env("OPENFEO_PANEL_URL", format!("https://{HOST}"))
        .env("OPENFEO_PANEL_RESOLVE", format!("{HOST} 192.168.1.1"))
        .env("OPENFEO_E2E_OUT", lab.run_dir.join("e2e-views"))
        .env("OPENFEO_SHOTS", &shots)
        .env("OPENFEO_PASSWORD", PASSWORD)
        .env("OPENFEO_LAB_CTL", ctl.dir());
    ctl.serve_while(
        playwright,
        &lab.run_dir.join("playwright-views.log"),
        Duration::from_secs(300),
        |verb| lab_verb(lab, &mut qmp, verb),
    )?;
    no_task_failed(lab)?;
    password_never_logged(lab)
}

/// The API logs who asked for a restart.
const RESTART_ASKED: &str = r"openfeo: system: restart asked from 192\.168\.1\.";
/// PID 1 was asked to restart by the router process: the goodbyes are over.
const REBOOT_REQUESTED: &str = r"openfeo-init: reboot requested by child";

/// Ask for a restart over the socket and take a refusal for a failure of the scenario.
fn restart_asked(ws: &mut Ws) -> anyhow::Result<()> {
    ws.reboot()?
        .map_err(|error| anyhow::anyhow!("the restart was refused: {error:?}"))
}

/// SPEC §6.3 (M4 part 3b): a restart asked over the API needs a session; it stops the LAN's
/// DHCPv4 server first, so that a lease changed a moment before is in the file, and leaves the
/// WAN's DHCPv4 client alone, so that the router comes back to the address it had. The router
/// comes back with a smaller uptime, the same config and nobody logged in.
fn a_restart_asked_over_the_api_stops_in_order_and_keeps_the_leases(
    lab: &mut Lab,
) -> anyhow::Result<()> {
    let (api, token, _) = boot_claimed(lab)?;
    let refused = api.grpc_reboot(None)?;
    ensure!(
        refused
            .as_ref()
            .is_err_and(|status| status.code() == tonic::Code::Unauthenticated),
        "a restart with no session: {refused:?}"
    );
    ensure!(
        lab.console()?.count(&re(RESTART_ASKED)) == 0,
        "a stranger's restart was taken"
    );
    // One device, joining twice under two names within a moment: the second is a change to its
    // lease that the server has not yet written to its file (it writes once in five seconds).
    join(lab, "early")?;
    join(lab, "late")?;
    let mut ws = api.ws_with(&token)?;
    let deadline = Instant::now() + SOON;
    let lease = loop {
        let table = ws.leases()?;
        if let Some(lease) = table.leases.iter().find(|lease| lease.hostname == "late") {
            break lease.clone();
        }
        ensure!(
            Instant::now() < deadline,
            "the lease is not there: {table:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    let before = ws.request_state()?;
    let uptime = before
        .system
        .as_ref()
        .map_or(0, |system| system.uptime_secs);
    let wan_address = before.wans.first().map(|wan| wan.ipv4.clone());
    let tag = ws.config()?.tag;
    let listening = lab.console()?.count(&re(LISTENING));

    let mut cur = Cursor::default();
    restart_asked(&mut ws)?;
    let console = lab.console()?;
    console.wait_for(&mut cur, &re(RESTART_ASKED), SOON)?;
    let asked = cur;
    console
        .wait_for(&mut cur, &re(LAN0_DHCP_STOPPED), SOON)
        .context("the LAN's DHCP server was not stopped before the restart")?;
    console
        .wait_for(&mut cur, &re(REBOOT_REQUESTED), SOON)
        .context("PID 1 was not asked to restart")?;
    wait_listening_again(lab, listening)?;
    let console = lab.console()?;
    ensure!(
        console.count_since(&asked, &re(WAN0_DHCP_STOPPED)) == 0,
        "the WAN's DHCP client was stopped for the restart: its lease is released"
    );
    console
        .wait_for(&mut cur, &re(INIT_REBOOT), SOON)
        .context("the router did not come back asking for the address it had")?;

    ensure!(
        api.get("/api/state", Some(&token))?.status == 401,
        "a session outlived the restart"
    );
    let token = api.login(PASSWORD)?;
    let mut ws = api.ws_with(&token)?;
    // The state as it stands, and then every change, until the WAN has its address again.
    ws.subscribe("state", 0)?;
    let after = ws
        .state_where(BOOT_TIMEOUT, |state| {
            state.wans.first().map(|wan| wan.ipv4.clone()) == wan_address
        })
        .context("the WAN did not come back to the address it had")?;
    let uptime_after = after
        .system
        .as_ref()
        .map_or(u64::MAX, |system| system.uptime_secs);
    ensure!(
        uptime_after < uptime,
        "the uptime did not start again: {uptime} s before, {uptime_after} s after"
    );
    ensure!(
        ws.config()?.tag == tag,
        "the config changed across the restart"
    );
    let table = ws.leases()?;
    let kept = table
        .leases
        .iter()
        .find(|kept| kept.mac == lease.mac)
        .with_context(|| format!("the lease did not survive the restart: {table:?}"))?;
    ensure!(
        (
            kept.hostname.as_str(),
            kept.address.as_str(),
            kept.joined_unix
        ) == ("late", lease.address.as_str(), lease.joined_unix),
        "the lease came back as {kept:?}, and was {lease:?}"
    );
    no_task_failed(lab)
}

/// SPEC §6.3, §7.2: before the router restarts, its PPPoE session is ended as the protocol
/// asks, so the access concentrator knows at once and does not hold the account until its own
/// echoes fail.
fn a_restart_ends_the_pppoe_session_first(lab: &mut Lab) -> anyhow::Result<()> {
    boot_pppoe(lab)?;
    let api = api(lab)?;
    let token = api.claim(PASSWORD)?;
    let mut ws = api.ws_with(&token)?;
    let listening = lab.console()?.count(&re(LISTENING));
    let mut cur = Cursor::default();
    lab.console()?.wait_for(&mut cur, &re(PPPOE_UP), SOON)?;
    restart_asked(&mut ws)?;
    let console = lab.console()?;
    console.wait_for(&mut cur, &re(RESTART_ASKED), SOON)?;
    console
        .wait_for(&mut cur, &re(PPPOE_STOPPED), SOON)
        .context("the PPPoE session was not ended before the restart")?;
    console
        .wait_for(&mut cur, &re(REBOOT_REQUESTED), SOON)
        .context("PID 1 was not asked to restart")?;
    // The concentrator's side: our Terminate-Request reached its pppd.
    pppd_log_shows(lab, "LCP terminated by peer")?;
    wait_listening_again(lab, listening)?;
    lab.console()?
        .wait_for(&mut cur, &re(PPPOE_UP), BOOT_TIMEOUT)
        .context("no session after the restart")?;
    no_task_failed(lab)
}

/// SPEC §6.3: the goodbyes get 3 s and the restart goes ahead without them. A concentrator
/// that answers nothing costs those seconds and nothing else.
fn a_restart_does_not_wait_for_a_concentrator_that_says_nothing(
    lab: &mut Lab,
) -> anyhow::Result<()> {
    boot_pppoe(lab)?;
    let api = api(lab)?;
    let token = api.claim(PASSWORD)?;
    let mut ws = api.ws_with(&token)?;
    let listening = lab.console()?.count(&re(LISTENING));
    // Killed, not stopped: nothing goes out, and the router's session still believes in it.
    ensure!(lab.kill_pppoe_server(), "no access concentrator to kill");
    let mut cur = Cursor::default();
    restart_asked(&mut ws)?;
    let answered = Instant::now();
    let console = lab.console()?;
    console.wait_for(&mut cur, &re(RESTART_ASKED), SOON)?;
    console
        .wait_for(
            &mut cur,
            &re(r"openfeo: task pppoe-wan0 did not stop in 3s; dropped"),
            SOON,
        )
        .context("the session was not given up on")?;
    console
        .wait_for(&mut cur, &re(REBOOT_REQUESTED), SOON)
        .context("PID 1 was not asked to restart")?;
    let took = answered.elapsed();
    ensure!(
        took <= Duration::from_secs(6),
        "the restart waited {took:?} for a concentrator that was not there"
    );
    wait_listening_again(lab, listening)
}

/// SPEC §5.5, §6.3: a restart does not confirm a change that is waiting. The router comes back
/// on the confirmed config, as after a power cut, and says the change was discarded.
fn a_restart_asked_while_a_change_is_pending_comes_back_on_the_confirmed_config(
    lab: &mut Lab,
) -> anyhow::Result<()> {
    let (api, token, _) = boot_claimed(lab)?;
    let mut ws = api.ws_with(&token)?;
    let view = ws.config()?;
    let config = view.config.context("no config")?;
    let ping = |config: &Config| {
        config
            .firewall
            .as_ref()
            .is_some_and(|firewall| firewall.wan_ping)
    };
    // A change that moves nothing, left unconfirmed.
    let mut changed = config.clone();
    changed
        .firewall
        .get_or_insert_with(Default::default)
        .wan_ping = !ping(&config);
    applied(&mut ws, &changed, &view.tag, false, 600)?;
    let listening = lab.console()?.count(&re(LISTENING));
    restart_asked(&mut ws)?;
    lab.console()?
        .wait_for(&mut Cursor::default(), &re(REBOOT_REQUESTED), SOON)
        .context("PID 1 was not asked to restart")?;
    wait_listening_again(lab, listening)?;
    lab.console()?
        .wait_for(&mut Cursor::default(), &re(DISCARDED), SOON)?;
    let token = api.login(PASSWORD)?;
    let mut ws = api.ws_with(&token)?;
    let after = ws.config()?;
    let running = after.config.context("no config")?;
    ensure!(
        after.tag == view.tag && ping(&running) == ping(&config),
        "the router came back on the change it was never told to keep"
    );
    ws.subscribe("events", 16)?;
    ws.event(SOON, "config.discarded")?;
    no_task_failed(lab)
}

/// What the browser changes the lab's password to.
const NEW_PASSWORD: &str = "lab-second-password";

/// The settings pages (SPEC §8.4, §12; M4 part 3b) in Playwright's Chromium, inside the LAN
/// namespace, against the booted router: a port forward is added on Firewall, applied and
/// confirmed; a LAN that a forward points into cannot be removed until the forward is; a
/// local name is added on DNS; the password is changed on System, the old one refused and
/// the new one taken; and the router is restarted from there, the page waiting and ending at
/// the login screen. Afterwards the router is asked what it ended up with: the forward and
/// the name are in its config, a LAN host can look the name up, the new password logs in,
/// and the console shows one restart that was asked for. Screenshots of the three pages and
/// the restart's dialog join the others. Skipped as the other browser scenarios are.
fn the_panel_changes_the_settings_and_restarts_the_router(lab: &mut Lab) -> anyhow::Result<()> {
    const WINDOW: u32 = 40;
    web::ready()?;
    boot(lab, &format!("openfeo.confirm_secs={WINDOW}"))?;
    let shots = std::env::var_os("OPENFEO_SHOTS")
        .map_or_else(|| lab.run_dir.join("panel-shots"), std::path::PathBuf::from);
    web::settle(&lab.lan0, "lan0")?;
    let ctl = web::LabCtl::new(&lab.run_dir)?;
    let mut qmp = lab.qmp()?;
    let mut playwright = web::tool(&lab.lan0, "playwright")?;
    playwright
        .args([
            "test",
            "--config",
            "panel/playwright.config.ts",
            "settings.spec",
        ])
        .env("OPENFEO_PANEL_URL", format!("https://{HOST}"))
        .env("OPENFEO_PANEL_RESOLVE", format!("{HOST} 192.168.1.1"))
        .env("OPENFEO_E2E_OUT", lab.run_dir.join("e2e-settings"))
        .env("OPENFEO_SHOTS", &shots)
        .env("OPENFEO_PASSWORD", PASSWORD)
        .env("OPENFEO_NEW_PASSWORD", NEW_PASSWORD)
        .env("OPENFEO_LAB_CTL", ctl.dir());
    ctl.serve_while(
        playwright,
        &lab.run_dir.join("playwright-settings.log"),
        Duration::from_secs(480),
        |verb| lab_verb(lab, &mut qmp, verb),
    )?;

    // One restart, asked for through the API, with its goodbyes; and the machine came up twice.
    let console = lab.console()?;
    for (line, times) in [
        (RESTART_ASKED, 1),
        (REBOOT_REQUESTED, 1),
        (LAN0_DHCP_STOPPED, 1),
        (r"Linux version \S+-openfeo", 2),
        (r"openfeo: config: confirmed", 2),
    ] {
        let found = console.count(&re(line));
        ensure!(
            found == times,
            "{line} is on the console {found} times, not {times}"
        );
    }
    no_task_failed(lab)?;
    password_never_logged(lab)?;
    ensure!(
        lab.console()?.count(&re(NEW_PASSWORD)) == 0,
        "the new password is on the console"
    );

    settings_ended_up(lab)
}

/// What the router ended up with after the settings run, asked with the password the browser
/// gave it: the forward and the local name, nothing of what was added and removed in one
/// draft, and the name answered to a device on the LAN.
fn settings_ended_up(lab: &Lab) -> anyhow::Result<()> {
    let api = api(lab)?;
    let token = api.login(NEW_PASSWORD)?;
    let config = api.ws_with(&token)?.config()?.config.context("no config")?;
    let forwards: Vec<(&str, u32, &str, u32)> = config
        .firewall
        .iter()
        .flat_map(|firewall| &firewall.port_forwards)
        .map(|forward| {
            (
                forward.name.as_str(),
                forward.port,
                forward.to.as_str(),
                forward.to_port,
            )
        })
        .collect();
    ensure!(
        forwards.contains(&("e2e-ssh", 2022, "192.168.1.50", 22)),
        "the forwards are {forwards:?}"
    );
    ensure!(
        !forwards.iter().any(|forward| forward.0 == "iot-cam")
            && config.lans.iter().all(|lan| lan.name != "iot"),
        "what was added and removed in one draft is in the config"
    );
    let names: Vec<(&str, &str)> = config
        .dns
        .iter()
        .flat_map(|dns| &dns.records)
        .map(|record| (record.name.as_str(), record.address.as_str()))
        .collect();
    ensure!(
        names == [("printer", "192.168.1.50")],
        "the local names are {names:?}"
    );
    // And a device on the LAN finds the name, under the router's domain.
    let answer = lanclient::dig(
        &lab.lan0,
        std::net::Ipv4Addr::new(192, 168, 1, 1).into(),
        "printer.home.arpa",
        "A",
        &[],
        Duration::from_secs(6),
    )?;
    ensure!(
        answer.status == "NOERROR"
            && answer
                .answers
                .iter()
                .any(|(_, _, rtype, data)| rtype == "A" && data == "192.168.1.50"),
        "printer.home.arpa: {answer:?}"
    );
    Ok(())
}
