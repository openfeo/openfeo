// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! The router's API (SPEC §8.3, §9): one HTTPS listener on the LAN carrying the panel's files,
//! a few HTTP calls, a binary WebSocket and gRPC, behind a password and a session token. The
//! decisions (certificate, backoff, sessions, who may connect, the envelope) are small cores
//! that take the time as an argument; the tokio drivers over them hold no policy.

#![forbid(unsafe_code)]

pub mod assets;
pub mod auth;
pub mod cert;
pub mod config;
pub mod envelope;
pub mod events;
pub mod gate;
pub mod grpc;
pub mod http;
pub mod keeper;
pub mod limits;
pub mod listener;
pub mod logs;
pub mod pb;
pub mod server;
pub mod telemetry;
#[cfg(test)]
pub(crate) mod testing;
pub mod watched;
pub mod ws;

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use openfeo_config::admin::ConfigState;
use openfeo_runtime::log::Ring;
use openfeo_runtime::supervise::TaskError;
use openfeo_runtime::{Publisher, WorldRx};
use openfeo_world::health::HealthView;
use openfeo_world::{MacAddr, World};
use tokio::sync::watch;

pub use crate::server::Limits;
use crate::telemetry::{CounterSource, TrafficSource};

/// Whether a connection from this address is taken: [`gate::client_admitted`] in the router.
pub type Admit = Arc<dyn Fn(&World, SocketAddr) -> bool + Send + Sync>;

/// Where to listen and whom to admit.
pub struct Listen {
    /// The HTTPS address: `[::]:443` in the router.
    pub https: SocketAddr,
    /// The address that redirects to HTTPS: `[::]:80` in the router.
    pub http: SocketAddr,
    /// The gate.
    pub admit: Admit,
}

/// How the API has the router restart (SPEC §6.3). `restart` returns at once; the router stops
/// what has a goodbye to say and asks PID 1 in its own time. Asking twice is asking once.
pub trait Restarter: Send + Sync {
    /// Begin a restart of the router.
    fn restart(&self);
}

/// Where the routes are read from: the router's view of the kernel's tables. The API does not
/// follow the kernel itself (only the netlink crates call it), so the router hands it this.
pub trait RouteSource: Send + Sync {
    /// Every route, both families and every table, as the wire says it.
    fn routes(&self) -> Vec<openfeo_config::api::Route>;
}

/// Why the router did not do what was asked of a throttle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThrottleRefusal {
    /// As many devices are throttled as the router holds.
    Full,
    /// The task that keeps the throttles is not there to answer.
    Unavailable,
}

/// What a throttler answers, when it has.
pub type Throttled<'a> = Pin<Box<dyn Future<Output = Result<(), ThrottleRefusal>> + Send + 'a>>;

/// How a throttle is asked of the router; the router's task owns them (SPEC §7.5). Each
/// answers once the change is kept and in the World.
pub trait Throttler: Send + Sync {
    /// Hold `mac` to `percent` of the line for `secs` seconds, or until lifted when 0.
    fn throttle(&self, mac: MacAddr, percent: u8, secs: u32) -> Throttled<'_>;
    /// Let `mac` go; one that is not held is let go all the same.
    fn lift(&self, mac: MacAddr) -> Throttled<'_>;
}

/// What the API needs from the router.
pub struct ApiDeps {
    /// The World.
    pub world: WorldRx,
    /// Its publisher.
    pub publisher: Arc<Publisher>,
    /// The heartbeat's view of health.
    pub health: watch::Receiver<HealthView>,
    /// Where counters are read from.
    pub counters: Arc<dyn CounterSource>,
    /// `/state/config.toml`.
    pub config_path: PathBuf,
    /// `/state/tls`.
    pub tls_dir: PathBuf,
    /// How the running config came to be.
    pub config_state: ConfigState,
    /// The binary's version.
    pub version: String,
    /// The build's epoch, the clock's floor, in Unix seconds.
    pub build_epoch: u64,
    /// Where to listen and whom to admit.
    pub listen: Listen,
    /// The limits in force.
    pub limits: Limits,
    /// One more `Host` taken as the router's own, beside its two names and its addresses.
    /// Always `None` in a release build: only a harness build reads the knob that sets it
    /// (`openfeo.panel_host=`, for the lab's relay).
    pub extra_host: Option<String>,
    /// The window a change of config is given when its apply names none (SPEC §5.5):
    /// [`keeper::DEFAULT_WINDOW_SECS`], unless a harness build was told a shorter one
    /// (`openfeo.confirm_secs=`).
    pub confirm_secs: u32,
    /// How a restart is asked of the router.
    pub restarter: Arc<dyn Restarter>,
    /// The log the router keeps (SPEC §10).
    pub log: Arc<Ring>,
    /// Where the kernel's routes are read from.
    pub routes: Arc<dyn RouteSource>,
    /// Where the per-device counters are read from.
    pub traffic: Arc<dyn TrafficSource>,
    /// How a throttle is asked of the router.
    pub throttler: Arc<dyn Throttler>,
}

/// Bind and serve the API until a listener fails.
///
/// # Errors
///
/// When a port cannot be bound, the certificate cannot be made, or a listener stops.
pub async fn run(deps: ApiDeps) -> Result<(), TaskError> {
    listener::Server::bind(deps).await?.serve().await
}

/// Every route on the HTTPS listener, before the guard closes over them: the plain HTTP
/// calls, the WebSocket, and the gRPC services under their own paths.
pub(crate) fn routes(shared: &Arc<server::Shared>) -> axum::Router<Arc<server::Shared>> {
    use tonic::server::NamedService;

    use pb::auth_service_server::AuthServiceServer;
    use pb::config_service_server::ConfigServiceServer;
    use pb::diagnostics_service_server::DiagnosticsServiceServer;
    use pb::state_service_server::StateServiceServer;
    use pb::system_service_server::SystemServiceServer;
    use pb::traffic_service_server::TrafficServiceServer;

    let grpc = grpc::Grpc::new(shared.clone());
    let auth = AuthServiceServer::new(grpc.clone()).max_decoding_message_size(limits::MAX_BODY);
    let config = ConfigServiceServer::new(grpc.clone()).max_decoding_message_size(limits::MAX_BODY);
    let state = StateServiceServer::new(grpc.clone()).max_decoding_message_size(limits::MAX_BODY);
    let system = SystemServiceServer::new(grpc.clone()).max_decoding_message_size(limits::MAX_BODY);
    let diagnostics =
        DiagnosticsServiceServer::new(grpc.clone()).max_decoding_message_size(limits::MAX_BODY);
    let traffic = TrafficServiceServer::new(grpc).max_decoding_message_size(limits::MAX_BODY);
    http::routes()
        .route("/ws", axum::routing::get(ws::upgrade))
        .route_service(
            &format!("/{}/{{*call}}", AuthServiceServer::<grpc::Grpc>::NAME),
            auth,
        )
        .route_service(
            &format!("/{}/{{*call}}", StateServiceServer::<grpc::Grpc>::NAME),
            state,
        )
        .route_service(
            &format!("/{}/{{*call}}", ConfigServiceServer::<grpc::Grpc>::NAME),
            config,
        )
        .route_service(
            &format!("/{}/{{*call}}", SystemServiceServer::<grpc::Grpc>::NAME),
            system,
        )
        .route_service(
            &format!(
                "/{}/{{*call}}",
                DiagnosticsServiceServer::<grpc::Grpc>::NAME
            ),
            diagnostics,
        )
        .route_service(
            &format!("/{}/{{*call}}", TrafficServiceServer::<grpc::Grpc>::NAME),
            traffic,
        )
}

/// Served where the panel will be when the binary was built without one (M4 part 1b embeds it).
pub const PLACEHOLDER_PAGE: &str = "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>OpenFeO</title></head>\n<body>\n<h1>OpenFeO</h1>\n<p>The panel was not built into this binary. The API is up.</p>\n</body>\n</html>\n";

#[cfg(test)]
mod tests {
    use super::PLACEHOLDER_PAGE;

    #[test]
    fn the_placeholder_says_the_panel_was_not_built() {
        assert!(PLACEHOLDER_PAGE.starts_with("<!doctype html>"));
        assert!(
            PLACEHOLDER_PAGE.contains("The panel was not built into this binary. The API is up.")
        );
    }

    #[test]
    fn ring_is_the_only_crypto_provider() {
        // Builds a server config on the ring provider: fails to compile if the feature is gone.
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        assert!(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .is_ok()
        );
    }
}
