// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! The API's clients for the scenarios (SPEC §8.3, §11): plain HTTP calls, the WebSocket
//! envelope and gRPC, each made from inside a namespace (a LAN host's, or the ISP's to prove
//! nothing answers there). Every call runs on a thread that has entered the namespace, on a
//! runtime of its own, so the sockets are that namespace's. The router's certificate is
//! self-signed: these clients trust whatever is presented and hand it back for the scenario
//! to judge.

#![allow(unsafe_code)] // setns(2) on the calling thread, as `lanclient` does

use std::collections::VecDeque;
use std::fs::File;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use bytes::Bytes;
use futures::{SinkExt as _, StreamExt as _};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use nix::sched::{CloneFlags, setns};
use openfeo_api::pb::diagnostics_service_client::DiagnosticsServiceClient;
use openfeo_api::pb::state_service_client::StateServiceClient;
use openfeo_api::pb::system_service_client::SystemServiceClient;
use openfeo_api::pb::traffic_service_client::TrafficServiceClient;
use openfeo_config::Config;
use openfeo_config::api::{
    ApplyConfigRequest, Auth, ClientMsg, ConfirmConfigRequest, DumpRoutesRequest, Error, ErrorCode,
    GetConfigRequest, GetConfigResponse, GetHistoryRequest, GetLeasesRequest, GetStateRequest,
    GetTrafficRequest, LiftThrottleRequest, LogLine, LogsRequest, LogsResponse, RebootRequest,
    Request, RevertConfigRequest, Route, ServerMsg, Subscribe, ThrottleDeviceRequest,
    ValidateConfigRequest, ValidateConfigResponse, client_msg, request, response, server_msg,
    telemetry,
};
use openfeo_config::events::Event;
use openfeo_config::state::{Counters, Leases, LinkHistory, State, Throttle, Traffic};
use prost::Message as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::tungstenite;

use crate::netns::NetNs;

/// How long any one connect, handshake or read may take.
const STEP: Duration = Duration::from_secs(10);

/// Trusts whatever the server presents: the scenario compares the fingerprint itself.
#[derive(Debug)]
struct AnyCertificate;

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn tls_config(alpn: &[u8]) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate))
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(config))
}

async fn within<T, E>(what: &str, future: impl Future<Output = Result<T, E>>) -> Result<T>
where
    E: std::error::Error + Send + Sync + 'static,
{
    tokio::time::timeout(STEP, future)
        .await
        .map_err(|_| anyhow!("{what}: nothing within {} s", STEP.as_secs()))?
        .with_context(|| what.to_owned())
}

/// One HTTP answer.
#[derive(Debug, Clone)]
pub struct Reply {
    /// The status code.
    pub status: u16,
    /// The headers, names in lower case.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
    /// The certificate the server presented, DER, when the call was over TLS.
    pub peer_cert_der: Option<Vec<u8>>,
}

impl Reply {
    /// A header's value.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header == name)
            .map(|(_, value)| value.as_str())
    }

    /// The body as text.
    #[must_use]
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The body as JSON.
    ///
    /// # Errors
    ///
    /// When it does not parse as `T`.
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_slice(&self.body).with_context(|| format!("not JSON: {}", self.text()))
    }
}

/// The router's API as one namespace sees it.
#[derive(Debug, Clone)]
pub struct Api {
    ns: PathBuf,
    /// The router's address and HTTPS port.
    https: SocketAddr,
    /// The name the router is called by (`Host`, SNI, `:authority`).
    host: String,
}

impl Api {
    /// The API at `https` as a client in `ns` reaches it, calling the router `host`.
    #[must_use]
    pub fn on(ns: &NetNs, https: SocketAddr, host: &str) -> Api {
        Api {
            ns: ns.path(),
            https,
            host: host.to_owned(),
        }
    }

    /// The same API called by another name or address literal.
    #[must_use]
    pub fn as_host(&self, host: &str) -> Api {
        Api {
            host: host.to_owned(),
            ..self.clone()
        }
    }

    /// Run `work` on a fresh thread inside the namespace, on a runtime of its own.
    fn inside<T, F, Fut>(&self, work: F) -> Result<T>
    where
        T: Send,
        F: FnOnce() -> Fut + Send,
        Fut: Future<Output = Result<T>>,
    {
        let ns = File::open(&self.ns).with_context(|| format!("open {}", self.ns.display()))?;
        std::thread::scope(|scope| {
            scope
                .spawn(move || -> Result<T> {
                    setns(&ns, CloneFlags::CLONE_NEWNET).context("setns")?;
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .context("runtime")?
                        .block_on(work())
                })
                .join()
                .map_err(|_| anyhow!("the API client thread panicked"))?
        })
    }

    async fn tls(&self, alpn: &[u8]) -> Result<TlsStream<TcpStream>> {
        let stream = within("connect", TcpStream::connect(self.https)).await?;
        // SNI must be a name; an address literal gets the router's default name.
        let sni = if self.host.parse::<std::net::IpAddr>().is_ok() || self.host.starts_with('[') {
            "openfeo".to_owned()
        } else {
            self.host.clone()
        };
        let name = ServerName::try_from(sni).context("server name")?;
        within(
            "tls handshake",
            TlsConnector::from(tls_config(alpn)?).connect(name, stream),
        )
        .await
    }

    /// Whether a TCP connection to the router's address on `port` is accepted within
    /// `timeout`, from inside the namespace.
    ///
    /// # Errors
    ///
    /// When the namespace cannot be entered.
    pub fn connects(&self, port: u16, timeout: Duration) -> Result<bool> {
        let target = SocketAddr::new(self.https.ip(), port);
        self.inside(|| async move {
            Ok(matches!(
                tokio::time::timeout(timeout, TcpStream::connect(target)).await,
                Ok(Ok(_))
            ))
        })
    }

    /// One request on a fresh connection: over TLS to the HTTPS port, or in the clear to port
    /// 80. `Host` is this client's name for the router unless `headers` gives one.
    ///
    /// # Errors
    ///
    /// When the namespace cannot be entered, nothing answers in time, or the exchange fails.
    pub fn request(
        &self,
        tls: bool,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<Reply> {
        self.inside(|| async move {
            let mut request = hyper::Request::builder().method(method).uri(path);
            if !headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("host"))
            {
                request = request.header("host", self.host.as_str());
            }
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            let request = request.body(Full::new(Bytes::copy_from_slice(body)))?;
            let (response, peer_cert_der) = if tls {
                let stream = self.tls(b"http/1.1").await?;
                let cert = stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|certs| certs.first())
                    .map(|cert| cert.to_vec());
                let (mut sender, connection) = within(
                    "http handshake",
                    hyper::client::conn::http1::handshake(TokioIo::new(stream)),
                )
                .await?;
                tokio::spawn(connection);
                (within("request", sender.send_request(request)).await?, cert)
            } else {
                let plain = SocketAddr::new(self.https.ip(), 80);
                let stream = within("connect", TcpStream::connect(plain)).await?;
                let (mut sender, connection) = within(
                    "http handshake",
                    hyper::client::conn::http1::handshake(TokioIo::new(stream)),
                )
                .await?;
                tokio::spawn(connection);
                (within("request", sender.send_request(request)).await?, None)
            };
            let (parts, body) = response.into_parts();
            let body = within("body", body.collect()).await?.to_bytes().to_vec();
            Ok(Reply {
                status: parts.status.as_u16(),
                headers: parts
                    .headers
                    .iter()
                    .map(|(name, value)| {
                        (
                            name.as_str().to_owned(),
                            String::from_utf8_lossy(value.as_bytes()).into_owned(),
                        )
                    })
                    .collect(),
                body,
                peer_cert_der,
            })
        })
    }

    /// `GET path` over HTTPS, with a bearer token when given.
    ///
    /// # Errors
    ///
    /// As [`request`](Self::request).
    pub fn get(&self, path: &str, token: Option<&str>) -> Result<Reply> {
        let bearer = token.map(|token| format!("Bearer {token}"));
        let headers: Vec<(&str, &str)> = bearer
            .iter()
            .map(|bearer| ("authorization", bearer.as_str()))
            .collect();
        self.request(true, "GET", path, &headers, &[])
    }

    /// `POST path` over HTTPS with a JSON body.
    ///
    /// # Errors
    ///
    /// As [`request`](Self::request).
    pub fn post(&self, path: &str, json: &serde_json::Value) -> Result<Reply> {
        self.request(
            true,
            "POST",
            path,
            &[("content-type", "application/json")],
            &serde_json::to_vec(json)?,
        )
    }

    fn token_of(reply: &Reply, what: &str) -> Result<String> {
        if reply.status != 200 {
            bail!("{what}: {} {}", reply.status, reply.text());
        }
        let json: serde_json::Value = reply.json()?;
        json["session"]["token"]
            .as_str()
            .map(str::to_owned)
            .with_context(|| format!("{what}: no token in {}", reply.text()))
    }

    /// Set the first password; the token of the session it opens.
    ///
    /// # Errors
    ///
    /// When the call fails or is refused.
    pub fn claim(&self, password: &str) -> Result<String> {
        let reply = self.post(
            "/api/password",
            &serde_json::json!({ "password": password }),
        )?;
        Self::token_of(&reply, "set the first password")
    }

    /// Log in; the token.
    ///
    /// # Errors
    ///
    /// When the call fails or is refused.
    pub fn login(&self, password: &str) -> Result<String> {
        let reply = self.post("/api/login", &serde_json::json!({ "password": password }))?;
        Self::token_of(&reply, "log in")
    }

    /// A gRPC channel to the router, over this client's own TLS.
    async fn channel(&self) -> Result<tonic::transport::Channel> {
        let this = self.clone();
        let endpoint = tonic::transport::Endpoint::from_shared(format!("http://{}", self.host))?;
        within(
            "grpc connect",
            endpoint.connect_with_connector(tower::service_fn(move |_: hyper::Uri| {
                let this = this.clone();
                async move {
                    this.tls(b"h2")
                        .await
                        .map(TokioIo::new)
                        .map_err(|err| std::io::Error::other(format!("{err:#}")))
                }
            })),
        )
        .await
    }

    /// The state over gRPC.
    ///
    /// # Errors
    ///
    /// When the channel cannot be opened or the call is refused.
    pub fn grpc_state(&self, token: &str) -> Result<State> {
        self.inside(|| async move {
            let channel = self.channel().await?;
            let mut request = tonic::Request::new(GetStateRequest {});
            request
                .metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse()?);
            let reply = within(
                "GetState",
                StateServiceClient::new(channel).get_state(request),
            )
            .await?;
            reply.into_inner().state.context("no state in the reply")
        })
    }

    /// `SystemService.Reboot` over gRPC, with a token or without: `Ok(Err(status))` is the
    /// router's refusal.
    ///
    /// # Errors
    ///
    /// When the channel cannot be opened or nothing answers.
    pub fn grpc_reboot(&self, token: Option<&str>) -> Result<Result<(), tonic::Status>> {
        self.inside(|| async move {
            let channel = self.channel().await?;
            let mut request = tonic::Request::new(RebootRequest {});
            if let Some(token) = token {
                request
                    .metadata_mut()
                    .insert("authorization", format!("Bearer {token}").parse()?);
            }
            let answer =
                tokio::time::timeout(STEP, SystemServiceClient::new(channel).reboot(request))
                    .await
                    .map_err(|_| anyhow!("Reboot: nothing within {} s", STEP.as_secs()))?;
            Ok(answer.map(|_| ()))
        })
    }

    /// `DiagnosticsService.DumpRoutes` over gRPC, with a token or without: `Ok(Err(status))`
    /// is the router's refusal.
    ///
    /// # Errors
    ///
    /// When the channel cannot be opened or nothing answers.
    pub fn grpc_dump_routes(
        &self,
        token: Option<&str>,
    ) -> Result<Result<Vec<Route>, tonic::Status>> {
        self.inside(|| async move {
            let channel = self.channel().await?;
            let request = with_bearer(DumpRoutesRequest {}, token)?;
            let answer = tokio::time::timeout(
                STEP,
                DiagnosticsServiceClient::new(channel).dump_routes(request),
            )
            .await
            .map_err(|_| anyhow!("DumpRoutes: nothing within {} s", STEP.as_secs()))?;
            Ok(answer.map(|reply| reply.into_inner().routes))
        })
    }

    /// `SystemService.Logs` over gRPC, with a token or without: `Ok(Err(status))` is the
    /// router's refusal.
    ///
    /// # Errors
    ///
    /// When the channel cannot be opened or nothing answers.
    pub fn grpc_logs(
        &self,
        token: Option<&str>,
        ask: LogsRequest,
    ) -> Result<Result<LogsResponse, tonic::Status>> {
        self.inside(|| async move {
            let channel = self.channel().await?;
            let request = with_bearer(ask, token)?;
            let answer =
                tokio::time::timeout(STEP, SystemServiceClient::new(channel).logs(request))
                    .await
                    .map_err(|_| anyhow!("Logs: nothing within {} s", STEP.as_secs()))?;
            Ok(answer.map(tonic::Response::into_inner))
        })
    }

    /// `TrafficService.GetTraffic` over gRPC, with a token or without: the newest read of every
    /// device's totals (none before the first), or `Ok(Err(status))`, the router's refusal.
    ///
    /// # Errors
    ///
    /// When the channel cannot be opened or nothing answers.
    pub fn grpc_traffic(
        &self,
        token: Option<&str>,
    ) -> Result<Result<Option<Traffic>, tonic::Status>> {
        self.inside(|| async move {
            let channel = self.channel().await?;
            let request = with_bearer(GetTrafficRequest {}, token)?;
            let answer = tokio::time::timeout(
                STEP,
                TrafficServiceClient::new(channel).get_traffic(request),
            )
            .await
            .map_err(|_| anyhow!("GetTraffic: nothing within {} s", STEP.as_secs()))?;
            Ok(answer.map(|reply| reply.into_inner().traffic))
        })
    }

    /// `TrafficService.ThrottleDevice` over gRPC, with a token or without: the throttle as
    /// the router holds it, or `Ok(Err(status))`, its refusal.
    ///
    /// # Errors
    ///
    /// When the channel cannot be opened, nothing answers, or the answer holds no throttle.
    pub fn grpc_throttle(
        &self,
        token: Option<&str>,
        mac: &str,
        percent: u32,
        secs: u32,
    ) -> Result<Result<Throttle, tonic::Status>> {
        self.inside(|| async move {
            let channel = self.channel().await?;
            let ask = ThrottleDeviceRequest {
                mac: mac.to_owned(),
                percent,
                secs,
            };
            let answer = tokio::time::timeout(
                STEP,
                TrafficServiceClient::new(channel).throttle_device(with_bearer(ask, token)?),
            )
            .await
            .map_err(|_| anyhow!("ThrottleDevice: nothing within {} s", STEP.as_secs()))?;
            match answer {
                Ok(reply) => Ok(Ok(reply
                    .into_inner()
                    .throttle
                    .context("no throttle in the reply")?)),
                Err(status) => Ok(Err(status)),
            }
        })
    }

    /// `TrafficService.LiftThrottle` over gRPC, with a token or without: `Ok(Err(status))`
    /// is the router's refusal.
    ///
    /// # Errors
    ///
    /// When the channel cannot be opened or nothing answers.
    pub fn grpc_lift(&self, token: Option<&str>, mac: &str) -> Result<Result<(), tonic::Status>> {
        self.inside(|| async move {
            let channel = self.channel().await?;
            let ask = LiftThrottleRequest {
                mac: mac.to_owned(),
            };
            let answer = tokio::time::timeout(
                STEP,
                TrafficServiceClient::new(channel).lift_throttle(with_bearer(ask, token)?),
            )
            .await
            .map_err(|_| anyhow!("LiftThrottle: nothing within {} s", STEP.as_secs()))?;
            Ok(answer.map(|_| ()))
        })
    }

    /// Open `/ws`, with this `Origin` if any. `Ok(Err(status))` is a refused upgrade.
    ///
    /// # Errors
    ///
    /// When the namespace cannot be entered or the connection fails before the upgrade is
    /// answered.
    pub fn ws(&self, origin: Option<&str>) -> Result<Result<Ws, u16>> {
        let ns = File::open(&self.ns).with_context(|| format!("open {}", self.ns.display()))?;
        let (this, origin) = (self.clone(), origin.map(str::to_owned));
        let (opened_tx, opened_rx) = channel::<Result<Result<(), u16>>>();
        let (got_tx, got_rx) = channel::<Got>();
        let (send_tx, send_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        std::thread::spawn(move || {
            let run = || -> Result<()> {
                setns(&ns, CloneFlags::CLONE_NEWNET).context("setns")?;
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .context("runtime")?
                    .block_on(socket(this, origin, &opened_tx, got_tx, send_rx))
            };
            if let Err(err) = run() {
                let _ = opened_tx.send(Err(err));
            }
        });
        match opened_rx.recv_timeout(STEP * 3) {
            Ok(Ok(Ok(()))) => Ok(Ok(Ws {
                got: got_rx,
                send: send_tx,
                next_id: 1,
                log_lines: VecDeque::new(),
                follows_traffic: false,
            })),
            Ok(Ok(Err(status))) => Ok(Err(status)),
            Ok(Err(err)) => Err(err),
            Err(_) => bail!("the WebSocket did not open in time"),
        }
    }

    /// A socket that has authenticated with `token`.
    ///
    /// # Errors
    ///
    /// When it cannot be opened or the token is refused.
    pub fn ws_with(&self, token: &str) -> Result<Ws> {
        let mut ws = self
            .ws(None)?
            .map_err(|status| anyhow!("the upgrade was refused with {status}"))?;
        let id = ws.send(client_msg::Body::Auth(Auth {
            token: token.to_owned(),
        }))?;
        let ack = ws.msg(STEP)?;
        anyhow::ensure!(
            ack.id == id && matches!(ack.body, Some(server_msg::Body::Response(_))),
            "authentication was not acknowledged: {ack:?}"
        );
        Ok(ws)
    }
}

/// What arrived on a socket.
#[derive(Debug)]
enum Got {
    Msg(Box<ServerMsg>),
    Closed(Option<u16>),
}

/// The socket's thread: open it, then carry frames both ways until it closes.
async fn socket(
    api: Api,
    origin: Option<String>,
    opened: &Sender<Result<Result<(), u16>>>,
    got: Sender<Got>,
    mut send: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
) -> Result<()> {
    use tungstenite::client::IntoClientRequest as _;
    let mut request = format!("wss://{}/ws", api.host).into_client_request()?;
    if let Some(origin) = origin {
        request.headers_mut().insert("origin", origin.parse()?);
    }
    let stream = api.tls(b"http/1.1").await?;
    let mut ws =
        match tokio::time::timeout(STEP, tokio_tungstenite::client_async(request, stream)).await {
            Ok(Ok((ws, _))) => ws,
            Ok(Err(tungstenite::Error::Http(response))) => {
                let _ = opened.send(Ok(Err(response.status().as_u16())));
                return Ok(());
            }
            Ok(Err(err)) => bail!("websocket handshake: {err}"),
            Err(_) => bail!("websocket handshake: nothing within {} s", STEP.as_secs()),
        };
    let _ = opened.send(Ok(Ok(())));
    loop {
        tokio::select! {
            frame = send.recv() => match frame {
                Some(frame) => {
                    if ws.send(tungstenite::Message::Binary(frame.into())).await.is_err() {
                        let _ = got.send(Got::Closed(None));
                        return Ok(());
                    }
                }
                // The scenario dropped its handle.
                None => return Ok(()),
            },
            received = ws.next() => match received {
                Some(Ok(tungstenite::Message::Binary(bytes))) => {
                    if let Ok(message) = ServerMsg::decode(bytes.as_ref())
                        && got.send(Got::Msg(Box::new(message))).is_err()
                    {
                        return Ok(());
                    }
                }
                Some(Ok(tungstenite::Message::Close(frame))) => {
                    let _ = got.send(Got::Closed(frame.map(|frame| u16::from(frame.code))));
                    return Ok(());
                }
                Some(Ok(_)) => {}
                Some(Err(_)) | None => {
                    let _ = got.send(Got::Closed(None));
                    return Ok(());
                }
            },
        }
    }
}

/// `message` as a gRPC request, with the token as its bearer if there is one.
fn with_bearer<T>(message: T, token: Option<&str>) -> Result<tonic::Request<T>> {
    let mut request = tonic::Request::new(message);
    if let Some(token) = token {
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse()?);
    }
    Ok(request)
}

/// An open WebSocket speaking the envelope; dropping it closes the connection.
#[derive(Debug)]
pub struct Ws {
    got: Receiver<Got>,
    send: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    next_id: u32,
    /// Lines of the log pushed in a batch and not yet asked for by [`Ws::log_line`].
    log_lines: VecDeque<LogLine>,
    /// Whether [`Ws::traffic_push`] has subscribed this socket to `traffic`.
    follows_traffic: bool,
}

impl Ws {
    /// Send one frame; its id.
    ///
    /// # Errors
    ///
    /// When the socket's thread is gone.
    pub fn send(&mut self, body: client_msg::Body) -> Result<u32> {
        let id = self.next_id;
        self.next_id += 1;
        let frame = ClientMsg {
            id,
            body: Some(body),
        }
        .encode_to_vec();
        self.send
            .send(frame)
            .map_err(|_| anyhow!("the socket is closed"))?;
        Ok(id)
    }

    fn got(&mut self, timeout: Duration) -> Result<Got> {
        match self.got.recv_timeout(timeout) {
            Ok(got) => Ok(got),
            Err(RecvTimeoutError::Timeout) => {
                bail!("nothing arrived on the socket within {timeout:?}")
            }
            Err(RecvTimeoutError::Disconnected) => Ok(Got::Closed(None)),
        }
    }

    /// The next message.
    ///
    /// # Errors
    ///
    /// When none arrives in time or the socket closes first.
    pub fn msg(&mut self, timeout: Duration) -> Result<ServerMsg> {
        match self.got(timeout)? {
            Got::Msg(message) => Ok(*message),
            Got::Closed(code) => bail!("the socket closed ({code:?})"),
        }
    }

    /// Subscribe to `topic` and wait for the acknowledgement; pushes that arrive first are
    /// discarded.
    ///
    /// # Errors
    ///
    /// When the acknowledgement does not come.
    pub fn subscribe(&mut self, topic: &str, backlog: u32) -> Result<()> {
        let id = self.send(client_msg::Body::Subscribe(Subscribe {
            topic: topic.to_owned(),
            backlog,
        }))?;
        loop {
            if self.msg(STEP)?.id == id {
                return Ok(());
            }
        }
    }

    /// Send a request and wait for its reply, discarding pushes that arrive first.
    ///
    /// # Errors
    ///
    /// When no reply comes.
    pub fn ask(&mut self, body: request::Body) -> Result<server_msg::Body> {
        let id = self.send(client_msg::Body::Request(Request { body: Some(body) }))?;
        loop {
            let message = self.msg(STEP)?;
            if message.id == id {
                return message.body.context("a reply with no body");
            }
        }
    }

    /// Ask, and take the answer apart: the response's body, or the error the router sent.
    ///
    /// # Errors
    ///
    /// When no reply comes, or it is neither.
    pub fn answered(&mut self, body: request::Body) -> Result<Result<response::Body, Error>> {
        match self.ask(body)? {
            server_msg::Body::Response(reply) => {
                Ok(Ok(reply.body.context("a response with no body")?))
            }
            server_msg::Body::Error(error) => Ok(Err(error)),
            other => bail!("a response or an error, not {other:?}"),
        }
    }

    /// The running config as the router hands it out (no secrets), its tag and the window an
    /// apply is given by default.
    ///
    /// # Errors
    ///
    /// When the router does not answer with one.
    pub fn config(&mut self) -> Result<GetConfigResponse> {
        match self.answered(request::Body::GetConfig(GetConfigRequest {}))? {
            Ok(response::Body::GetConfig(view)) => Ok(view),
            other => bail!("no config: {other:?}"),
        }
    }

    /// What applying `config` would do, or what is wrong with it. Changes nothing.
    ///
    /// # Errors
    ///
    /// When the router does not answer with a validation.
    pub fn validate(&mut self, config: &Config) -> Result<ValidateConfigResponse> {
        let ask = ValidateConfigRequest {
            config: Some(config.clone()),
        };
        match self.answered(request::Body::ValidateConfig(ask))? {
            Ok(response::Body::ValidateConfig(said)) => Ok(said),
            other => bail!("no validation: {other:?}"),
        }
    }

    /// Apply `config`, edited from the config tagged `tag`: pending for `timeout_secs` (0 for
    /// the router's default) unless `immediate`. The tag of the config now running, or the
    /// router's refusal.
    ///
    /// # Errors
    ///
    /// When no reply comes.
    pub fn apply(
        &mut self,
        config: &Config,
        tag: &str,
        immediate: bool,
        timeout_secs: u32,
    ) -> Result<Result<String, Error>> {
        let ask = ApplyConfigRequest {
            config: Some(config.clone()),
            tag: tag.to_owned(),
            immediate,
            timeout_secs,
        };
        Ok(match self.answered(request::Body::ApplyConfig(ask))? {
            Ok(response::Body::ApplyConfig(applied)) => Ok(applied.tag),
            Ok(other) => bail!("not the answer to an apply: {other:?}"),
            Err(error) => Err(error),
        })
    }

    /// Confirm the pending change.
    ///
    /// # Errors
    ///
    /// When no reply comes.
    pub fn confirm(&mut self) -> Result<Result<(), Error>> {
        Ok(self
            .answered(request::Body::ConfirmConfig(ConfirmConfigRequest {}))?
            .map(|_| ()))
    }

    /// Revert the pending change.
    ///
    /// # Errors
    ///
    /// When no reply comes.
    pub fn revert(&mut self) -> Result<Result<(), Error>> {
        Ok(self
            .answered(request::Body::RevertConfig(RevertConfigRequest {}))?
            .map(|_| ()))
    }

    /// Ask for the state over the socket.
    ///
    /// # Errors
    ///
    /// When no state comes back.
    pub fn request_state(&mut self) -> Result<State> {
        let id = self.send(client_msg::Body::Request(Request {
            body: Some(request::Body::GetState(GetStateRequest {})),
        }))?;
        loop {
            let message = self.msg(STEP)?;
            if message.id != id {
                continue;
            }
            let Some(server_msg::Body::Response(response)) = message.body else {
                bail!("not a response: {message:?}");
            };
            let Some(openfeo_config::api::response::Body::GetState(reply)) = response.body else {
                bail!("not a state: {response:?}");
            };
            return reply.state.context("no state in the reply");
        }
    }

    /// Read until `pick` finds what it wants, within `timeout` in all.
    fn until<T>(
        &mut self,
        timeout: Duration,
        what: &str,
        mut pick: impl FnMut(ServerMsg) -> Option<T>,
    ) -> Result<T> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            anyhow::ensure!(!left.is_zero(), "no {what} within {timeout:?}");
            if let Some(found) = pick(
                self.msg(left)
                    .with_context(|| format!("waiting for {what}"))?,
            ) {
                return Ok(found);
            }
        }
    }

    /// The next `State` push that satisfies `wanted`.
    ///
    /// # Errors
    ///
    /// When none arrives in time.
    pub fn state_where(
        &mut self,
        timeout: Duration,
        wanted: impl Fn(&State) -> bool,
    ) -> Result<State> {
        self.until(timeout, "state", |message| match message.body {
            Some(server_msg::Body::Telemetry(push)) => match push.body {
                Some(telemetry::Body::State(state)) if wanted(&state) => Some(state),
                _ => None,
            },
            _ => None,
        })
    }

    /// Ask for the lease table over the socket (`GetLeases`).
    ///
    /// # Errors
    ///
    /// When no table comes back.
    pub fn leases(&mut self) -> Result<Leases> {
        match self.ask(request::Body::GetLeases(GetLeasesRequest {}))? {
            server_msg::Body::Response(response) => match response.body {
                Some(openfeo_config::api::response::Body::GetLeases(reply)) => {
                    reply.leases.context("no table in the reply")
                }
                other => bail!("not the leases: {other:?}"),
            },
            other => bail!("not a response: {other:?}"),
        }
    }

    /// Ask the router to restart (`Reboot`): its answer, which comes before it goes.
    ///
    /// # Errors
    ///
    /// When nothing answers.
    pub fn reboot(&mut self) -> Result<Result<(), Error>> {
        match self.answered(request::Body::Reboot(RebootRequest {}))? {
            Ok(response::Body::Reboot(_)) => Ok(Ok(())),
            Ok(other) => bail!("not the answer to a reboot: {other:?}"),
            Err(error) => Ok(Err(error)),
        }
    }

    /// Ask for the last hour of `links`' byte counters (`GetHistory`): the links the router
    /// has samples of, or its refusal.
    ///
    /// # Errors
    ///
    /// When no reply comes, or it is neither.
    pub fn history(&mut self, links: &[&str]) -> Result<Result<Vec<LinkHistory>, Error>> {
        let ask = GetHistoryRequest {
            links: links.iter().map(|link| (*link).to_owned()).collect(),
        };
        Ok(match self.answered(request::Body::GetHistory(ask))? {
            Ok(response::Body::GetHistory(answer)) => Ok(answer.links),
            Ok(other) => bail!("not the history: {other:?}"),
            Err(error) => Err(error),
        })
    }

    /// Every route the kernel holds (`DumpRoutes`).
    ///
    /// # Errors
    ///
    /// When no reply comes, or it is a refusal.
    pub fn routes(&mut self) -> Result<Vec<Route>> {
        match self.answered(request::Body::DumpRoutes(DumpRoutesRequest {}))? {
            Ok(response::Body::DumpRoutes(answer)) => Ok(answer.routes),
            Ok(other) => bail!("not the routes: {other:?}"),
            Err(error) => bail!("the routes were refused: {error:?}"),
        }
    }

    /// The newest lines of the log that match (`Logs`), or the router's refusal.
    ///
    /// # Errors
    ///
    /// When no reply comes, or it is neither.
    pub fn logs(&mut self, ask: LogsRequest) -> Result<Result<LogsResponse, Error>> {
        Ok(match self.answered(request::Body::Logs(ask))? {
            Ok(response::Body::Logs(answer)) => Ok(answer),
            Ok(other) => bail!("not lines of the log: {other:?}"),
            Err(error) => Err(error),
        })
    }

    /// Every line the log holds, oldest first, read back `page` lines at a time from the
    /// newest there is when it is asked.
    ///
    /// # Errors
    ///
    /// When a call is not answered or is refused.
    pub fn whole_log(&mut self, page: u32) -> Result<Vec<LogLine>> {
        let mut lines: Vec<LogLine> = Vec::new();
        let mut before_seq = 0;
        loop {
            let answer = self
                .logs(LogsRequest {
                    before_seq,
                    limit: page,
                    ..LogsRequest::default()
                })?
                .map_err(|error| anyhow!("the log was refused: {error:?}"))?;
            let Some(oldest) = answer.lines.first() else {
                break;
            };
            before_seq = oldest.seq;
            lines.splice(0..0, answer.lines);
            if !answer.earlier {
                break;
            }
        }
        Ok(lines)
    }

    /// The next line pushed on `logs` whose text matches. Lines that came in the same batch
    /// after it are kept for the next call.
    ///
    /// # Errors
    ///
    /// When none arrives in time, or the router says lines of the log were dropped.
    pub fn log_line(&mut self, timeout: Duration, wanted: &crate::lines::Regex) -> Result<LogLine> {
        let deadline = Instant::now() + timeout;
        loop {
            while let Some(line) = self.log_lines.pop_front() {
                if wanted.is_match(&line.text) {
                    return Ok(line);
                }
            }
            let left = deadline.saturating_duration_since(Instant::now());
            anyhow::ensure!(
                !left.is_zero(),
                "no line of the log matching {wanted} within {timeout:?}"
            );
            match self
                .msg(left)
                .context("waiting for a line of the log")?
                .body
            {
                Some(server_msg::Body::Logs(batch)) => self.log_lines.extend(batch.lines),
                Some(server_msg::Body::Error(error))
                    if error.code() == ErrorCode::DataLoss && error.topic == "logs" =>
                {
                    bail!("the router dropped lines of the log: {}", error.message);
                }
                _ => {}
            }
        }
    }

    /// The next `leases` push that satisfies `wanted`.
    ///
    /// # Errors
    ///
    /// When none arrives in time.
    pub fn leases_where(
        &mut self,
        timeout: Duration,
        wanted: impl Fn(&Leases) -> bool,
    ) -> Result<Leases> {
        self.until(timeout, "leases", |message| match message.body {
            Some(server_msg::Body::Telemetry(push)) => match push.body {
                Some(telemetry::Body::Leases(leases)) if wanted(&leases) => Some(leases),
                _ => None,
            },
            _ => None,
        })
    }

    /// The next event whose topic is `topic`.
    ///
    /// # Errors
    ///
    /// When none arrives in time.
    pub fn event(&mut self, timeout: Duration, topic: &str) -> Result<Event> {
        self.until(timeout, topic, |message| match message.body {
            Some(server_msg::Body::Event(event)) if event.topic == topic => Some(event),
            _ => None,
        })
    }

    /// The next `Counters` push.
    ///
    /// # Errors
    ///
    /// When none arrives in time.
    pub fn counters(&mut self, timeout: Duration) -> Result<Counters> {
        self.until(timeout, "counters", |message| match message.body {
            Some(server_msg::Body::Telemetry(push)) => match push.body {
                Some(telemetry::Body::Counters(counters)) => Some(counters),
                _ => None,
            },
            _ => None,
        })
    }

    /// The newest read of every device's totals (`GetTraffic`): none before the first.
    ///
    /// # Errors
    ///
    /// When no reply comes, or it is a refusal.
    pub fn traffic(&mut self) -> Result<Option<Traffic>> {
        match self.answered(request::Body::GetTraffic(GetTrafficRequest {}))? {
            Ok(response::Body::GetTraffic(answer)) => Ok(answer.traffic),
            other => bail!("not the traffic: {other:?}"),
        }
    }

    /// The next push on `traffic` (the socket is subscribed by the first call).
    ///
    /// # Errors
    ///
    /// When the subscription is not acknowledged or no push arrives in time.
    pub fn traffic_push(&mut self, timeout: Duration) -> Result<Traffic> {
        if !self.follows_traffic {
            self.subscribe("traffic", 0)?;
            self.follows_traffic = true;
        }
        self.until(timeout, "traffic", |message| match message.body {
            Some(server_msg::Body::Telemetry(push)) => match push.body {
                Some(telemetry::Body::Traffic(traffic)) => Some(traffic),
                _ => None,
            },
            _ => None,
        })
    }

    /// Hold a device to `percent` of the line for `secs`, or until lifted when `secs` is 0
    /// (`ThrottleDevice`): the throttle as the router holds it, or its refusal.
    ///
    /// # Errors
    ///
    /// When no reply comes, or it is neither.
    pub fn throttle(
        &mut self,
        mac: &str,
        percent: u32,
        secs: u32,
    ) -> Result<Result<Throttle, Error>> {
        let ask = ThrottleDeviceRequest {
            mac: mac.to_owned(),
            percent,
            secs,
        };
        match self.answered(request::Body::ThrottleDevice(ask))? {
            Ok(response::Body::ThrottleDevice(answer)) => {
                Ok(Ok(answer.throttle.context("no throttle in the answer")?))
            }
            Ok(other) => bail!("not the answer to a throttle: {other:?}"),
            Err(error) => Ok(Err(error)),
        }
    }

    /// Let a device go (`LiftThrottle`): the router's answer.
    ///
    /// # Errors
    ///
    /// When no reply comes, or it is neither.
    pub fn lift(&mut self, mac: &str) -> Result<Result<(), Error>> {
        let ask = LiftThrottleRequest {
            mac: mac.to_owned(),
        };
        match self.answered(request::Body::LiftThrottle(ask))? {
            Ok(response::Body::LiftThrottle(_)) => Ok(Ok(())),
            Ok(other) => bail!("not the answer to a lift: {other:?}"),
            Err(error) => Ok(Err(error)),
        }
    }

    /// Read until the socket closes; its close code.
    ///
    /// # Errors
    ///
    /// When it is still open after `timeout`.
    pub fn closed_with(&mut self, timeout: Duration) -> Result<Option<u16>> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            anyhow::ensure!(
                !left.is_zero(),
                "the socket is still open after {timeout:?}"
            );
            if let Got::Closed(code) = self.got(left)? {
                return Ok(code);
            }
        }
    }
}
