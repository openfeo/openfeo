// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! The WebSocket envelope (SPEC §8.3) as a core with no I/O: frames in, messages out. The
//! first frame must authenticate; after that a connection asks things (the driver performs
//! each request, since one may hash a password, and hands the answer back) and subscribes to
//! topics. `state` and `counters` are coalesced: at most one unsent push of each is held, and
//! a newer one replaces it, so a slow reader only ever gets the latest. Events are queued, 256
//! deep; a reader that falls further behind loses the oldest and is told so once.

use std::collections::{BTreeSet, VecDeque};

use openfeo_config::api::{
    ClientMsg, Error, ErrorCode, LogBatch, Request, Response, ServerMsg, Telemetry, client_msg,
    server_msg, telemetry,
};
use openfeo_config::events::Event;
use openfeo_config::state::{Counters, Lease, Leases, State, Traffic};
use prost::Message as _;

use crate::limits::{EVENT_BACKLOG, EVENT_QUEUE, MAX_FRAME, MAX_SUBSCRIPTIONS};

/// Close code: no authentication, a bad token, or a session that ended.
pub const CLOSE_UNAUTHENTICATED: u16 = 4401;
/// Close code: a frame larger than [`MAX_FRAME`].
pub const CLOSE_TOO_BIG: u16 = 1009;
/// Close code: a text frame; the envelope is binary.
pub const CLOSE_NOT_BINARY: u16 = 1003;

/// The two things a connection needs answered at once.
pub trait Backend {
    /// Whether `token` names a live session.
    fn authenticate(&mut self, token: &str) -> bool;
    /// The last `n` events, oldest first.
    fn backlog(&mut self, n: u32) -> Vec<Event>;
}

/// What the driver must do next. One or two exist per frame and each is consumed at once, so
/// the message is held inline.
#[derive(Debug, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum Out {
    /// Send this message.
    Send(ServerMsg),
    /// Perform this request and hand the result to [`Conn::reply`] under the same id.
    Ask {
        /// The frame's id.
        id: u32,
        /// What was asked.
        request: Request,
    },
    /// Close the socket with this code, after sending what precedes it.
    Close(u16),
}

/// What a connection may subscribe to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Topic {
    /// The whole `State`, now and after every change; coalesced.
    State,
    /// Every LAN's leases, now and whenever one changes; coalesced.
    Leases,
    /// `Counters` once a second; coalesced.
    Counters,
    /// Every device's totals once a second; coalesced.
    Traffic,
    /// Events as they happen; queued.
    Events,
    /// The log's lines as they are written; queued in the log itself, sent in batches.
    Logs,
}

impl Topic {
    /// The topic a name means.
    #[must_use]
    pub fn parse(name: &str) -> Option<Topic> {
        match name {
            "state" => Some(Topic::State),
            "leases" => Some(Topic::Leases),
            "counters" => Some(Topic::Counters),
            "traffic" => Some(Topic::Traffic),
            "events" => Some(Topic::Events),
            "logs" => Some(Topic::Logs),
            _ => None,
        }
    }

    /// The topic's name on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Topic::State => "state",
            Topic::Leases => "leases",
            Topic::Counters => "counters",
            Topic::Traffic => "traffic",
            Topic::Events => "events",
            Topic::Logs => "logs",
        }
    }
}

/// One connection's side of the envelope.
#[derive(Debug, Default)]
pub struct Conn {
    authenticated: bool,
    closed: bool,
    topics: BTreeSet<Topic>,
    replies: VecDeque<ServerMsg>,
    state: Option<State>,
    leases: Option<Leases>,
    /// The leases of the last table pushed, sent yet or not, and whether it was cut: what
    /// the next is told from.
    leases_pushed: Option<(Vec<Lease>, bool)>,
    counters: Option<Counters>,
    traffic: Option<Traffic>,
    events: VecDeque<Event>,
    /// Lines of the log not yet sent. The driver reads the log only when the writer is free,
    /// so this is one batch at most; the queue is the log itself.
    logs: Option<LogBatch>,
    /// The queued topics whose pushes were dropped and whose reader has yet to be told.
    lost: BTreeSet<Topic>,
}

fn error(id: u32, code: ErrorCode, message: &str) -> ServerMsg {
    ServerMsg {
        id,
        body: Some(server_msg::Body::Error(Error {
            code: code.into(),
            message: message.to_owned(),
            retry_after_secs: 0,
            topic: String::new(),
        })),
    }
}

/// Word that pushes on `topic` were dropped: the socket goes on, and its reader knows which
/// of its subscriptions has a gap.
fn loss(topic: Topic, message: &str) -> ServerMsg {
    ServerMsg {
        id: 0,
        body: Some(server_msg::Body::Error(Error {
            code: ErrorCode::DataLoss.into(),
            message: message.to_owned(),
            retry_after_secs: 0,
            topic: topic.as_str().to_owned(),
        })),
    }
}

fn ack(id: u32) -> ServerMsg {
    ServerMsg {
        id,
        body: Some(server_msg::Body::Response(Response { body: None })),
    }
}

impl Conn {
    /// A connection that has not authenticated.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A connection already authenticated and subscribed to `topics`: what a gRPC stream is,
    /// whose token travelled in its metadata.
    #[must_use]
    pub fn subscribed(topics: &[Topic]) -> Self {
        Conn {
            authenticated: true,
            topics: topics.iter().copied().collect(),
            ..Self::default()
        }
    }

    /// The driver itself fell behind the event bus: say so, as when the queue overflows.
    pub fn events_lost(&mut self) {
        if self.wants(Topic::Events) {
            self.lost.insert(Topic::Events);
        }
    }

    /// Whether the first frame carried a good token.
    #[must_use]
    pub fn authenticated(&self) -> bool {
        self.authenticated
    }

    /// Whether the connection subscribed to `topic`.
    #[must_use]
    pub fn wants(&self, topic: Topic) -> bool {
        self.topics.contains(&topic)
    }

    fn close(&mut self, code: u16) -> Out {
        self.closed = true;
        Out::Close(code)
    }

    /// A binary frame arrived.
    pub fn on_binary(&mut self, frame: &[u8], backend: &mut dyn Backend) -> Vec<Out> {
        if self.closed {
            return Vec::new();
        }
        if frame.len() > MAX_FRAME {
            return vec![self.close(CLOSE_TOO_BIG)];
        }
        let message = ClientMsg::decode(frame).ok();
        if !self.authenticated {
            return match message {
                Some(ClientMsg {
                    id,
                    body: Some(client_msg::Body::Auth(auth)),
                }) if backend.authenticate(&auth.token) => {
                    self.authenticated = true;
                    vec![Out::Send(ack(id))]
                }
                other => vec![
                    Out::Send(error(
                        other.map_or(0, |message| message.id),
                        ErrorCode::Unauthenticated,
                        "the first frame must be Auth with a live token",
                    )),
                    self.close(CLOSE_UNAUTHENTICATED),
                ],
            };
        }
        let Some(ClientMsg {
            id,
            body: Some(body),
        }) = message
        else {
            return vec![Out::Send(error(
                0,
                ErrorCode::InvalidArgument,
                "not a ClientMsg with a body",
            ))];
        };
        match body {
            // Authenticating again changes nothing.
            client_msg::Body::Auth(_) => vec![Out::Send(ack(id))],
            client_msg::Body::Subscribe(subscribe) => {
                let Some(topic) = Topic::parse(&subscribe.topic) else {
                    return vec![Out::Send(error(id, ErrorCode::NotFound, "no such topic"))];
                };
                if !self.topics.contains(&topic) && self.topics.len() >= MAX_SUBSCRIPTIONS {
                    return vec![Out::Send(error(
                        id,
                        ErrorCode::ResourceExhausted,
                        "too many subscriptions",
                    ))];
                }
                self.topics.insert(topic);
                if topic == Topic::Events && subscribe.backlog > 0 {
                    let wanted = subscribe
                        .backlog
                        .min(u32::try_from(EVENT_BACKLOG).unwrap_or(u32::MAX));
                    for event in backend.backlog(wanted) {
                        self.queue_event(event);
                    }
                }
                vec![Out::Send(ack(id))]
            }
            client_msg::Body::Unsubscribe(unsubscribe) => {
                let Some(topic) = Topic::parse(&unsubscribe.topic) else {
                    return vec![Out::Send(error(id, ErrorCode::NotFound, "no such topic"))];
                };
                self.topics.remove(&topic);
                match topic {
                    Topic::State => self.state = None,
                    Topic::Leases => {
                        self.leases = None;
                        self.leases_pushed = None;
                    }
                    Topic::Counters => self.counters = None,
                    Topic::Traffic => self.traffic = None,
                    Topic::Events => {
                        self.events.clear();
                        self.lost.remove(&Topic::Events);
                    }
                    Topic::Logs => {
                        self.logs = None;
                        self.lost.remove(&Topic::Logs);
                    }
                }
                vec![Out::Send(ack(id))]
            }
            client_msg::Body::Request(request) if request.body.is_some() => {
                vec![Out::Ask { id, request }]
            }
            client_msg::Body::Request(_) => vec![Out::Send(error(
                id,
                ErrorCode::InvalidArgument,
                "a Request with no body",
            ))],
        }
    }

    /// A text frame arrived: the envelope is binary.
    pub fn on_text(&mut self) -> Vec<Out> {
        if self.closed {
            return Vec::new();
        }
        vec![self.close(CLOSE_NOT_BINARY)]
    }

    /// The time allowed for the first frame ran out.
    pub fn on_auth_deadline(&mut self) -> Vec<Out> {
        if self.authenticated || self.closed {
            return Vec::new();
        }
        vec![self.close(CLOSE_UNAUTHENTICATED)]
    }

    /// The answer to an [`Out::Ask`], queued ahead of any push.
    pub fn reply(&mut self, id: u32, result: Result<Response, Error>) {
        self.replies.push_back(ServerMsg {
            id,
            body: Some(match result {
                Ok(response) => server_msg::Body::Response(response),
                Err(error) => server_msg::Body::Error(error),
            }),
        });
    }

    /// The latest `State`; replaces one not yet sent. Dropped unless subscribed.
    pub fn push_state(&mut self, state: &State) {
        if self.wants(Topic::State) {
            self.state = Some(state.clone());
        }
    }

    /// The lease table; replaces one not yet sent. Dropped unless subscribed, and dropped
    /// when its leases are those of the last table pushed: every table carries the router's
    /// clock, and the clock alone is no change.
    pub fn push_leases(&mut self, leases: &Leases) {
        if !self.wants(Topic::Leases) {
            return;
        }
        let same = self
            .leases_pushed
            .as_ref()
            .is_some_and(|(pushed, truncated)| {
                *pushed == leases.leases && *truncated == leases.truncated
            });
        if !same {
            self.leases_pushed = Some((leases.leases.clone(), leases.truncated));
            self.leases = Some(leases.clone());
        }
    }

    /// The latest `Counters`; replaces one not yet sent. Dropped unless subscribed.
    pub fn push_counters(&mut self, counters: &Counters) {
        if self.wants(Topic::Counters) {
            self.counters = Some(counters.clone());
        }
    }

    /// The latest read of the devices; replaces one not yet sent. Dropped unless subscribed.
    pub fn push_traffic(&mut self, traffic: &Traffic) {
        if self.wants(Topic::Traffic) {
            self.traffic = Some(traffic.clone());
        }
    }

    /// An event; queued. Dropped unless subscribed.
    pub fn push_event(&mut self, event: &Event) {
        if self.wants(Topic::Events) {
            self.queue_event(event.clone());
        }
    }

    /// Lines of the log, with whether some were skipped before them. Dropped unless
    /// subscribed. Lines that follow others not yet sent go after them, in one batch with
    /// the newer clocks.
    ///
    /// Word of a loss goes out before the log's lines ([`Self::next_out`]), and a reader takes
    /// the first line after it for the place its feed took up again: the panel's Logs page
    /// decides by that line whether lines are missing where it stands. That holds while no
    /// batch that comes with a loss is joined to one that waits, and none is: whoever drives a
    /// connection sends everything it holds before taking the next batch.
    pub fn push_logs(&mut self, batch: LogBatch, lost: bool) {
        if !self.wants(Topic::Logs) {
            return;
        }
        if lost {
            self.lost.insert(Topic::Logs);
        }
        match &mut self.logs {
            Some(waiting) => {
                waiting.lines.extend(batch.lines);
                waiting.uptime_ms = batch.uptime_ms;
                waiting.time_unix_ms = batch.time_unix_ms;
            }
            None => self.logs = Some(batch),
        }
    }

    fn queue_event(&mut self, event: Event) {
        if self.events.len() >= EVENT_QUEUE {
            self.events.pop_front();
            self.lost.insert(Topic::Events);
        }
        self.events.push_back(event);
    }

    /// What the writer sends next: replies first, then word of lost events and of lost lines
    /// of the log, then the latest state, leases and counters, then events in order, then the
    /// log's lines.
    pub fn next_out(&mut self) -> Option<ServerMsg> {
        if self.closed {
            return None;
        }
        if let Some(reply) = self.replies.pop_front() {
            return Some(reply);
        }
        if let Some(topic) = self.lost.pop_first() {
            let message = if topic == Topic::Logs {
                "log lines were dropped: this reader fell behind"
            } else {
                "events were dropped: this reader fell behind"
            };
            return Some(loss(topic, message));
        }
        let telemetry = |topic: Topic, body: telemetry::Body| ServerMsg {
            id: 0,
            body: Some(server_msg::Body::Telemetry(Telemetry {
                topic: topic.as_str().to_owned(),
                body: Some(body),
            })),
        };
        if let Some(state) = self.state.take() {
            return Some(telemetry(Topic::State, telemetry::Body::State(state)));
        }
        if let Some(leases) = self.leases.take() {
            return Some(telemetry(Topic::Leases, telemetry::Body::Leases(leases)));
        }
        if let Some(counters) = self.counters.take() {
            return Some(telemetry(
                Topic::Counters,
                telemetry::Body::Counters(counters),
            ));
        }
        if let Some(traffic) = self.traffic.take() {
            return Some(telemetry(Topic::Traffic, telemetry::Body::Traffic(traffic)));
        }
        if let Some(event) = self.events.pop_front() {
            return Some(ServerMsg {
                id: 0,
                body: Some(server_msg::Body::Event(event)),
            });
        }
        self.logs.take().map(|batch| ServerMsg {
            id: 0,
            body: Some(server_msg::Body::Logs(batch)),
        })
    }
}

#[cfg(test)]
mod tests {
    use openfeo_config::api::{
        Auth, GetStateRequest, GetStateResponse, LogLevel, LogLine, Subscribe, Unsubscribe,
        request, response,
    };

    use super::*;
    use client_msg::Body;

    struct Fake;

    impl Backend for Fake {
        fn authenticate(&mut self, token: &str) -> bool {
            token == "good"
        }

        fn backlog(&mut self, n: u32) -> Vec<Event> {
            let all = [event(1_000), event(1_001), event(1_002)];
            let skip = all.len().saturating_sub(n as usize);
            all[skip..].to_vec()
        }
    }

    fn encode(message: &ClientMsg) -> Vec<u8> {
        message.encode_to_vec()
    }

    fn client(id: u32, body: Body) -> ClientMsg {
        ClientMsg {
            id,
            body: Some(body),
        }
    }

    fn get_state() -> Request {
        Request {
            body: Some(request::Body::GetState(GetStateRequest {})),
        }
    }

    fn state_response() -> Response {
        Response {
            body: Some(response::Body::GetState(GetStateResponse {
                state: Some(State::default()),
            })),
        }
    }

    fn subscribe(topic: &str, backlog: u32) -> Body {
        Body::Subscribe(Subscribe {
            topic: topic.into(),
            backlog,
        })
    }

    fn event(n: u64) -> Event {
        Event {
            uptime_ms: n,
            topic: "health.ok".into(),
            ..Event::default()
        }
    }

    fn error_code_of(message: &ServerMsg) -> Option<ErrorCode> {
        match &message.body {
            Some(server_msg::Body::Error(error)) => Some(error.code()),
            _ => None,
        }
    }

    fn event_number(message: &ServerMsg) -> Option<u64> {
        match &message.body {
            Some(server_msg::Body::Event(event)) => Some(event.uptime_ms),
            _ => None,
        }
    }

    fn pushed_generation(message: &ServerMsg) -> Option<u64> {
        match &message.body {
            Some(server_msg::Body::Telemetry(Telemetry {
                body: Some(telemetry::Body::State(state)),
                ..
            })) => Some(state.generation),
            _ => None,
        }
    }

    fn authed() -> Conn {
        let mut conn = Conn::new();
        let out = conn.on_binary(
            &encode(&client(
                1,
                Body::Auth(Auth {
                    token: "good".into(),
                }),
            )),
            &mut Fake,
        );
        assert_eq!(out, [Out::Send(ack(1))]);
        assert!(conn.authenticated());
        conn
    }

    fn drain(conn: &mut Conn) -> Vec<ServerMsg> {
        std::iter::from_fn(|| conn.next_out()).collect()
    }

    #[test]
    fn the_first_frame_must_be_auth_and_a_bad_token_closes_with_4401() {
        let mut conn = Conn::new();
        let out = conn.on_binary(&encode(&client(1, Body::Request(get_state()))), &mut Fake);
        assert!(matches!(
            &out[..],
            [Out::Send(message), Out::Close(4401)]
                if error_code_of(message) == Some(ErrorCode::Unauthenticated) && message.id == 1
        ));
        assert_eq!(
            conn.on_binary(
                &encode(&client(
                    2,
                    Body::Auth(Auth {
                        token: "good".into()
                    })
                )),
                &mut Fake
            ),
            [],
            "closed is closed"
        );
        let mut conn = Conn::new();
        let out = conn.on_binary(
            &encode(&client(
                1,
                Body::Auth(Auth {
                    token: "bad".into(),
                }),
            )),
            &mut Fake,
        );
        assert!(matches!(&out[..], [Out::Send(_), Out::Close(4401)]));
        let mut conn = Conn::new();
        assert!(matches!(
            &conn.on_binary(b"\xff\xff\xff", &mut Fake)[..],
            [Out::Send(_), Out::Close(4401)]
        ));
        assert_eq!(Conn::new().on_auth_deadline(), [Out::Close(4401)]);
    }

    #[test]
    fn a_request_gets_its_reply_under_its_id() {
        let mut conn = authed();
        let out = conn.on_binary(&encode(&client(7, Body::Request(get_state()))), &mut Fake);
        assert!(
            matches!(&out[..], [Out::Ask { id: 7, .. }]),
            "the driver is asked; nothing is sent yet"
        );
        conn.push_state(&State::default()); // not subscribed: dropped
        conn.reply(7, Ok(state_response()));
        assert!(matches!(
            conn.next_out(),
            Some(ServerMsg {
                id: 7,
                body: Some(server_msg::Body::Response(_))
            })
        ));
        assert_eq!(conn.next_out(), None);
        assert_eq!(
            conn.on_auth_deadline(),
            [],
            "authenticated: the deadline is moot"
        );
    }

    #[test]
    fn only_the_latest_state_is_kept_for_a_slow_reader() {
        let mut conn = authed();
        assert_eq!(
            conn.on_binary(&encode(&client(2, subscribe("state", 0))), &mut Fake),
            [Out::Send(ack(2))]
        );
        for generation in 1..=5 {
            conn.push_state(&State {
                generation,
                ..State::default()
            });
        }
        let sent = conn.next_out().expect("one push");
        assert_eq!(pushed_generation(&sent), Some(5));
        assert_eq!(sent.id, 0);
        assert_eq!(
            conn.next_out(),
            None,
            "the four older ones were replaced, not queued"
        );
    }

    #[test]
    fn events_queue_256_deep_then_say_data_was_lost_once() {
        let mut conn = authed();
        conn.on_binary(&encode(&client(2, subscribe("events", 2))), &mut Fake);
        let backlog: Vec<_> = drain(&mut conn).iter().filter_map(event_number).collect();
        assert_eq!(backlog, [1_001, 1_002], "the last two, oldest first");
        for n in 0..300 {
            conn.push_event(&event(n));
        }
        let after = drain(&mut conn);
        assert_eq!(
            after
                .iter()
                .filter(|m| error_code_of(m) == Some(ErrorCode::DataLoss))
                .count(),
            1
        );
        assert_eq!(
            error_code_of(&after[0]),
            Some(ErrorCode::DataLoss),
            "said first"
        );
        let numbers: Vec<_> = after.iter().filter_map(event_number).collect();
        assert_eq!(numbers.len(), 256);
        assert_eq!(numbers.first(), Some(&44));
        assert_eq!(numbers.last(), Some(&299), "the newest survive");
    }

    fn batch(numbers: std::ops::RangeInclusive<u64>) -> LogBatch {
        LogBatch {
            lines: numbers
                .map(|seq| LogLine {
                    seq,
                    uptime_ms: 5_000 + seq,
                    level: LogLevel::Info.into(),
                    text: format!("line {seq}"),
                })
                .collect(),
            uptime_ms: 9_000,
            time_unix_ms: 1_795_000_000_000,
        }
    }

    fn lost_topic(message: &ServerMsg) -> Option<&str> {
        match &message.body {
            Some(server_msg::Body::Error(error)) if error.code() == ErrorCode::DataLoss => {
                Some(error.topic.as_str())
            }
            _ => None,
        }
    }

    fn log_numbers(message: &ServerMsg) -> Option<Vec<u64>> {
        match &message.body {
            Some(server_msg::Body::Logs(batch)) => {
                Some(batch.lines.iter().map(|line| line.seq).collect())
            }
            _ => None,
        }
    }

    #[test]
    fn logs_is_a_topic_by_name() {
        assert_eq!(Topic::parse("logs"), Some(Topic::Logs));
        assert_eq!(Topic::Logs.as_str(), "logs");
        let mut conn = authed();
        let out = conn.on_binary(&encode(&client(2, subscribe("logs", 0))), &mut Fake);
        assert!(matches!(&out[..], [Out::Send(message)] if message.id == 2));
        assert!(conn.wants(Topic::Logs));
    }

    #[test]
    fn a_batch_is_not_sent_to_a_reader_that_did_not_ask() {
        let mut conn = authed();
        conn.push_logs(batch(1..=3), true);
        assert_eq!(drain(&mut conn), Vec::new());
        // One that asked and asked no longer is sent nothing of what waited.
        conn.on_binary(&encode(&client(2, subscribe("logs", 0))), &mut Fake);
        drain(&mut conn);
        conn.push_logs(batch(1..=3), true);
        conn.on_binary(
            &encode(&client(
                3,
                Body::Unsubscribe(Unsubscribe {
                    topic: "logs".into(),
                }),
            )),
            &mut Fake,
        );
        assert_eq!(drain(&mut conn), Vec::new());
    }

    /// SPEC §8.3 (M4 part 3c): word of the loss comes before the lines that follow the gap,
    /// once, and says which topic it is about.
    #[test]
    fn a_loss_on_logs_is_told_once_before_the_batch_and_names_logs() {
        let mut conn = authed();
        conn.on_binary(&encode(&client(2, subscribe("logs", 0))), &mut Fake);
        drain(&mut conn);
        conn.push_logs(batch(1..=3), false);
        let first = drain(&mut conn);
        assert_eq!(first.len(), 1);
        assert_eq!(log_numbers(&first[0]), Some(vec![1, 2, 3]));
        let Some(server_msg::Body::Logs(sent)) = &first[0].body else {
            panic!("not a batch");
        };
        assert_eq!(
            (sent.uptime_ms, sent.time_unix_ms),
            (9_000, 1_795_000_000_000)
        );
        conn.push_logs(batch(900..=902), true);
        conn.push_logs(batch(903..=904), false);
        let after = drain(&mut conn);
        assert_eq!(lost_topic(&after[0]), Some("logs"), "said first");
        assert_eq!(after.iter().filter_map(lost_topic).count(), 1);
        let numbers: Vec<u64> = after.iter().filter_map(log_numbers).flatten().collect();
        assert_eq!(numbers, vec![900, 901, 902, 903, 904]);
    }

    #[test]
    fn a_loss_on_events_names_events() {
        let mut conn = authed();
        conn.on_binary(&encode(&client(2, subscribe("events", 0))), &mut Fake);
        conn.on_binary(&encode(&client(3, subscribe("logs", 0))), &mut Fake);
        drain(&mut conn);
        conn.events_lost();
        conn.push_logs(batch(1..=1), false);
        let after = drain(&mut conn);
        assert_eq!(
            after.iter().filter_map(lost_topic).collect::<Vec<_>>(),
            vec!["events"]
        );
        assert_eq!(after.iter().filter_map(log_numbers).count(), 1);
    }

    #[test]
    fn bad_frames_are_answered_not_fatal_except_the_oversized_and_text() {
        let mut conn = authed();
        assert!(matches!(
            &conn.on_binary(b"\xff\xff\xff", &mut Fake)[..],
            [Out::Send(message)] if error_code_of(message) == Some(ErrorCode::InvalidArgument)
        ));
        assert!(matches!(
            &conn.on_binary(&encode(&ClientMsg { id: 4, body: None }), &mut Fake)[..],
            [Out::Send(message)] if error_code_of(message) == Some(ErrorCode::InvalidArgument)
        ));
        assert!(matches!(
            &conn.on_binary(&encode(&client(3, subscribe("nope", 0))), &mut Fake)[..],
            [Out::Send(message)] if error_code_of(message) == Some(ErrorCode::NotFound) && message.id == 3
        ));
        assert!(matches!(
            &conn.on_binary(&encode(&client(5, Body::Request(Request { body: None }))), &mut Fake)[..],
            [Out::Send(message)] if error_code_of(message) == Some(ErrorCode::InvalidArgument)
        ));
        assert_eq!(
            conn.on_binary(&vec![0; (1 << 20) + 1], &mut Fake),
            [Out::Close(1009)]
        );
        assert_eq!(authed().on_text(), [Out::Close(1003)]);
    }

    fn table(time_unix: u64, addresses: &[&str]) -> Leases {
        Leases {
            time_unix,
            leases: addresses
                .iter()
                .map(|address| Lease {
                    lan: "lan0".into(),
                    address: (*address).into(),
                    ..Lease::default()
                })
                .collect(),
            truncated: false,
        }
    }

    fn pushed_leases(message: &ServerMsg) -> Option<Leases> {
        match &message.body {
            Some(server_msg::Body::Telemetry(Telemetry {
                topic,
                body: Some(telemetry::Body::Leases(leases)),
            })) if topic == "leases" => Some(leases.clone()),
            _ => None,
        }
    }

    /// SPEC §8.3: the whole table when subscribed and whenever a lease in it changes,
    /// coalesced as `state` is. The router's clock moves on in every table built; that alone
    /// is not a change.
    #[test]
    fn a_lease_table_is_coalesced_and_an_unchanged_one_is_not_sent_again() {
        let mut conn = authed();
        conn.push_leases(&table(1, &["192.168.1.100"]));
        assert_eq!(conn.next_out(), None, "not subscribed: dropped");
        assert_eq!(
            conn.on_binary(&encode(&client(2, subscribe("leases", 0))), &mut Fake),
            [Out::Send(ack(2))]
        );
        assert!(conn.wants(Topic::Leases));
        conn.push_leases(&table(1, &["192.168.1.100"]));
        conn.push_leases(&table(2, &["192.168.1.100", "192.168.1.101"]));
        let sent = drain(&mut conn);
        assert_eq!(sent.len(), 1, "the older one was replaced, not queued");
        assert_eq!(
            pushed_leases(&sent[0]),
            Some(table(2, &["192.168.1.100", "192.168.1.101"]))
        );
        conn.push_leases(&table(9, &["192.168.1.100", "192.168.1.101"]));
        assert_eq!(conn.next_out(), None, "the same leases at a later time");
        let mut cut = table(10, &["192.168.1.100", "192.168.1.101"]);
        cut.truncated = true;
        conn.push_leases(&cut);
        assert_eq!(drain(&mut conn).len(), 1, "that it was cut is a change");
        // Leaving and coming back starts afresh: the table as it stands is sent again.
        conn.push_leases(&table(11, &["192.168.1.102"]));
        let out = conn.on_binary(
            &encode(&client(
                3,
                Body::Unsubscribe(Unsubscribe {
                    topic: "leases".into(),
                }),
            )),
            &mut Fake,
        );
        assert_eq!(out, [Out::Send(ack(3))]);
        assert_eq!(conn.next_out(), None, "the unsent table went");
        assert_eq!(
            conn.on_binary(&encode(&client(4, subscribe("leases", 0))), &mut Fake),
            [Out::Send(ack(4))]
        );
        conn.push_leases(&table(12, &["192.168.1.102"]));
        assert_eq!(
            pushed_leases(&conn.next_out().expect("the table again")),
            Some(table(12, &["192.168.1.102"]))
        );
    }

    /// What the writer sends first when everything is waiting.
    #[test]
    fn the_leases_go_after_the_state_and_before_the_counters() {
        let mut conn =
            Conn::subscribed(&[Topic::State, Topic::Leases, Topic::Counters, Topic::Events]);
        conn.push_event(&event(1));
        conn.push_counters(&Counters::default());
        conn.push_leases(&table(1, &["192.168.1.100"]));
        conn.push_state(&State::default());
        let sent = drain(&mut conn);
        assert_eq!(sent.len(), 4);
        assert!(pushed_generation(&sent[0]).is_some());
        assert!(pushed_leases(&sent[1]).is_some());
        assert_eq!(event_number(&sent[3]), Some(1));
        assert_eq!(Topic::parse("leases").map(Topic::as_str), Some("leases"));
    }

    /// The reads of the devices are coalesced as the link counters are: the writer holds one
    /// unsent push at most, and a newer one takes its place.
    #[test]
    fn only_the_newest_traffic_waits_and_it_goes_after_the_counters() {
        let read = |monotonic_ms| Traffic {
            monotonic_ms,
            ..Traffic::default()
        };
        let pushed = |message: &ServerMsg| match &message.body {
            Some(server_msg::Body::Telemetry(Telemetry {
                topic,
                body: Some(telemetry::Body::Traffic(traffic)),
            })) => Some((topic.clone(), traffic.monotonic_ms)),
            _ => None,
        };
        let mut conn = Conn::subscribed(&[Topic::Traffic, Topic::Counters, Topic::Events]);
        conn.push_event(&event(1));
        conn.push_traffic(&read(1_000));
        conn.push_traffic(&read(2_000));
        conn.push_traffic(&read(3_000));
        conn.push_counters(&Counters::default());
        let sent = drain(&mut conn);
        assert_eq!(sent.len(), 3, "the counters, one read, the event");
        assert_eq!(pushed(&sent[0]), None);
        assert_eq!(pushed(&sent[1]), Some(("traffic".to_owned(), 3_000)));
        assert_eq!(event_number(&sent[2]), Some(1));
        assert_eq!(Topic::parse("traffic"), Some(Topic::Traffic));
        assert_eq!(Topic::Traffic.as_str(), "traffic");

        // Not subscribed, nothing is kept; unsubscribed, what waited goes.
        let mut deaf = authed();
        deaf.push_traffic(&read(1_000));
        assert_eq!(deaf.next_out(), None);
        conn.push_traffic(&read(4_000));
        let out = conn.on_binary(
            &encode(&client(
                9,
                Body::Unsubscribe(Unsubscribe {
                    topic: "traffic".into(),
                }),
            )),
            &mut Fake,
        );
        assert_eq!(out, [Out::Send(ack(9))]);
        assert_eq!(conn.next_out(), None);
    }

    #[test]
    fn unsubscribe_stops_the_pushes() {
        let mut conn = authed();
        for topic in ["state", "counters", "events"] {
            conn.on_binary(&encode(&client(2, subscribe(topic, 0))), &mut Fake);
        }
        conn.on_binary(&encode(&client(2, subscribe("state", 0))), &mut Fake);
        assert!(
            conn.wants(Topic::State) && conn.wants(Topic::Counters) && conn.wants(Topic::Events)
        );
        conn.push_state(&State::default());
        conn.push_counters(&Counters::default());
        conn.push_event(&event(1));
        let out = conn.on_binary(
            &encode(&client(
                9,
                Body::Unsubscribe(Unsubscribe {
                    topic: "state".into(),
                }),
            )),
            &mut Fake,
        );
        assert_eq!(out, [Out::Send(ack(9))]);
        let sent = drain(&mut conn);
        assert_eq!(
            sent.len(),
            2,
            "counters and the event; the unsent state went"
        );
        assert_eq!(pushed_generation(&sent[0]), None);
        conn.push_state(&State::default());
        assert_eq!(conn.next_out(), None);
    }

    #[test]
    fn a_stream_starts_subscribed_and_a_driver_that_lagged_says_data_was_lost() {
        let mut conn = Conn::subscribed(&[Topic::State, Topic::Events]);
        assert!(conn.authenticated() && conn.wants(Topic::Events) && !conn.wants(Topic::Counters));
        conn.events_lost();
        conn.push_event(&event(5));
        let sent = drain(&mut conn);
        assert_eq!(error_code_of(&sent[0]), Some(ErrorCode::DataLoss));
        assert_eq!(event_number(&sent[1]), Some(5));
        let mut deaf = Conn::subscribed(&[Topic::State]);
        deaf.events_lost();
        assert_eq!(deaf.next_out(), None);
    }

    #[test]
    fn pushes_to_a_topic_nobody_asked_for_are_dropped() {
        let mut conn = authed();
        conn.push_state(&State::default());
        conn.push_counters(&Counters::default());
        conn.push_event(&event(1));
        assert_eq!(conn.next_out(), None);
        assert_eq!(
            Topic::parse("counters").map(Topic::as_str),
            Some("counters")
        );
    }
}
