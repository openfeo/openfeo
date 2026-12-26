// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

//! The throttles (SPEC §7.5): which devices are held to a share of the line and until when.
//!
//! A throttle is state and not config: it is in force at the ask, with no confirm window, and
//! is kept in `/state/throttles.toml`. The [`Book`] holds them on the clock that does not jump
//! (milliseconds since the kernel booted), so a step of the wall clock moves no end; the file
//! tells time by the wall clock, because that is the one clock a restart keeps, and is written
//! again when the wall clock steps. After a restart what is left of a temporary throttle is
//! the file's end less the wall clock, and never more than it was given.
//!
//! One task owns the book. It takes asks one at a time, and for each change writes the file,
//! then publishes the facts to the World (where the reconciler turns them into caps), then
//! answers: a throttle that was answered is one a restart keeps. When the file cannot be
//! written the throttles are in force all the same, the log says so, and the file is tried
//! again until it holds what the book does.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openfeo_api::{ThrottleRefusal, Throttled, Throttler};
use openfeo_config::{StoredThrottle, Throttles, file};
use openfeo_runtime::supervise::TaskError;
use openfeo_runtime::world::WorldRx;
use openfeo_runtime::{Publisher, Supervisor, clock};
use openfeo_world::{EventDraft, HoldFact, MacAddr};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::time::Instant;
use tracing::{info, warn};

use crate::api::{Failing, Turn};
use crate::router::until;

/// Where the throttles are kept (SPEC §5.2).
pub const HOLDS_PATH: &str = "/state/throttles.toml";
/// The most devices held at once.
pub const MAX_HOLDS: usize = 256;
/// The longest a temporary throttle lasts: 720 hours.
pub const MAX_HOLD_SECS: u32 = 2_592_000;

/// The wait after the first write of the file that failed; each one after is twice the last.
const FIRST_SAVE_WAIT: Duration = Duration::from_secs(1);
/// The longest wait between two tries at a file that could not be written.
const MAX_SAVE_WAIT: Duration = Duration::from_secs(30);

/// One device's hold as the book keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Held {
    /// 1 to 99.
    percent: u8,
    /// What it was given; 0 for until it is lifted.
    secs: u32,
    /// When it ends, on the boot clock.
    ends_boot_ms: Option<u64>,
}

/// The holds and their clock; no I/O.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Book {
    held: BTreeMap<MacAddr, Held>,
}

/// Why a throttle was not made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldError {
    /// The book is full.
    Full,
    /// The task that keeps the book is gone.
    Gone,
}

impl std::fmt::Display for HoldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            HoldError::Full => "256 devices are throttled already",
            HoldError::Gone => "the router is restarting",
        })
    }
}

impl std::error::Error for HoldError {}

impl Book {
    /// What the file holds that is still running at `unix_now`, on the boot clock: an entry
    /// that ran out is dropped, one that cannot be read (its address, a percent outside 1 to
    /// 99, a group address, more than [`MAX_HOLD_SECS`], a time with no end or an end with no
    /// time) is dropped, and none is given more than its `secs`. Past [`MAX_HOLDS`] the rest
    /// are dropped.
    #[must_use]
    pub fn from_file(file: &Throttles, boot_ms: u64, unix_now: u64) -> Book {
        let mut book = Book::default();
        for entry in &file.throttles {
            let Some((mac, held)) = held_from(entry, boot_ms, unix_now) else {
                continue;
            };
            if book.held.len() < MAX_HOLDS || book.held.contains_key(&mac) {
                book.held.insert(mac, held);
            }
        }
        book
    }

    /// The book as its file, each end told by the wall clock that reads `unix_now` at
    /// `boot_ms`, to the second above.
    #[must_use]
    pub fn to_file(&self, boot_ms: u64, unix_now: u64) -> Throttles {
        let throttles = self
            .held
            .iter()
            .map(|(mac, held)| StoredThrottle {
                mac: mac.to_string(),
                percent: u32::from(held.percent),
                secs: held.secs,
                ends_unix: held
                    .ends_boot_ms
                    .map(|end| unix_now.saturating_add(end.saturating_sub(boot_ms).div_ceil(1000))),
            })
            .collect();
        Throttles { throttles }
    }

    /// Hold `mac`; a hold it already has is replaced wholly. `secs` 0 is until lifted.
    ///
    /// # Errors
    ///
    /// [`HoldError::Full`] when [`MAX_HOLDS`] other devices are held.
    pub fn hold(
        &mut self,
        mac: MacAddr,
        percent: u8,
        secs: u32,
        boot_ms: u64,
    ) -> Result<(), HoldError> {
        if self.held.len() >= MAX_HOLDS && !self.held.contains_key(&mac) {
            return Err(HoldError::Full);
        }
        let ends_boot_ms = (secs > 0).then(|| boot_ms.saturating_add(u64::from(secs) * 1000));
        self.held.insert(
            mac,
            Held {
                percent,
                secs,
                ends_boot_ms,
            },
        );
        Ok(())
    }

    /// Let `mac` go; whether it was held.
    pub fn lift(&mut self, mac: MacAddr) -> bool {
        self.held.remove(&mac).is_some()
    }

    /// Remove and name the holds whose time has passed.
    pub fn run_out(&mut self, boot_ms: u64) -> Vec<MacAddr> {
        let gone: Vec<MacAddr> = self
            .held
            .iter()
            .filter(|(_, held)| held.ends_boot_ms.is_some_and(|end| end <= boot_ms))
            .map(|(mac, _)| *mac)
            .collect();
        for mac in &gone {
            self.held.remove(mac);
        }
        gone
    }

    /// When the next hold ends, on the boot clock.
    #[must_use]
    pub fn next_end(&self) -> Option<u64> {
        self.held
            .values()
            .filter_map(|held| held.ends_boot_ms)
            .min()
    }

    /// The holds as the World carries them.
    #[must_use]
    pub fn facts(&self) -> BTreeMap<MacAddr, HoldFact> {
        self.held
            .iter()
            .map(|(mac, held)| {
                (
                    *mac,
                    HoldFact {
                        percent: held.percent,
                        ends_boot_ms: held.ends_boot_ms,
                    },
                )
            })
            .collect()
    }

    /// Whether any hold has an end, which is what a step of the wall clock makes the file
    /// wrong about.
    fn has_ends(&self) -> bool {
        self.next_end().is_some()
    }
}

/// One entry of the file as a hold, or `None` for one that ran out or cannot be read.
fn held_from(entry: &StoredThrottle, boot_ms: u64, unix_now: u64) -> Option<(MacAddr, Held)> {
    let mac: MacAddr = entry.mac.parse().ok()?;
    // The low bit of the first octet marks a group address, which no one device has.
    if mac.0[0] & 1 == 1 {
        return None;
    }
    let percent = u8::try_from(entry.percent)
        .ok()
        .filter(|percent| (1..=99).contains(percent))?;
    let ends_boot_ms = match (entry.secs, entry.ends_unix) {
        (0, None) => None,
        (secs, Some(ends_unix)) if secs > 0 && secs <= MAX_HOLD_SECS => {
            let left = ends_unix.checked_sub(unix_now).filter(|left| *left > 0)?;
            Some(boot_ms.saturating_add(left.min(u64::from(secs)) * 1000))
        }
        _ => return None,
    };
    Some((
        mac,
        Held {
            percent,
            secs: entry.secs,
            ends_boot_ms,
        },
    ))
}

/// The book the file at `path` holds, and whether the file holds an entry the book did not
/// take. An empty book when there is no file, or when it cannot be read (said at WARN: the
/// throttles it held are gone).
fn read(path: &Path, boot_ms: u64, unix_now: u64) -> (Book, bool) {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return (Book::default(), false),
        Err(err) => {
            warn!(
                "traffic: ignoring unreadable throttles {}: {err}",
                path.display()
            );
            return (Book::default(), false);
        }
    };
    match file::parse_throttles(&text) {
        Ok(throttles) => {
            let book = Book::from_file(&throttles, boot_ms, unix_now);
            let dropped = throttles.throttles.len().saturating_sub(book.held.len());
            if dropped > 0 {
                info!("traffic: {dropped} stored throttles ran out or could not be read");
            }
            (book, dropped > 0)
        }
        Err(err) => {
            warn!(
                "traffic: ignoring unreadable throttles {}: {err}",
                path.display()
            );
            (Book::default(), false)
        }
    }
}

/// The two clocks the task reads, as functions so that a test can move them.
#[derive(Clone)]
struct Clocks {
    /// Milliseconds since the kernel booted.
    boot_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// The wall clock, in seconds since the Unix epoch.
    unix: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl Clocks {
    fn real() -> Self {
        Clocks {
            boot_ms: Arc::new(clock::boot_ms),
            unix: Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |since| since.as_secs())
            }),
        }
    }

    /// Both clocks, read at one instant: the boot clock in milliseconds, the wall clock in
    /// seconds.
    fn now(&self) -> (u64, u64) {
        ((self.boot_ms)(), (self.unix)())
    }
}

/// How far the wall clock is ahead of the boot clock, in seconds.
fn lead(boot_ms: u64, unix_now: u64) -> u64 {
    unix_now.saturating_sub(boot_ms / 1000)
}

/// What one ask wants.
#[derive(Debug)]
enum Ask {
    Hold {
        mac: MacAddr,
        percent: u8,
        secs: u32,
        answer: oneshot::Sender<Result<(), HoldError>>,
    },
    Lift {
        mac: MacAddr,
        answer: oneshot::Sender<Result<(), HoldError>>,
    },
}

/// How the rest of the router asks; cheap to clone.
#[derive(Debug, Clone)]
pub struct Holds {
    asks: mpsc::Sender<Ask>,
}

impl Holds {
    /// Answers once the hold is in the file and in the World.
    ///
    /// # Errors
    ///
    /// [`HoldError::Full`] when 256 other devices are held; [`HoldError::Gone`] when the task
    /// that keeps the book is not there to answer.
    pub async fn hold(&self, mac: MacAddr, percent: u8, secs: u32) -> Result<(), HoldError> {
        let (answer, answered) = oneshot::channel();
        let ask = Ask::Hold {
            mac,
            percent,
            secs,
            answer,
        };
        self.asks.send(ask).await.map_err(|_| HoldError::Gone)?;
        answered.await.map_err(|_| HoldError::Gone)?
    }

    /// Answers once the device is out of the file and the World; a device that was not held
    /// is let go all the same.
    ///
    /// # Errors
    ///
    /// [`HoldError::Gone`] when the task that keeps the book is not there to answer.
    pub async fn lift(&self, mac: MacAddr) -> Result<(), HoldError> {
        let (answer, answered) = oneshot::channel();
        self.asks
            .send(Ask::Lift { mac, answer })
            .await
            .map_err(|_| HoldError::Gone)?;
        answered.await.map_err(|_| HoldError::Gone)?
    }
}

/// The API's way of asking (SPEC §8.3): the same task, and its refusals in the API's words.
impl Throttler for Holds {
    fn throttle(&self, mac: MacAddr, percent: u8, secs: u32) -> Throttled<'_> {
        Box::pin(async move { self.hold(mac, percent, secs).await.map_err(refusal) })
    }

    fn lift(&self, mac: MacAddr) -> Throttled<'_> {
        Box::pin(async move { Holds::lift(self, mac).await.map_err(refusal) })
    }
}

fn refusal(error: HoldError) -> ThrottleRefusal {
    match error {
        HoldError::Full => ThrottleRefusal::Full,
        HoldError::Gone => ThrottleRefusal::Unavailable,
    }
}

/// What the task keeps from one start by the supervisor to the next: the asks still waiting,
/// the book, and the wall clock's lead over the boot clock that the file's times were last
/// read or written by.
struct Keeper {
    asks: mpsc::Receiver<Ask>,
    /// False once nobody is left to ask; the holds still run out.
    asking: bool,
    book: Book,
    lead: u64,
    /// When the file is next written, while it does not hold what the book does: at once for an
    /// entry the book dropped at the start, which would otherwise be held again by a start whose
    /// clock is behind the one that wrote it, and after a wait for a write that failed.
    owed: Option<Instant>,
    /// How long the next write that fails is waited after.
    wait: Duration,
    /// Whether the last write failed.
    failing: Failing,
}

fn keeper(book: Book, owed: bool, clocks: &Clocks) -> (Holds, Arc<Mutex<Keeper>>) {
    let (asks, waiting) = mpsc::channel(16);
    let (boot_ms, unix_now) = clocks.now();
    let keeper = Keeper {
        asks: waiting,
        asking: true,
        book,
        lead: lead(boot_ms, unix_now),
        owed: owed.then(Instant::now),
        wait: FIRST_SAVE_WAIT,
        failing: Failing::default(),
    };
    (Holds { asks }, Arc::new(Mutex::new(keeper)))
}

/// Read the file (none is an empty book; one that cannot be read is too, said at WARN), put
/// the facts in the World, and run the task under the supervisor. The facts are in the World
/// when this returns, so an apply task started after it has them at its first pass.
pub fn spawn(
    supervisor: &Supervisor,
    publisher: &Arc<Publisher>,
    world: &WorldRx,
    path: PathBuf,
) -> Holds {
    let clocks = Clocks::real();
    let (holds, keeper) = open(&path, publisher, &clocks);
    let (publisher, world) = (publisher.clone(), world.clone());
    supervisor.spawn("holds", move || {
        let (keeper, publisher, world) = (keeper.clone(), publisher.clone(), world.clone());
        let (path, clocks) = (path.clone(), clocks.clone());
        async move { run(&keeper, &publisher, world, &path, &clocks).await }
    });
    holds
}

/// The book the file at `path` holds, its facts in the World, and the way to ask of it.
fn open(path: &Path, publisher: &Publisher, clocks: &Clocks) -> (Holds, Arc<Mutex<Keeper>>) {
    let (boot_ms, unix_now) = clocks.now();
    let (book, owed) = read(path, boot_ms, unix_now);
    if !book.held.is_empty() {
        info!("traffic: {} throttles kept from before", book.held.len());
        publisher.update(|world| world.holds = Arc::new(book.facts()));
    }
    keeper(book, owed, clocks)
}

/// The line a throttle's running out leaves in the log.
fn ran_out_line(mac: MacAddr) -> String {
    format!("traffic: throttle of {mac} ran out")
}

async fn run(
    keeper: &Mutex<Keeper>,
    publisher: &Publisher,
    mut world: WorldRx,
    path: &Path,
    clocks: &Clocks,
) -> Result<(), TaskError> {
    // One task at a time keeps the book: a task the supervisor starts again finds it free.
    let mut keeper = keeper.lock().await;
    loop {
        let (ends, owed) = (keeper.book.next_end(), keeper.owed);
        tokio::select! {
            ask = keeper.asks.recv(), if keeper.asking => match ask {
                Some(ask) => answer(&mut keeper, ask, publisher, path, clocks).await,
                None => keeper.asking = false,
            },
            () = sleep_to(ends, clocks) => {
                let gone = keeper.book.run_out((clocks.boot_ms)());
                if !gone.is_empty() {
                    keep(&mut keeper, publisher, path, clocks).await;
                }
                for mac in gone {
                    info!("{}", ran_out_line(mac));
                    publisher.emit(lifted(mac, "ran out"));
                }
            }
            () = until(owed) => save(&mut keeper, path, clocks).await,
            changed = world.changed() => {
                changed.map_err(|_| "world publisher gone")?;
                world.borrow_and_update();
                // The time task says each sync in the World, and SNTP's first answer on a box
                // whose clock began at the build's is a step of months: every end in the file
                // was told by the old clock, and a restart would read them by the new one.
                let (boot_ms, unix_now) = clocks.now();
                let now = lead(boot_ms, unix_now);
                if keeper.lead.abs_diff(now) > 1 {
                    if keeper.book.has_ends() {
                        save(&mut keeper, path, clocks).await;
                    } else {
                        keeper.lead = now;
                    }
                }
            }
        }
    }
}

/// Take one ask: change the book, keep it, say what happened, answer.
async fn answer(
    keeper: &mut Keeper,
    ask: Ask,
    publisher: &Publisher,
    path: &Path,
    clocks: &Clocks,
) {
    match ask {
        Ask::Hold {
            mac,
            percent,
            secs,
            answer,
        } => {
            let held = keeper.book.hold(mac, percent, secs, (clocks.boot_ms)());
            if held.is_ok() {
                keep(keeper, publisher, path, clocks).await;
                publisher.emit(
                    EventDraft::new("traffic.throttled")
                        .with("mac", mac.to_string())
                        .with("percent", percent.to_string())
                        .with("secs", secs.to_string()),
                );
            }
            // Whoever asked may have gone away; the hold stands.
            let _ = answer.send(held);
        }
        Ask::Lift { mac, answer } => {
            if keeper.book.lift(mac) {
                keep(keeper, publisher, path, clocks).await;
                publisher.emit(lifted(mac, "asked"));
            }
            let _ = answer.send(Ok(()));
        }
    }
}

fn lifted(mac: MacAddr, why: &str) -> EventDraft {
    EventDraft::new("traffic.lifted")
        .with("mac", mac.to_string())
        .with("why", why)
}

/// A changed book: into the file first, then into the World.
async fn keep(keeper: &mut Keeper, publisher: &Publisher, path: &Path, clocks: &Clocks) {
    save(keeper, path, clocks).await;
    let facts = Arc::new(keeper.book.facts());
    publisher.update(|world| world.holds = facts);
}

/// Write the file by the wall clock as it reads now. A write that fails is said and not
/// fatal: the throttles are in force without it, and it is owed again after a wait.
async fn save(keeper: &mut Keeper, path: &Path, clocks: &Clocks) {
    let (boot_ms, unix_now) = clocks.now();
    keeper.lead = lead(boot_ms, unix_now);
    let written = match file::render_throttles(&keeper.book.to_file(boot_ms, unix_now)) {
        Ok(text) => crate::state::write(path, text)
            .await
            .map_err(|err| err.to_string()),
        Err(err) => Err(err.to_string()),
    };
    if written.is_ok() {
        keeper.owed = None;
        keeper.wait = FIRST_SAVE_WAIT;
    } else {
        keeper.owed = Some(Instant::now() + keeper.wait);
        keeper.wait = (keeper.wait * 2).min(MAX_SAVE_WAIT);
    }
    match said(&keeper.failing, &written, path) {
        Some(Said::Failed(line)) => warn!("{line}"),
        Some(Said::Saved(line)) => info!("{line}"),
        None => {}
    }
}

/// What there is to say in the log of a write.
#[derive(Debug, PartialEq, Eq)]
enum Said {
    Failed(String),
    Saved(String),
}

/// The line for a write that failed after one that worked, or worked after one that failed:
/// a file that cannot be written is tried again for as long as the router is up.
fn said(failing: &Failing, written: &Result<(), String>, path: &Path) -> Option<Said> {
    let path = path.display();
    match (failing.turned(written.is_err())?, written) {
        (Turn::Began, Err(err)) => Some(Said::Failed(format!(
            "traffic: throttles not saved to {path}, trying until this log says they are: {err}"
        ))),
        (Turn::Ended, _) => Some(Said::Saved(format!(
            "traffic: throttles saved to {path} again"
        ))),
        (Turn::Began, Ok(())) => None,
    }
}

/// Until `ends` on the boot clock; never, when nothing ends.
async fn sleep_to(ends: Option<u64>, clocks: &Clocks) {
    match ends {
        Some(ends) => {
            let left = ends.saturating_sub((clocks.boot_ms)());
            tokio::time::sleep(Duration::from_millis(left)).await;
        }
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use openfeo_config::{Config, PortMap, StoredThrottle};
    use openfeo_world::World;

    use super::*;

    const A: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0xa1]);
    const B: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0xb1]);
    const YEAR: u64 = 31_536_000;
    /// A wall clock for the tests, in seconds.
    const UNIX: u64 = 1_800_000_000;

    fn device(n: u16) -> MacAddr {
        let [high, low] = n.to_be_bytes();
        MacAddr([0x02, 0, 0, 0, high, low])
    }

    fn stored(mac: &str, percent: u32, secs: u32, ends_unix: Option<u64>) -> StoredThrottle {
        StoredThrottle {
            mac: mac.to_owned(),
            percent,
            secs,
            ends_unix,
        }
    }

    #[test]
    fn a_hold_for_seconds_ends_when_they_have_passed() {
        let mut book = Book::default();
        book.hold(A, 25, 60, 10_000).unwrap();
        assert_eq!(book.next_end(), Some(70_000));
        assert_eq!(
            book.facts(),
            BTreeMap::from([(
                A,
                HoldFact {
                    percent: 25,
                    ends_boot_ms: Some(70_000)
                }
            )])
        );
        assert_eq!(book.run_out(69_999), []);
        assert_eq!(book.run_out(70_000), [A]);
        assert!(book.facts().is_empty());
        assert_eq!(book.next_end(), None);
        assert_eq!(book.run_out(u64::MAX), []);
    }

    #[test]
    fn a_hold_until_lifted_never_runs_out() {
        let mut book = Book::default();
        book.hold(A, 50, 0, 10_000).unwrap();
        assert_eq!(book.next_end(), None);
        assert_eq!(book.run_out(u64::MAX), []);
        assert_eq!(
            book.facts()[&A],
            HoldFact {
                percent: 50,
                ends_boot_ms: None
            }
        );
        assert_eq!(
            book.to_file(20_000, UNIX).throttles,
            [stored("02:00:00:00:00:a1", 50, 0, None)]
        );
        assert!(book.lift(A));
        assert!(!book.lift(A), "there is nothing left to lift");
    }

    #[test]
    fn a_new_hold_replaces_the_old_wholly() {
        let mut book = Book::default();
        book.hold(A, 25, 60, 10_000).unwrap();
        book.hold(A, 50, 0, 20_000).unwrap();
        assert_eq!(
            book.facts(),
            BTreeMap::from([(
                A,
                HoldFact {
                    percent: 50,
                    ends_boot_ms: None
                }
            )])
        );
        assert_eq!(book.run_out(u64::MAX), []);
        // And the other way: a time given to one that had none.
        book.hold(A, 10, 120, 30_000).unwrap();
        assert_eq!(book.next_end(), Some(150_000));
        assert_eq!(book.facts().len(), 1);
    }

    #[test]
    fn the_257th_is_refused_and_a_held_device_can_be_held_again() {
        let mut book = Book::default();
        for n in 0..256 {
            book.hold(device(n), 10, 0, 0).unwrap();
        }
        assert_eq!(MAX_HOLDS, 256);
        assert_eq!(book.hold(device(256), 10, 0, 0), Err(HoldError::Full));
        assert_eq!(book.facts().len(), 256);
        book.hold(device(7), 75, 60, 0).unwrap();
        assert_eq!(book.facts()[&device(7)].percent, 75);
        assert_eq!(book.facts().len(), 256);
        assert!(book.lift(device(0)));
        book.hold(device(256), 10, 0, 0).unwrap();
        assert_eq!(
            HoldError::Full.to_string(),
            "256 devices are throttled already"
        );
    }

    #[test]
    fn a_stepped_wall_clock_moves_no_end() {
        let mut book = Book::default();
        book.hold(A, 25, 3600, 10_000).unwrap();
        let early = book.to_file(20_000, UNIX);
        let late = book.to_file(20_000, UNIX + YEAR);
        assert_eq!(
            early.throttles,
            [stored("02:00:00:00:00:a1", 25, 3600, Some(UNIX + 3590))]
        );
        assert_eq!(
            late.throttles,
            [stored(
                "02:00:00:00:00:a1",
                25,
                3600,
                Some(UNIX + YEAR + 3590)
            )]
        );
        // Whichever wall clock it was written by, it runs out at the same moment of the clock
        // that does not jump.
        assert_eq!(book.clone().run_out(3_609_999), []);
        assert_eq!(book.run_out(3_610_000), [A]);
    }

    #[test]
    fn after_a_restart_what_is_left_is_never_more_than_was_given() {
        let file = Throttles {
            throttles: vec![
                // Written by a clock a year ahead of the one the router restarted with.
                stored("02:00:00:00:00:a1", 25, 7200, Some(UNIX + YEAR)),
                stored("02:00:00:00:00:b1", 50, 7200, Some(UNIX + 600)),
            ],
        };
        let book = Book::from_file(&file, 5_000, UNIX);
        assert_eq!(
            book.facts(),
            BTreeMap::from([
                (
                    A,
                    HoldFact {
                        percent: 25,
                        ends_boot_ms: Some(5_000 + 7_200_000)
                    }
                ),
                (
                    B,
                    HoldFact {
                        percent: 50,
                        ends_boot_ms: Some(5_000 + 600_000)
                    }
                ),
            ])
        );
        // What it was given is kept as it was, for the next file.
        assert_eq!(book.to_file(5_000, UNIX).throttles[1], file.throttles[1]);
    }

    #[test]
    fn one_that_ran_out_while_the_router_was_off_is_dropped() {
        let file = Throttles {
            throttles: vec![
                stored("02:00:00:00:00:a1", 25, 60, Some(UNIX)),
                stored("02:00:00:00:00:a2", 25, 60, Some(UNIX - 1)),
                stored("02:00:00:00:00:b1", 50, 0, None),
                stored("02:00:00:00:00:a3", 25, 60, Some(UNIX + 1)),
            ],
        };
        let book = Book::from_file(&file, 5_000, UNIX);
        assert_eq!(
            book.facts().keys().copied().collect::<Vec<_>>(),
            [MacAddr([0x02, 0, 0, 0, 0, 0xa3]), B]
        );
    }

    #[test]
    fn an_entry_the_file_spoils_is_left_out_and_the_rest_kept() {
        let file = Throttles {
            throttles: vec![
                stored("not-an-address", 25, 0, None),
                stored("02:00:00:00:00:01", 0, 0, None),
                stored("02:00:00:00:00:02", 100, 0, None),
                stored("02:00:00:00:00:03", 256 + 25, 0, None),
                // A group address is no device.
                stored("01:00:5e:00:00:01", 25, 0, None),
                stored("02:00:00:00:00:04", 25, MAX_HOLD_SECS + 1, Some(UNIX + 60)),
                stored("02:00:00:00:00:05", 25, 60, None),
                stored("02:00:00:00:00:06", 25, 0, Some(UNIX + 60)),
                stored("02:00:00:00:00:b1", 50, MAX_HOLD_SECS, Some(UNIX + 60)),
                stored("02:00:00:00:00:a1", 99, 0, None),
            ],
        };
        let book = Book::from_file(&file, 0, UNIX);
        assert_eq!(
            book.facts(),
            BTreeMap::from([
                (
                    A,
                    HoldFact {
                        percent: 99,
                        ends_boot_ms: None
                    }
                ),
                (
                    B,
                    HoldFact {
                        percent: 50,
                        ends_boot_ms: Some(60_000)
                    }
                ),
            ])
        );
        assert_eq!(MAX_HOLD_SECS, 30 * 24 * 3600);
    }

    /// The file is whatever was left on the flash, and the book is read from it before any
    /// task runs: a number in it that made the arithmetic overflow would stop the router at
    /// every boot.
    #[test]
    fn no_number_in_the_file_or_on_a_clock_overflows_the_book() {
        let numbers = [0, 1, 99, MAX_HOLD_SECS, MAX_HOLD_SECS + 1, u32::MAX];
        let times = [0, 1, UNIX, u64::MAX / 1000, u64::MAX - 1, u64::MAX];
        for percent in numbers {
            for secs in numbers {
                for ends_unix in times.map(Some).into_iter().chain([None]) {
                    let file = Throttles {
                        throttles: vec![stored("02:00:00:00:00:a1", percent, secs, ends_unix)],
                    };
                    for boot_ms in times {
                        for unix_now in times {
                            let mut book = Book::from_file(&file, boot_ms, unix_now);
                            let _ = book.to_file(boot_ms, unix_now);
                            let _ = book.to_file(0, unix_now);
                            let _ = book.next_end();
                            let _ = book.run_out(boot_ms);
                        }
                    }
                }
            }
        }
        let mut book = Book::default();
        book.hold(A, 99, u32::MAX, u64::MAX).unwrap();
        assert_eq!(book.next_end(), Some(u64::MAX));
        let _ = book.to_file(0, u64::MAX);
    }

    #[test]
    fn a_file_with_more_than_the_router_holds_keeps_the_first_256() {
        let file = Throttles {
            throttles: (0..300)
                .map(|n| stored(&device(n).to_string(), 10, 0, None))
                .collect(),
        };
        let book = Book::from_file(&file, 0, UNIX);
        assert_eq!(book.facts().len(), MAX_HOLDS);
        assert!(book.facts().contains_key(&device(255)));
        assert!(!book.facts().contains_key(&device(256)));
    }

    #[test]
    fn the_file_round_trips() {
        let mut book = Book::default();
        book.hold(A, 25, 60, 10_000).unwrap();
        book.hold(B, 50, 0, 10_000).unwrap();
        let text = file::render_throttles(&book.to_file(10_000, UNIX)).unwrap();
        assert!(text.contains("[[throttles]]"), "{text}");
        assert!(text.contains("mac = \"02:00:00:00:00:a1\""), "{text}");
        let read = file::parse_throttles(&text).unwrap();
        assert_eq!(Book::from_file(&read, 10_000, UNIX), book);
        // Nobody held is a file that says so, and reads back as nobody.
        let nobody = file::render_throttles(&Book::default().to_file(0, UNIX)).unwrap();
        assert_eq!(
            file::parse_throttles(&nobody).unwrap(),
            Throttles::default()
        );
        assert!(
            file::parse_throttles("bogus = 1\n").is_err(),
            "unknown keys are refused"
        );
    }

    // --- the task -------------------------------------------------------------------------

    /// The task on clocks a test moves: the boot clock is tokio's (paused, so it moves when the
    /// test sleeps) and the wall clock is that plus a lead the test can step.
    struct Rig {
        dir: tempfile::TempDir,
        path: PathBuf,
        publisher: Arc<Publisher>,
        holds: Holds,
        lead: Arc<AtomicU64>,
    }

    impl Rig {
        fn start() -> Rig {
            Rig::start_from(None)
        }

        /// As the router starts: from the file, when there is one.
        fn start_from(file: Option<&Throttles>) -> Rig {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("state").join("throttles.toml");
            if let Some(file) = file {
                std::fs::create_dir(dir.path().join("state")).unwrap();
                std::fs::write(&path, file::render_throttles(file).unwrap()).unwrap();
            }
            let (publisher, world) =
                Publisher::new(World::new(Config::default(), PortMap::default()));
            let publisher = Arc::new(publisher);
            let began = tokio::time::Instant::now();
            let boot_ms = move || 10_000 + u64::try_from(began.elapsed().as_millis()).unwrap();
            let lead = Arc::new(AtomicU64::new(UNIX));
            let clocks = Clocks {
                boot_ms: Arc::new(boot_ms),
                unix: Arc::new({
                    let lead = lead.clone();
                    move || lead.load(Ordering::Relaxed) + boot_ms() / 1000
                }),
            };
            let (holds, keeper) = open(&path, &publisher, &clocks);
            tokio::spawn({
                let (publisher, path) = (publisher.clone(), path.clone());
                async move { run(&keeper, &publisher, world, &path, &clocks).await }
            });
            Rig {
                dir,
                path,
                publisher,
                holds,
                lead,
            }
        }

        fn file(&self) -> Throttles {
            file::parse_throttles(&std::fs::read_to_string(&self.path).unwrap()).unwrap()
        }

        /// `/state` stops taking writes, for whoever runs the test: a file stands in its place.
        fn break_state(&self) {
            let state = self.dir.path().join("state");
            std::fs::rename(&state, self.dir.path().join("aside")).unwrap();
            std::fs::write(&state, "").unwrap();
        }

        /// And takes them again, with what it held before.
        fn mend_state(&self) {
            let state = self.dir.path().join("state");
            std::fs::remove_file(&state).unwrap();
            std::fs::rename(self.dir.path().join("aside"), &state).unwrap();
        }

        fn world_holds(&self) -> BTreeMap<MacAddr, HoldFact> {
            (*self.publisher.current().holds).clone()
        }

        /// Until `done` says so, a tenth of a second of the paused clock at a time.
        async fn until(&self, what: &str, done: impl Fn(&Rig) -> bool) {
            for _ in 0..100 {
                if done(self) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("never: {what}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_hold_is_in_the_file_and_the_world_before_the_ask_answers() {
        let rig = Rig::start();
        let mut events = rig.publisher.events();
        rig.holds.hold(A, 25, 3600).await.unwrap();
        assert_eq!(
            rig.file().throttles,
            [stored(
                "02:00:00:00:00:a1",
                25,
                3600,
                Some(UNIX + 10 + 3600)
            )]
        );
        assert_eq!(
            rig.world_holds(),
            BTreeMap::from([(
                A,
                HoldFact {
                    percent: 25,
                    ends_boot_ms: Some(10_000 + 3_600_000)
                }
            )])
        );
        let event = events.recv().await.unwrap();
        assert_eq!(event.topic, "traffic.throttled");
        assert_eq!(event.fields["mac"], "02:00:00:00:00:a1");
        assert_eq!(event.fields["percent"], "25");
        assert_eq!(event.fields["secs"], "3600");

        rig.holds.lift(A).await.unwrap();
        assert_eq!(rig.file().throttles, []);
        assert!(rig.world_holds().is_empty());
        let event = events.recv().await.unwrap();
        assert_eq!(event.topic, "traffic.lifted");
        assert_eq!(event.fields["mac"], "02:00:00:00:00:a1");
        assert_eq!(event.fields["why"], "asked");

        // Lifting a device that is not held succeeds, and is nothing that happened.
        rig.holds.lift(B).await.unwrap();
        assert!(events.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn the_api_asks_the_same_task() {
        let rig = Rig::start();
        let asked: &dyn Throttler = &rig.holds;
        asked.throttle(A, 25, 0).await.unwrap();
        assert_eq!(rig.world_holds()[&A].percent, 25);
        assert_eq!(
            rig.file().throttles,
            [stored("02:00:00:00:00:a1", 25, 0, None)]
        );
        asked.lift(A).await.unwrap();
        assert!(rig.world_holds().is_empty());
        // One that is not held is let go all the same.
        asked.lift(B).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_book_and_a_task_that_is_gone_are_said_in_the_apis_words() {
        let rig = Rig::start();
        let asked: &dyn Throttler = &rig.holds;
        for n in 0..256 {
            asked.throttle(device(n), 10, 0).await.unwrap();
        }
        assert_eq!(
            asked.throttle(device(256), 10, 0).await,
            Err(ThrottleRefusal::Full)
        );
        // Nobody holds the other end: the task is not there to answer.
        let (asks, _) = mpsc::channel(1);
        let gone = Holds { asks };
        assert_eq!(
            Throttler::throttle(&gone, A, 10, 0).await,
            Err(ThrottleRefusal::Unavailable)
        );
        assert_eq!(
            Throttler::lift(&gone, A).await,
            Err(ThrottleRefusal::Unavailable)
        );
    }

    /// The API refuses what is longer before it asks; were its limit the greater, the file's
    /// reader would drop at the next start a throttle the API had taken.
    #[test]
    fn the_api_takes_no_longer_a_throttle_than_the_book_keeps() {
        assert_eq!(openfeo_api::limits::MAX_THROTTLE_SECS, MAX_HOLD_SECS);
    }

    #[tokio::test(start_paused = true)]
    async fn asks_are_taken_one_at_a_time_and_the_last_stands() {
        let rig = Rig::start();
        let (first, second, third) = tokio::join!(
            rig.holds.hold(A, 25, 0),
            rig.holds.hold(A, 50, 0),
            rig.holds.lift(A),
        );
        assert_eq!((first, second, third), (Ok(()), Ok(()), Ok(())));
        assert_eq!(rig.file().throttles, []);
        assert!(rig.world_holds().is_empty());

        let (first, second) = tokio::join!(rig.holds.hold(B, 25, 0), rig.holds.hold(B, 50, 60));
        assert_eq!((first, second), (Ok(()), Ok(())));
        assert_eq!(rig.file().throttles.len(), 1);
        assert_eq!(rig.file().throttles[0].percent, 50);
        assert_eq!(rig.world_holds()[&B].percent, 50);
        assert!(rig.world_holds()[&B].ends_boot_ms.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn one_that_runs_out_is_removed_with_its_event_and_its_line() {
        let rig = Rig::start();
        rig.holds.hold(A, 25, 60).await.unwrap();
        rig.holds.hold(B, 50, 0).await.unwrap();
        let mut events = rig.publisher.events();
        tokio::time::sleep(Duration::from_secs(59)).await;
        assert_eq!(rig.world_holds().len(), 2, "a second early is too early");
        rig.until("the hold running out", |rig| rig.world_holds().len() == 1)
            .await;
        assert!(rig.world_holds().contains_key(&B));
        assert_eq!(
            rig.file().throttles,
            [stored("02:00:00:00:00:b1", 50, 0, None)]
        );
        let event = events.recv().await.unwrap();
        assert_eq!(event.topic, "traffic.lifted");
        assert_eq!(event.fields["mac"], "02:00:00:00:00:a1");
        assert_eq!(event.fields["why"], "ran out");
        assert_eq!(
            ran_out_line(A),
            "traffic: throttle of 02:00:00:00:00:a1 ran out"
        );
    }

    /// The router's clock may start behind the one the file was written by (a box with no
    /// battery starts at the build's date): an entry left in the file after it was dropped
    /// would be held again at such a start.
    #[tokio::test(start_paused = true)]
    async fn what_the_book_did_not_take_from_the_file_is_written_out_of_it() {
        let kept = stored("02:00:00:00:00:b1", 50, 3600, Some(UNIX + 10 + 600));
        let rig = Rig::start_from(Some(&Throttles {
            throttles: vec![
                stored("02:00:00:00:00:a1", 25, 60, Some(UNIX - 5)),
                stored("not-an-address", 25, 0, None),
                kept.clone(),
            ],
        }));
        assert_eq!(
            rig.world_holds(),
            BTreeMap::from([(
                B,
                HoldFact {
                    percent: 50,
                    ends_boot_ms: Some(10_000 + 600_000)
                }
            )]),
            "in the World before any task has run"
        );
        rig.until("the file holding what the book holds", |rig| {
            rig.file().throttles == [kept.clone()]
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_file_the_book_took_whole_is_left_as_it_was() {
        let file = Throttles {
            throttles: vec![stored("02:00:00:00:00:b1", 50, 3600, Some(UNIX + 10 + 600))],
        };
        let rig = Rig::start_from(Some(&file));
        let modified = std::fs::metadata(&rig.path).unwrap().modified().unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(
            std::fs::metadata(&rig.path).unwrap().modified().unwrap(),
            modified
        );
        assert_eq!(rig.file(), file);
    }

    #[tokio::test(start_paused = true)]
    async fn a_step_is_written_to_the_file() {
        let rig = Rig::start();
        rig.holds.hold(A, 25, 3600).await.unwrap();
        let before = rig.file().throttles[0].ends_unix.unwrap();
        // A change of the World with the wall clock where it was writes nothing.
        let modified = std::fs::metadata(&rig.path).unwrap().modified().unwrap();
        rig.publisher.update(|_| {});
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            std::fs::metadata(&rig.path).unwrap().modified().unwrap(),
            modified
        );
        assert_eq!(rig.file().throttles[0].ends_unix, Some(before));

        // SNTP's first answer: the wall clock is a year on, and the World says so.
        rig.lead.fetch_add(YEAR, Ordering::Relaxed);
        rig.publisher.update(|_| {});
        rig.until("the file written by the new clock", |rig| {
            rig.file().throttles[0].ends_unix == Some(before + YEAR)
        })
        .await;
        // The end itself, on the clock that does not jump, is where it was.
        assert_eq!(rig.world_holds()[&A].ends_boot_ms, Some(10_000 + 3_600_000));
    }

    /// A lift whose write failed would come back at the next restart, and a throttle until
    /// lifted would be lost: the file is written again until it holds what the book does.
    #[tokio::test(start_paused = true)]
    async fn a_write_that_failed_is_tried_until_the_file_holds_what_the_book_does() {
        let rig = Rig::start();
        rig.holds.hold(A, 25, 0).await.unwrap();
        rig.break_state();
        // What was asked is in force all the same, and the ask is answered.
        rig.holds.lift(A).await.unwrap();
        rig.holds.hold(B, 50, 0).await.unwrap();
        assert_eq!(rig.world_holds().keys().collect::<Vec<_>>(), [&B]);
        tokio::time::sleep(Duration::from_secs(300)).await;
        rig.mend_state();
        assert_eq!(
            rig.file().throttles[0].mac,
            "02:00:00:00:00:a1",
            "as it was"
        );
        tokio::time::sleep(MAX_SAVE_WAIT + Duration::from_secs(1)).await;
        assert_eq!(
            rig.file().throttles,
            [stored("02:00:00:00:00:b1", 50, 0, None)]
        );
        // Written, it is left alone.
        let modified = std::fs::metadata(&rig.path).unwrap().modified().unwrap();
        tokio::time::sleep(MAX_SAVE_WAIT * 3).await;
        assert_eq!(
            std::fs::metadata(&rig.path).unwrap().modified().unwrap(),
            modified
        );
    }

    /// A `/state` that takes no writes is said when that begins and when it ends, not at every
    /// try: half a minute apart, for as long as the router is up, they would fill the log.
    #[test]
    fn a_file_that_cannot_be_written_is_said_once_and_so_is_its_end() {
        let failing = Failing::default();
        let refused = || Err::<(), _>("No space left on device".to_owned());
        let path = Path::new(HOLDS_PATH);
        assert_eq!(said(&failing, &Ok(()), path), None);
        assert_eq!(
            said(&failing, &refused(), path),
            Some(Said::Failed(
                "traffic: throttles not saved to /state/throttles.toml, trying until this log \
                 says they are: No space left on device"
                    .to_owned()
            ))
        );
        assert_eq!(said(&failing, &refused(), path), None);
        assert_eq!(
            said(&failing, &Ok(()), path),
            Some(Said::Saved(
                "traffic: throttles saved to /state/throttles.toml again".to_owned()
            ))
        );
        assert_eq!(said(&failing, &Ok(()), path), None);
    }

    #[test]
    fn a_file_that_cannot_be_read_is_an_empty_book() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("throttles.toml");
        assert_eq!(
            read(&path, 0, UNIX),
            (Book::default(), false),
            "no file at all"
        );
        std::fs::write(
            &path,
            "[[throttles]]\nmac = \"02:00:00:00:00:a1\"\npercent = ",
        )
        .unwrap();
        assert_eq!(
            read(&path, 0, UNIX),
            (Book::default(), false),
            "a file cut short"
        );
        std::fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
        assert_eq!(read(&path, 0, UNIX), (Book::default(), false), "not text");
        std::fs::write(
            &path,
            "[[throttles]]\nmac = \"02:00:00:00:00:a1\"\npercent = 25\nsecs = 0\n",
        )
        .unwrap();
        assert_eq!(read(&path, 0, UNIX).0.facts().len(), 1, "and one that can");
    }
}
