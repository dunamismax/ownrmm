//! A stage of a connection's life that only so many may be in at once.
//!
//! A client can hold the server at three points without being served: before a request's headers have
//! arrived, while its body is arriving, and after an upgrade that has not been completed. Each has a deadline,
//! which bounds how long one client holds one place. A [`Room`] bounds how many places there are: one room
//! for each of those stages, on each listener (`docs/security.md`, section 6).
//!
//! **When a room is full, the one that has been in it longest gives way.** The server cannot tell a slow
//! client from a new one that is about to be quick, but it can tell which has had the most time. A real
//! request is through each stage in milliseconds, so the one that gives way is whoever is holding a place:
//! a new request is never refused, and never waits, because others hold the stage. Giving way is cheap to
//! do: the connection is closed, or its request is answered `503`.
//!
//! A room remembers one entry for each place and one more while it makes room, so its memory is bounded by
//! its size.

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use crate::entropy::Clock;
use crate::log::{Log, Value};
use crate::state::Listener;

/// How often, at most, the log says that a room was full and something gave way.
const LOG_EVERY_MS: u64 = 10_000;

/// Which stage a room bounds. The name is what the log shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Waiting for a request's headers: a new connection, or one that is idle between requests.
    Headers,
    /// A request whose headers were accepted and whose body has not all arrived.
    Body,
    /// A connection that was upgraded and has not completed what the upgrade was for.
    Upgrade,
}

impl Stage {
    fn name(self) -> &'static str {
        match self {
            Self::Headers => "headers",
            Self::Body => "body",
            Self::Upgrade => "upgrade",
        }
    }
}

struct Seat {
    gave_way: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

struct Inside {
    /// The number the next to enter gets. Numbers only grow, so the smallest inside has been there longest.
    next: u64,
    seated: BTreeMap<u64, Arc<Seat>>,
}

/// One stage on one listener, with a fixed number of places.
pub struct Room {
    stage: Stage,
    listener: &'static str,
    places: usize,
    inside: Mutex<Inside>,
    log: Log,
    clock: Clock,
    /// How many gave way since the last log line about it.
    gave_way: AtomicU64,
    /// Cumulative monotonic count of displacements since process start (never reset; `MT-316`, `P6.3b`).
    total_gave_way: AtomicU64,
    /// When that line was written, on the monotonic clock. Zero is never.
    logged_ms: AtomicU64,
}

impl std::fmt::Debug for Room {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Room")
            .field("stage", &self.stage)
            .field("listener", &self.listener)
            .field("places", &self.places)
            .finish_non_exhaustive()
    }
}

impl Room {
    /// A room with `places` places, and never fewer than one.
    #[must_use]
    pub fn new(stage: Stage, listener: Listener, places: usize, log: Log, clock: Clock) -> Arc<Self> {
        Self::new_named(stage, listener.name(), places, log, clock)
    }

    /// A room with an explicit static listener label (`MT-315` loopback metrics listener).
    #[must_use]
    pub fn new_named(stage: Stage, listener: &'static str, places: usize, log: Log, clock: Clock) -> Arc<Self> {
        Arc::new(Self {
            stage,
            listener,
            places: places.max(1),
            inside: Mutex::new(Inside { next: 0, seated: BTreeMap::new() }),
            log,
            clock,
            gave_way: AtomicU64::new(0),
            total_gave_way: AtomicU64::new(0),
            logged_ms: AtomicU64::new(0),
        })
    }

    /// Takes a place. If that makes one more than the room holds, whoever has been inside longest is told to
    /// give way and no longer counts.
    #[must_use]
    pub fn enter(self: &Arc<Self>) -> Place {
        let seat = Arc::new(Seat { gave_way: AtomicBool::new(false), waker: Mutex::new(None) });
        let (number, displaced) = {
            let mut inside = self.inside.lock().unwrap_or_else(PoisonError::into_inner);
            let number = inside.next;
            inside.next = inside.next.wrapping_add(1);
            inside.seated.insert(number, seat.clone());
            let displaced = if inside.seated.len() > self.places { inside.seated.pop_first() } else { None };
            (number, displaced)
        };
        if let Some((_, displaced)) = displaced {
            displaced.gave_way.store(true, Ordering::Release);
            let waker = displaced.waker.lock().unwrap_or_else(PoisonError::into_inner).take();
            if let Some(waker) = waker {
                waker.wake();
            }
            self.note();
        }
        Place { room: self.clone(), number, seat }
    }

    /// How many are inside now.
    #[must_use]
    pub fn occupied(&self) -> usize {
        self.inside.lock().unwrap_or_else(PoisonError::into_inner).seated.len()
    }

    /// Cumulative number of connections/requests displaced from this room since process start (`MT-316`).
    #[must_use]
    pub fn total_gave_way(&self) -> u64 {
        self.total_gave_way.load(Ordering::Relaxed)
    }

    /// Counts one that gave way, and says so in the log at most once in [`LOG_EVERY_MS`]: whoever fills a
    /// room must not be able to fill the log with it.
    fn note(&self) {
        self.gave_way.fetch_add(1, Ordering::Relaxed);
        self.total_gave_way.fetch_add(1, Ordering::Relaxed);
        // Zero means "never", so the first is logged at once.
        let now = self.clock.monotonic_ms().max(1);
        let last = self.logged_ms.load(Ordering::Relaxed);
        let due = last == 0 || now.saturating_sub(last) >= LOG_EVERY_MS;
        if due && self.logged_ms.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            self.log.warn(
                "stage_full",
                &[
                    ("listener", Value::Text(self.listener)),
                    ("stage", Value::Text(self.stage.name())),
                    ("places", Value::Number(u64::try_from(self.places).unwrap_or(u64::MAX))),
                    ("gave_way", Value::Number(self.gave_way.swap(0, Ordering::Relaxed))),
                ],
            );
        }
    }
}

/// A place in a [`Room`], held until it is dropped.
pub struct Place {
    room: Arc<Room>,
    number: u64,
    seat: Arc<Seat>,
}

impl std::fmt::Debug for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Place").field("room", &self.room).field("number", &self.number).finish_non_exhaustive()
    }
}

impl Place {
    /// Ready once this place has been told to give way, and the task that asked is woken when that happens.
    pub fn poll_gave_way(&self, context: &mut Context<'_>) -> Poll<()> {
        if self.seat.gave_way.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        *self.seat.waker.lock().unwrap_or_else(PoisonError::into_inner) = Some(context.waker().clone());
        // It may have been told between the check and the waker being left: look again.
        if self.seat.gave_way.load(Ordering::Acquire) { Poll::Ready(()) } else { Poll::Pending }
    }

    /// Waits until this place is told to give way, which may be never.
    pub async fn gave_way(&self) {
        poll_fn(|context| self.poll_gave_way(context)).await;
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.room.inside.lock().unwrap_or_else(PoisonError::into_inner).seated.remove(&self.number);
    }
}

#[cfg(test)]
mod tests {
    use std::task::Wake;

    use super::*;
    use crate::log::Captured;

    fn room(places: usize) -> (Arc<Room>, Arc<Captured>) {
        let (log, captured) = Log::captured();
        (Room::new(Stage::Body, Listener::Agent, places, log, Clock::start()), captured)
    }

    struct Woken(AtomicU64);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn told(place: &Place) -> bool {
        let waker = Waker::from(Arc::new(Woken(AtomicU64::new(0))));
        place.poll_gave_way(&mut Context::from_waker(&waker)).is_ready()
    }

    #[test]
    fn a_room_holds_its_places_and_the_longest_inside_gives_way_to_one_more() {
        let (room, _) = room(3);
        let first = room.enter();
        let second = room.enter();
        let third = room.enter();
        assert_eq!(room.occupied(), 3);
        assert!(!told(&first) && !told(&second) && !told(&third));

        // One more than it holds: the first in gives way, and the room is at its size again.
        let fourth = room.enter();
        assert_eq!(room.occupied(), 3);
        assert!(told(&first));
        assert!(!told(&second) && !told(&third) && !told(&fourth));

        // A place that is given back is free: the next to enter displaces nobody.
        drop(third);
        assert_eq!(room.occupied(), 2);
        let fifth = room.enter();
        assert_eq!(room.occupied(), 3);
        assert!(!told(&second) && !told(&fourth) && !told(&fifth));

        // Then the longest inside is the second, and after it the fourth.
        let sixth = room.enter();
        assert!(told(&second) && !told(&fourth));
        let _seventh = room.enter();
        assert!(told(&fourth) && !told(&fifth) && !told(&sixth));
        assert_eq!(room.occupied(), 3);

        // One that gave way and is then dropped takes nobody's place with it.
        drop(first);
        drop(second);
        assert_eq!(room.occupied(), 3);
    }

    #[test]
    fn whoever_waits_on_a_place_is_woken_when_it_gives_way_and_not_before() {
        let (room, _) = room(1);
        let woken = Arc::new(Woken(AtomicU64::new(0)));
        let waker = Waker::from(woken.clone());
        let mut context = Context::from_waker(&waker);

        let first = room.enter();
        assert!(first.poll_gave_way(&mut context).is_pending());
        assert_eq!(woken.0.load(Ordering::Relaxed), 0);
        let second = room.enter();
        assert_eq!(woken.0.load(Ordering::Relaxed), 1, "the first was woken once, when the second came in");
        assert!(first.poll_gave_way(&mut context).is_ready());
        // And it stays told.
        assert!(first.poll_gave_way(&mut context).is_ready());
        assert!(second.poll_gave_way(&mut context).is_pending());
        assert_eq!(woken.0.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_room_of_no_places_still_holds_one() {
        let (room, _) = room(0);
        let first = room.enter();
        assert!(!told(&first));
        let _second = room.enter();
        assert!(told(&first));
        assert_eq!(room.occupied(), 1);
    }

    #[test]
    fn a_full_room_is_one_line_in_the_log_however_many_give_way() {
        let (room, captured) = room(2);
        let mut held = Vec::new();
        for _ in 0..500 {
            held.push(room.enter());
        }
        assert_eq!(room.occupied(), 2);
        assert_eq!(held.iter().filter(|place| told(place)).count(), 498);
        assert_eq!(room.total_gave_way(), 498);
        let lines = captured.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        let line: serde_json::Value = serde_json::from_str(&lines[0]).expect("one JSON object");
        assert_eq!(
            (&line["event"], &line["level"], &line["listener"], &line["stage"], &line["places"], &line["gave_way"]),
            (&"stage_full".into(), &"warn".into(), &"agent".into(), &"body".into(), &2.into(), &1.into())
        );
    }
}
