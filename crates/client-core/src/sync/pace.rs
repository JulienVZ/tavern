// SPDX-License-Identifier: AGPL-3.0-or-later

//! The pace of the engine's requests (ADR 0019, task 10b, decision 2): at
//! most [`REQUESTS`] in any [`WINDOW`] (the instance allows 30 in 10
//! seconds, and closes a connection beyond), the wait of `RATE_LIMITED`
//! respected, and by priority: commits and messages first, then reads, then
//! `AckMessages`, then `AckWelcome`.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

/// Requests allowed in any [`WINDOW`].
pub(crate) const REQUESTS: usize = 25;
/// The window of [`REQUESTS`].
pub(crate) const WINDOW: Duration = Duration::from_secs(10);

/// What a request is, by priority, highest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Priority {
    /// `SubmitCommit`, `SendMessage`, `ReportUnjoinable`.
    Write = 0,
    /// `FetchMessages`, `FetchGroupInfo`, the barrier.
    Read = 1,
    /// `AckMessages`.
    AckMessages = 2,
    /// `AckWelcome`.
    AckWelcome = 3,
}

#[derive(Debug)]
struct Slots {
    /// When each request of the window left.
    sent: VecDeque<Instant>,
    /// Requests waiting, by priority.
    waiting: [usize; 4],
    /// No request before this (`RATE_LIMITED`).
    blocked_until: Option<Instant>,
}

/// Shared by every request of the engine.
#[derive(Debug)]
pub(crate) struct Pace {
    slots: Mutex<Slots>,
    changed: Notify,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            slots: Mutex::new(Slots {
                sent: VecDeque::with_capacity(REQUESTS),
                waiting: [0; 4],
                blocked_until: None,
            }),
            changed: Notify::new(),
        }
    }
}

impl Pace {
    /// Waits for the turn of a request of `priority`, and takes it.
    pub(crate) async fn turn(&self, priority: Priority) {
        let index = priority as usize;
        let mut registered = false;
        loop {
            let notified = self.changed.notified();
            let wake = {
                let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
                let now = Instant::now();
                while slots.sent.front().is_some_and(|sent| *sent + WINDOW <= now) {
                    slots.sent.pop_front();
                }
                if slots.blocked_until.is_some_and(|until| until <= now) {
                    slots.blocked_until = None;
                }
                let before = slots.waiting[..index].iter().any(|waiting| *waiting > 0);
                if slots.blocked_until.is_none() && slots.sent.len() < REQUESTS && !before {
                    slots.sent.push_back(now);
                    if registered {
                        slots.waiting[index] -= 1;
                    }
                    drop(slots);
                    // Another may take the next free slot.
                    self.changed.notify_waiters();
                    return;
                }
                if !registered {
                    slots.waiting[index] += 1;
                    registered = true;
                }
                let full = (slots.sent.len() >= REQUESTS)
                    .then(|| slots.sent.front().map(|sent| *sent + WINDOW))
                    .flatten();
                match (slots.blocked_until, full) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (a, b) => a.or(b),
                }
            };
            match wake {
                Some(at) => {
                    tokio::select! {
                        () = tokio::time::sleep_until(at) => {}
                        () = notified => {}
                    }
                }
                None => notified.await,
            }
        }
    }

    /// The instance answered `RATE_LIMITED`: nothing before `retry_after`.
    pub(crate) fn wait(&self, retry_after: Duration) {
        let until = Instant::now() + retry_after;
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.blocked_until = Some(slots.blocked_until.map_or(until, |at| at.max(until)));
        drop(slots);
        self.changed.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "tests panic on failure"
    )]

    use std::sync::Arc;

    use super::*;

    /// Never more than 25 requests in any 10 seconds, however many wait.
    #[tokio::test(start_paused = true)]
    async fn never_more_than_the_limit_in_a_window() {
        let pace = Arc::new(Pace::default());
        let times = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for _ in 0..80 {
            let (pace, times) = (Arc::clone(&pace), Arc::clone(&times));
            tasks.push(tokio::spawn(async move {
                pace.turn(Priority::Read).await;
                times.lock().unwrap().push(Instant::now());
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let mut times = times.lock().unwrap().clone();
        times.sort();
        assert_eq!(times.len(), 80);
        for (i, start) in times.iter().enumerate() {
            let within = times[i..]
                .iter()
                .take_while(|time| **time < *start + WINDOW)
                .count();
            assert!(within <= REQUESTS, "{within} requests within a window");
        }
        // And no slower than the limit allows: 80 requests in 4 windows.
        assert!(*times.last().unwrap() - times[0] < WINDOW * 4);
    }

    /// Once the window is full, the waiting requests go by priority.
    #[tokio::test(start_paused = true)]
    async fn waiting_requests_go_by_priority() {
        let pace = Arc::new(Pace::default());
        for _ in 0..REQUESTS {
            pace.turn(Priority::Read).await;
        }
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for priority in [
            Priority::AckWelcome,
            Priority::AckMessages,
            Priority::Read,
            Priority::Write,
        ] {
            let (pace, order) = (Arc::clone(&pace), Arc::clone(&order));
            tasks.push(tokio::spawn(async move {
                pace.turn(priority).await;
                order.lock().unwrap().push(priority);
            }));
            tokio::task::yield_now().await;
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(
            *order.lock().unwrap(),
            [
                Priority::Write,
                Priority::Read,
                Priority::AckMessages,
                Priority::AckWelcome
            ]
        );
    }

    /// `RATE_LIMITED`: nothing before its wait.
    #[tokio::test(start_paused = true)]
    async fn a_rate_limit_holds_every_request() {
        let pace = Pace::default();
        let start = Instant::now();
        pace.wait(Duration::from_secs(3));
        pace.turn(Priority::Write).await;
        assert!(Instant::now() - start >= Duration::from_secs(3));
        // A shorter wait after it does not shorten it.
        pace.wait(Duration::from_secs(5));
        pace.wait(Duration::from_secs(1));
        let start = Instant::now();
        pace.turn(Priority::Write).await;
        assert!(Instant::now() - start >= Duration::from_secs(5));
    }
}
