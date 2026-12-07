// SPDX-License-Identifier: AGPL-3.0-or-later

//! The pace of the engine's requests (ADR 0019, task 10b, decision 2; the
//! final review of 10b): a bucket of [`CAPACITY`] tokens refilled at
//! [`REFILL_PER_SECOND`] (the instance allows 3 a second with a burst of 60,
//! per device, and closes a connection beyond), the wait of `RATE_LIMITED`
//! respected, and by priority: commits and messages first, then reads, then
//! `AckMessages`, then `AckWelcome`. The acknowledgements leave only while
//! [`RESERVE`] tokens are left after them: a replay of Welcomes never
//! empties the bucket before a message typed meanwhile.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

/// Tokens of the bucket at most: requests that may leave at once.
pub(crate) const CAPACITY: f64 = 25.0;
/// Tokens added each second.
pub(crate) const REFILL_PER_SECOND: f64 = 2.5;
/// Tokens the acknowledgements leave to the requests above them.
pub(crate) const RESERVE: f64 = 5.0;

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

impl Priority {
    /// The tokens a request of this priority needs to find: one, and the
    /// reserve for an acknowledgement.
    fn needs(self) -> f64 {
        match self {
            Self::Write | Self::Read => 1.0,
            Self::AckMessages | Self::AckWelcome => 1.0 + RESERVE,
        }
    }
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    /// When `tokens` was last refilled.
    at: Instant,
    /// Requests waiting, by priority.
    waiting: [usize; 4],
    /// No request before this (`RATE_LIMITED`).
    blocked_until: Option<Instant>,
}

impl Bucket {
    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + elapsed * REFILL_PER_SECOND).min(CAPACITY);
        self.at = now;
    }
}

/// Shared by every request of the engine.
#[derive(Debug)]
pub(crate) struct Pace {
    bucket: Mutex<Bucket>,
    changed: Notify,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            bucket: Mutex::new(Bucket {
                tokens: CAPACITY,
                at: Instant::now(),
                waiting: [0; 4],
                blocked_until: None,
            }),
            changed: Notify::new(),
        }
    }
}

impl Pace {
    /// Waits for the turn of a request of `priority`, and takes its token.
    pub(crate) async fn turn(&self, priority: Priority) {
        let index = priority as usize;
        let needs = priority.needs();
        let mut registered = false;
        loop {
            let notified = self.changed.notified();
            let wake = {
                let mut bucket = self.bucket.lock().unwrap_or_else(PoisonError::into_inner);
                let now = Instant::now();
                bucket.refill(now);
                if bucket.blocked_until.is_some_and(|until| until <= now) {
                    bucket.blocked_until = None;
                }
                let before = bucket.waiting[..index].iter().any(|waiting| *waiting > 0);
                if bucket.blocked_until.is_none() && bucket.tokens >= needs && !before {
                    bucket.tokens -= 1.0;
                    if registered {
                        bucket.waiting[index] -= 1;
                    }
                    drop(bucket);
                    // Another may take the next token.
                    self.changed.notify_waiters();
                    return;
                }
                if !registered {
                    bucket.waiting[index] += 1;
                    registered = true;
                }
                let refilled = now
                    + Duration::from_secs_f64(
                        ((needs - bucket.tokens).max(0.0) / REFILL_PER_SECOND).max(0.001),
                    );
                Some(
                    bucket
                        .blocked_until
                        .map_or(refilled, |until| until.max(refilled)),
                )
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
        let mut bucket = self.bucket.lock().unwrap_or_else(PoisonError::into_inner);
        bucket.blocked_until = Some(bucket.blocked_until.map_or(until, |at| at.max(until)));
        drop(bucket);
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

    async fn times_of(pace: &Arc<Pace>, count: usize, priority: Priority) -> Vec<Instant> {
        let times = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for _ in 0..count {
            let (pace, times) = (Arc::clone(pace), Arc::clone(&times));
            tasks.push(tokio::spawn(async move {
                pace.turn(priority).await;
                times.lock().unwrap().push(Instant::now());
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let mut times = times.lock().unwrap().clone();
        times.sort();
        times
    }

    /// 25 at once, then one every 400 ms: never more than 25 + 2.5 t in any
    /// t seconds (the instance: 60 + 3 t), and no slower.
    #[tokio::test(start_paused = true)]
    async fn the_bucket_lets_a_burst_then_its_refill() {
        let pace = Arc::new(Pace::default());
        let start = Instant::now();
        let times = times_of(&pace, 80, Priority::Read).await;
        assert_eq!(times.len(), 80);
        assert!(
            times[24] - start < Duration::from_millis(1),
            "a burst of 25"
        );
        assert!(times[25] - start >= Duration::from_millis(399));
        for (i, first) in times.iter().enumerate() {
            for (j, last) in times.iter().enumerate().skip(i) {
                let allowed = CAPACITY + (*last - *first).as_secs_f64() * REFILL_PER_SECOND;
                assert!(((j - i + 1) as f64) <= allowed + 1e-6, "{i}..{j}");
            }
        }
        // 55 after the burst, at 2.5 a second: 22 seconds.
        assert!(*times.last().unwrap() - start <= Duration::from_millis(22_100));
    }

    /// The acknowledgements leave 5 tokens: a message comes at once while
    /// a replay acknowledges.
    #[tokio::test(start_paused = true)]
    async fn acknowledgements_keep_a_reserve() {
        let pace = Arc::new(Pace::default());
        let acks = {
            let pace = Arc::clone(&pace);
            tokio::spawn(async move { times_of(&pace, 100, Priority::AckWelcome).await })
        };
        tokio::time::sleep(Duration::from_secs(3)).await;
        let typed = Instant::now();
        pace.turn(Priority::Write).await;
        assert!(
            Instant::now() - typed < Duration::from_millis(1),
            "a token left"
        );
        let acks = acks.await.unwrap();
        // 20 at once, then at the refill's pace.
        assert!(acks[19] - acks[0] < Duration::from_millis(1));
        assert!(acks[20] - acks[0] >= Duration::from_millis(399));
    }

    /// Once the bucket is empty, the waiting requests go by priority.
    #[tokio::test(start_paused = true)]
    async fn waiting_requests_go_by_priority() {
        let pace = Arc::new(Pace::default());
        for _ in 0..25 {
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
