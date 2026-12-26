use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const FREE_FAILURES: u32 = 5;
const MAX_DELAY_SECS: u64 = 60;
const FORGET_AFTER: Duration = Duration::from_mins(15);
const MAX_ENTRIES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    Basic,
    Login,
}

struct Entry {
    failures: u32,
    last: Instant,
    blocked_until: Option<Instant>,
}

#[derive(Default)]
pub struct LoginThrottle {
    entries: Mutex<HashMap<(Scope, IpAddr), Entry>>,
}

fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || {
                let [a, b, c, d, ..] = v6.segments();
                IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
            },
            IpAddr::V4,
        ),
    }
}

fn delay(failures: u32) -> Option<Duration> {
    let extra = failures.checked_sub(FREE_FAILURES)?;
    let secs = 1_u64
        .checked_shl(extra)
        .unwrap_or(MAX_DELAY_SECS)
        .min(MAX_DELAY_SECS);
    Some(Duration::from_secs(secs))
}

impl LoginThrottle {
    fn lock(&self) -> MutexGuard<'_, HashMap<(Scope, IpAddr), Entry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub fn blocked(&self, scope: Scope, ip: IpAddr) -> Option<Duration> {
        self.blocked_at(scope, ip, Instant::now())
    }

    fn blocked_at(&self, scope: Scope, ip: IpAddr, now: Instant) -> Option<Duration> {
        self.lock()
            .get(&(scope, client_key(ip)))?
            .blocked_until?
            .checked_duration_since(now)
            .filter(|left| !left.is_zero())
    }

    pub fn attempt(&self, scope: Scope, ip: IpAddr) -> Result<(), Duration> {
        self.attempt_at(scope, ip, Instant::now())
    }

    fn attempt_at(&self, scope: Scope, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        let key = (scope, client_key(ip));
        let mut entries = self.lock();
        if entries.len() >= MAX_ENTRIES && !entries.contains_key(&key) {
            entries.retain(|_, entry| now.saturating_duration_since(entry.last) < FORGET_AFTER);
            if entries.len() >= MAX_ENTRIES
                && let Some(oldest) = entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last)
                    .map(|(key, _)| *key)
            {
                entries.remove(&oldest);
            }
        }
        let entry = entries.entry(key).or_insert(Entry {
            failures: 0,
            last: now,
            blocked_until: None,
        });
        if let Some(left) = entry
            .blocked_until
            .and_then(|until| until.checked_duration_since(now))
            .filter(|left| !left.is_zero())
        {
            return Err(left);
        }
        if now.saturating_duration_since(entry.last) >= FORGET_AFTER {
            entry.failures = 0;
        }
        entry.failures = entry.failures.saturating_add(1);
        entry.last = now;
        entry.blocked_until = delay(entry.failures).and_then(|wait| now.checked_add(wait));
        drop(entries);
        Ok(())
    }

    pub fn success(&self, scope: Scope, ip: IpAddr) {
        self.lock().remove(&(scope, client_key(ip)));
    }

    pub fn refund(&self, scope: Scope, ip: IpAddr) {
        if let Some(entry) = self.lock().get_mut(&(scope, client_key(ip))) {
            entry.failures = entry.failures.saturating_sub(1);
            entry.blocked_until = None;
        }
    }
}

#[derive(Clone)]
pub struct LoginGuard {
    throttle: Arc<LoginThrottle>,
    ip: IpAddr,
}

impl LoginGuard {
    #[must_use]
    pub fn new(throttle: Arc<LoginThrottle>, ip: Option<IpAddr>) -> Self {
        Self {
            throttle,
            ip: ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        }
    }

    #[must_use]
    pub fn blocked(&self, scope: Scope) -> Option<Duration> {
        self.throttle.blocked(scope, self.ip)
    }

    pub fn attempt(&self, scope: Scope) -> Result<(), Duration> {
        self.throttle.attempt(scope, self.ip)
    }

    pub fn success(&self, scope: Scope) {
        self.throttle.success(scope, self.ip);
    }

    pub fn refund(&self, scope: Scope) {
        self.throttle.refund(scope, self.ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    #[test]
    fn repeated_failures_wait_longer_up_to_a_cap() {
        let throttle = LoginThrottle::default();
        let mut now = Instant::now();
        for _ in 0..FREE_FAILURES {
            throttle.attempt_at(Scope::Login, IP, now).unwrap();
        }
        let mut waits = Vec::new();
        for _ in 0..8 {
            let wait = throttle.attempt_at(Scope::Login, IP, now).unwrap_err();
            waits.push(wait.as_secs());
            now += wait;
            throttle.attempt_at(Scope::Login, IP, now).unwrap();
        }
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60]);
    }

    #[test]
    fn other_clients_and_scopes_are_not_blocked() {
        let throttle = LoginThrottle::default();
        for _ in 0..FREE_FAILURES {
            throttle.attempt(Scope::Login, IP).unwrap();
        }
        assert!(throttle.blocked(Scope::Login, IP).is_some());
        assert!(throttle.blocked(Scope::Basic, IP).is_none());
        let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        assert!(throttle.blocked(Scope::Login, other).is_none());
        throttle.success(Scope::Login, IP);
        assert!(throttle.blocked(Scope::Login, IP).is_none());
    }

    #[test]
    fn ipv6_clients_share_their_network_prefix() {
        let throttle = LoginThrottle::default();
        for host in 1..=5 {
            let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, host));
            throttle.attempt(Scope::Login, ip).unwrap();
        }
        let next = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 9));
        assert!(throttle.blocked(Scope::Login, next).is_some());
    }

    #[test]
    fn failures_are_forgotten_and_the_table_stays_bounded() {
        let throttle = LoginThrottle::default();
        let now = Instant::now();
        for _ in 0..FREE_FAILURES {
            throttle.attempt_at(Scope::Login, IP, now).unwrap();
        }
        let later = now + FORGET_AFTER;
        throttle.attempt_at(Scope::Login, IP, later).unwrap();
        assert!(throttle.blocked_at(Scope::Login, IP, later).is_none());
        for index in 0..5000_u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(index));
            throttle.attempt_at(Scope::Login, ip, later).unwrap();
        }
        assert!(throttle.lock().len() <= MAX_ENTRIES);
    }
}
