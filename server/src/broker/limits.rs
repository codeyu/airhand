//! 限速：每个来源的连接数、猜错控制码的次数、新分配的控制码、向同一台被控端发起的会话，以及每台被控端同时有几个会话。
//!
//! "来源"按网络算，不按单个地址：IPv6 按 /64（[`limiter_key`]），新分配控制码按 /48（[`registration_key`]），
//! 换个地址绕不过去。

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::Broker;
use super::lock::{Rank, Ranked};

/// 失败尝试统计窗口与上限（防暴力猜码）。
pub(super) const FAIL_WINDOW: Duration = Duration::from_secs(10 * 60);
pub(super) const FAIL_LIMIT: usize = 20;

/// 猜码的另一道限制：按 [`registration_key`] 统计。IPv6 用户手里常有一整个 /48（65536 个 /64），
/// 只按 /64 算的话换个子网就能接着猜
pub(super) const WIDE_FAIL_LIMIT: usize = 100;

/// 一个来源在 [`FAIL_WINDOW`] 内最多试错几次接入密码。比猜码宽：同一个出口后面可能有几台没改密码的设备在重试
pub(super) const DENY_LIMIT: usize = 100;

/// 一天内新分配的控制码最多是 [`super::Config::new_codes_per_ip`] 的几倍。固定控制码长期占用号段，
/// 只有短时间的限制挡不住慢慢占光
pub(super) const DAILY_CODES: usize = 3;
pub(super) const DAY: Duration = Duration::from_secs(24 * 3600);

/// 还没通过版本握手的连接最多几条：整个服务器、每个来源。
/// 过了一半就要求客户端先证明地址是真的（QUIC Retry），伪造源地址占不满名额
pub(super) const MAX_PENDING: usize = 256;
pub(super) const MAX_PENDING_PER_SOURCE: usize = 64;

/// 对端引起的日志每分钟最多几行：每个来源、整个服务器。超出的只计数
const LOG_WINDOW: Duration = Duration::from_secs(60);
const LOGS_PER_SOURCE: usize = 60;
const LOGS_TOTAL: usize = 600;

/// 一条连接的信令消息：先可以连发这么多条（控制端可能一次登记很多台离线设备），之后每秒这么多
const MSG_BURST: f64 = 256.0;
const MSG_PER_SECOND: f64 = 10.0;

/// 新分配控制码的统计窗口（上限见 [`super::Config::new_codes_per_ip`]）
pub(super) const NEW_CODE_WINDOW: Duration = Duration::from_secs(10 * 60);

/// 同一个来源向同一台被控端发起会话的统计窗口（上限见 [`super::Config::connects_per_minute`]）
pub(super) const CONNECT_WINDOW: Duration = Duration::from_secs(60);

/// 会话槽位，Drop 时自动归还。
pub(super) struct SlotGuard(Arc<AtomicUsize>);

impl SlotGuard {
    /// 预占被控端的一个会话槽位（`sessions` 是它现在的会话数）。返回槽位和占之前有几个：
    /// 超过上限时调用方直接丢掉槽位（随之归还）
    pub(super) fn take(sessions: &Arc<AtomicUsize>) -> (Self, usize) {
        let before = sessions.fetch_add(1, Ordering::AcqRel);
        (Self(sessions.clone()), before)
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// 一个来源的连接，Drop 时归还（见 [`super::Config::max_conns_per_ip`]）
pub(super) struct ConnSlot<'a> {
    conns: &'a Ranked<HashMap<IpAddr, usize>>,
    key: IpAddr,
}

impl Drop for ConnSlot<'_> {
    fn drop(&mut self) {
        let mut conns = self.conns.lock();
        if let Some(n) = conns.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                conns.remove(&self.key);
            }
        }
    }
}

/// 信令消息的令牌桶。用完了就晚一点读下一条（对端被 QUIC 流控挡住），不断开连接
pub(super) struct Pace {
    tokens: f64,
    last: Instant,
}

impl Pace {
    pub(super) fn new() -> Self {
        Self {
            tokens: MSG_BURST,
            last: Instant::now(),
        }
    }

    /// 处理一条消息之前调用
    pub(super) async fn wait(&mut self) {
        let delay = self.take(Instant::now());
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }

    fn take(&mut self, now: Instant) -> Duration {
        let gained = now.saturating_duration_since(self.last).as_secs_f64() * MSG_PER_SECOND;
        self.tokens = (self.tokens + gained).min(MSG_BURST) - 1.0;
        self.last = now;
        Duration::from_secs_f64((-self.tokens).max(0.0) / MSG_PER_SECOND)
    }
}

/// 这一分钟已经记了几行对端引起的日志
#[derive(Default)]
pub(super) struct LogBudget {
    since: Option<Instant>,
    total: usize,
    by_source: HashMap<IpAddr, usize>,
}

impl LogBudget {
    fn take(&mut self, source: IpAddr, now: Instant) -> bool {
        if self.since.is_none_or(|t| now - t >= LOG_WINDOW) {
            *self = Self {
                since: Some(now),
                ..Self::default()
            };
        }
        if self.total >= LOGS_TOTAL {
            return false;
        }
        let n = self.by_source.entry(source).or_default();
        if *n >= LOGS_PER_SOURCE {
            return false;
        }
        *n += 1;
        self.total += 1;
        true
    }
}

/// 客户端自报的名称、系统：去掉控制字符、换行和改变文字方向的字符，最多 64 个字符。
/// 它们会显示在对方的界面上，也会记进日志，不能用来伪造日志行或者冒充别的内容
pub(super) fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}' | '\u{feff}')
        })
        .take(64)
        .collect()
}

/// 日志里的控制码：只留前三位。控制码是连接凭据的一部分，日志常被收集、转发
pub(super) fn masked(code: u32) -> String {
    format!("{:03}***", code / 1000)
}

/// 按来源统计一段时间内发生了几次（猜错的次数、新分配的控制码；向同一台被控端发起的会话按来源和控制码一起算）
pub(super) struct Limiter<K = IpAddr> {
    window: Duration,
    hits: Ranked<HashMap<K, VecDeque<Instant>>>,
}

impl<K: Hash + Eq> Limiter<K> {
    pub(super) fn new(rank: Rank, window: Duration) -> Self {
        Self {
            window,
            hits: Ranked::default_with(rank),
        }
    }

    pub(super) fn count(&self, key: K) -> usize {
        let now = Instant::now();
        let mut hits = self.hits.lock();
        let Some(v) = hits.get_mut(&key) else {
            return 0;
        };
        while v.front().is_some_and(|t| now - *t >= self.window) {
            v.pop_front();
        }
        v.len()
    }

    pub(super) fn hit(&self, key: K) {
        self.hits
            .lock()
            .entry(key)
            .or_default()
            .push_back(Instant::now());
    }

    pub(super) fn cleanup(&self) {
        let now = Instant::now();
        self.hits.lock().retain(|_, v| {
            while v.front().is_some_and(|t| now - *t >= self.window) {
                v.pop_front();
            }
            !v.is_empty()
        });
    }
}

/// 新分配控制码的限量按这个来源统计：IPv6 按 /48 归并（一个用户手里通常有一整个 /56 或 /48，
/// 按 /64 算的话换个子网就绕过去了；正常使用时新分配控制码很少，归并得粗一点也不会误伤）
pub(super) fn registration_key(ip: IpAddr) -> IpAddr {
    match limiter_key(ip) {
        IpAddr::V6(v6) => {
            let mut seg = v6.segments();
            seg[3..].fill(0);
            IpAddr::V6(seg.into())
        }
        v4 => v4,
    }
}

/// IPv6 按 /64 归并，防止换地址绕过限速。
pub(super) fn limiter_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let mut seg = v6.segments();
            seg[4..].fill(0);
            IpAddr::V6(seg.into())
        }
    }
}

impl Broker {
    /// 占用来源 `key` 的一个连接名额；满了返回 `None`
    pub(super) fn admit(&self, key: IpAddr) -> Option<ConnSlot<'_>> {
        take_slot(&self.conns, key, self.cfg.max_conns_per_ip, usize::MAX)
    }

    /// 占用一个“还没通过版本握手”的名额；满了返回 `None`
    pub(super) fn begin(&self, key: IpAddr) -> Option<ConnSlot<'_>> {
        take_slot(&self.pending, key, MAX_PENDING_PER_SOURCE, MAX_PENDING)
    }

    /// 正在握手的连接多了：新来的要先证明源地址是真的
    pub(super) fn crowded(&self, key: IpAddr) -> bool {
        let pending = self.pending.lock();
        pending.get(&key).copied().unwrap_or(0) >= MAX_PENDING_PER_SOURCE / 2
            || pending.values().sum::<usize>() >= MAX_PENDING / 2
    }

    /// 来源 `ip` 引起的一行日志该不该记；不记的只计数（定时报告，见 `main.rs`）
    pub(super) fn may_log(&self, ip: IpAddr) -> bool {
        let ok = self.logs.lock().take(limiter_key(ip), Instant::now());
        if !ok {
            self.quiet.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    pub(super) fn failure_count(&self, ip: IpAddr) -> usize {
        self.failures.count(ip)
    }

    /// 来源 `ip` 猜错控制码太多次了
    pub(super) fn guessing(&self, ip: IpAddr) -> bool {
        self.failure_count(ip) >= FAIL_LIMIT
            || self.wide_failures.count(registration_key(ip)) >= WIDE_FAIL_LIMIT
    }

    pub(super) fn record_failure(&self, ip: IpAddr) {
        self.failures.hit(ip);
        self.wide_failures.hit(registration_key(ip));
    }

    /// 来源 `source`（[`registration_key`]）不能再分配新控制码了
    pub(super) fn out_of_codes(&self, source: IpAddr) -> bool {
        let limit = self.cfg.new_codes_per_ip;
        self.new_codes.count(source) >= limit
            || self.daily_codes.count(source) >= limit.saturating_mul(DAILY_CODES)
    }
}

fn take_slot(
    conns: &Ranked<HashMap<IpAddr, usize>>,
    key: IpAddr,
    per_source: usize,
    total: usize,
) -> Option<ConnSlot<'_>> {
    let mut all = conns.lock();
    if all.get(&key).copied().unwrap_or(0) >= per_source
        || (total != usize::MAX && all.values().sum::<usize>() >= total)
    {
        return None;
    }
    *all.entry(key).or_default() += 1;
    Some(ConnSlot { conns, key })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_forge_log_lines_or_reorder_text() {
        assert_eq!(
            clean("a\n2026 INFO b\r\x1b[31m\u{202e}c\u{2028}"),
            "a2026 INFO b[31mc"
        );
        // 普通名称（包括带连接符的表情）原样保留
        assert_eq!(clean("书房 👩‍💻"), "书房 👩‍💻");
        assert_eq!(clean(&"字".repeat(100)).chars().count(), 64);
        assert_eq!(masked(123_456), "123***");
    }

    #[test]
    fn messages_are_paced_after_a_burst() {
        let mut pace = Pace::new();
        let now = pace.last;
        for _ in 0..MSG_BURST as usize {
            assert!(pace.take(now).is_zero());
        }
        assert_eq!(pace.take(now), Duration::from_millis(100));
        // 闲下来之后恢复，但不超过一次连发的量
        let later = now + Duration::from_secs(3600);
        for _ in 0..MSG_BURST as usize {
            assert!(pace.take(later).is_zero());
        }
        assert!(!pace.take(later).is_zero());
    }

    #[test]
    fn logs_are_capped_per_source_and_in_total() {
        let mut logs = LogBudget::default();
        let now = Instant::now();
        let ip = |n: usize| IpAddr::from([10, 0, (n >> 8) as u8, n as u8]);
        let lines =
            |logs: &mut LogBudget, ip, now| (0..1000).filter(|_| logs.take(ip, now)).count();
        assert_eq!(lines(&mut logs, ip(0), now), LOGS_PER_SOURCE);
        let rest: usize = (1..100).map(|n| lines(&mut logs, ip(n), now)).sum();
        assert_eq!(rest, LOGS_TOTAL - LOGS_PER_SOURCE);
        assert!(logs.by_source.len() <= LOGS_TOTAL);
        assert_eq!(lines(&mut logs, ip(0), now + LOG_WINDOW), LOGS_PER_SOURCE);
    }
}
