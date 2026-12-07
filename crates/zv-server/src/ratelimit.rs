use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::ApiError;

/// 单池默认最大桶容量，防止随机键灌满内存引发 OOM 与全表扫描 DoS
pub const DEFAULT_MAX_BUCKETS: usize = 50_000;

#[derive(Debug, Clone)]
struct WindowEntry {
    count: u32,
    window_start: Instant,
}

#[derive(Debug)]
struct LimiterState {
    entries: HashMap<String, WindowEntry>,
    order: VecDeque<(String, Instant)>,
}

impl LimiterState {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn check_and_record(
        &mut self,
        key: &str,
        max_requests: u32,
        max_buckets: usize,
        window: Duration,
    ) -> Result<(), ApiError> {
        let now = Instant::now();

        // 惰性从队列头弹出至多 16 个已过期条目（均摊 O(1)）
        for _ in 0..16 {
            let Some((front_key, front_ts)) = self.order.front() else {
                break;
            };
            if now.duration_since(*front_ts) < window {
                break;
            }
            let front_key = front_key.clone();
            let front_ts = *front_ts;
            self.order.pop_front();
            if self
                .entries
                .get(&front_key)
                .is_some_and(|e| e.window_start == front_ts)
            {
                self.entries.remove(&front_key);
            }
        }

        if let Some(entry) = self.entries.get_mut(key) {
            let elapsed = now.duration_since(entry.window_start);
            if elapsed >= window {
                entry.count = 1;
                entry.window_start = now;
                self.order.push_back((key.to_string(), now));
                return Ok(());
            }
            if entry.count >= max_requests {
                let remaining = window.saturating_sub(elapsed).as_secs().max(1);
                return Err(ApiError::too_many_requests(
                    remaining,
                    "请求过于频繁，请稍后再试",
                ));
            }
            entry.count += 1;
            return Ok(());
        }

        // 若桶数达到硬上限，优先驱逐已过期或单次噪声桶（count <= 1），保护活跃高计数/已封禁桶免遭冲刷绕过
        while self.entries.len() >= max_buckets {
            let mut evicted = false;
            let mut protected = Vec::new();

            for _ in 0..32 {
                let Some((cand_key, cand_ts)) = self.order.pop_front() else {
                    break;
                };
                let Some(existing) = self.entries.get(&cand_key) else {
                    continue;
                };
                if existing.window_start != cand_ts {
                    continue;
                }
                let is_expired = now.duration_since(existing.window_start) >= window;
                if is_expired || existing.count <= 1 {
                    self.entries.remove(&cand_key);
                    evicted = true;
                    break;
                }
                protected.push((cand_key, cand_ts));
            }

            for item in protected {
                self.order.push_back(item);
            }

            if !evicted {
                // 全池均为高频活跃桶时的硬容量保底驱逐
                let Some((evict_key, evict_ts)) = self.order.pop_front() else {
                    self.entries.clear();
                    break;
                };
                if self
                    .entries
                    .get(&evict_key)
                    .is_some_and(|e| e.window_start == evict_ts)
                {
                    self.entries.remove(&evict_key);
                }
                break;
            }
        }

        self.entries.insert(
            key.to_string(),
            WindowEntry {
                count: 1,
                window_start: now,
            },
        );
        self.order.push_back((key.to_string(), now));
        Ok(())
    }
}

/// 双池物理隔离有界速率限制器（IP 池与账户主体池相互独立，杜绝跨维度缓存冲刷绕过）
#[derive(Debug)]
pub struct RateLimiter {
    max_requests: u32,
    max_buckets: usize,
    window: Duration,
    ip_state: Mutex<LimiterState>,
    subject_state: Mutex<LimiterState>,
}

impl RateLimiter {
    pub fn new(max_requests_per_min: u32) -> Self {
        Self::with_capacity(max_requests_per_min, DEFAULT_MAX_BUCKETS)
    }

    pub fn with_capacity(max_requests_per_min: u32, max_buckets: usize) -> Self {
        Self {
            max_requests: max_requests_per_min.max(1),
            max_buckets: max_buckets.max(16),
            window: Duration::from_secs(60),
            ip_state: Mutex::new(LimiterState::new()),
            subject_state: Mutex::new(LimiterState::new()),
        }
    }

    /// 检查给定通用/IP 限流键是否超限；若未超限则计数 +1
    pub fn check_key(&self, key: &str) -> Result<(), ApiError> {
        let mut st = self
            .ip_state
            .lock()
            .map_err(|_| ApiError::internal("rate limiter ip lock poisoned"))?;
        st.check_and_record(key, self.max_requests, self.max_buckets, self.window)
    }

    /// 检查给定账户主体（邮箱 / user_id）限流键是否超限（独立于 IP 池）
    pub fn check_subject_key(&self, key: &str) -> Result<(), ApiError> {
        let mut st = self
            .subject_state
            .lock()
            .map_err(|_| ApiError::internal("rate limiter subject lock poisoned"))?;
        st.check_and_record(key, self.max_requests, self.max_buckets, self.window)
    }

    /// 返回当前 IP 池活跃桶数量（供监控与测试断言有界性）
    pub fn active_bucket_count(&self) -> usize {
        self.ip_state.lock().map(|s| s.entries.len()).unwrap_or(0)
    }

    /// 返回当前主体池活跃桶数量
    pub fn active_subject_bucket_count(&self) -> usize {
        self.subject_state
            .lock()
            .map(|s| s.entries.len())
            .unwrap_or(0)
    }

    /// 同时校验客户端 IP 池与可选目标主体池（Email 或 user_id）
    pub fn check_auth(&self, route_tag: &str, ip: &str, subject: Option<&str>) -> Result<(), ApiError> {
        self.check_key(&format!("{route_tag}:ip:{ip}"))?;
        if let Some(sub) = subject {
            self.check_subject_key(&format!("{route_tag}:sub:{sub}"))?;
        }
        Ok(())
    }
}
