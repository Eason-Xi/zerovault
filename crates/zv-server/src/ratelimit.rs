use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::ApiError;

/// 默认最大桶容量，防止随机键灌满内存引发 OOM 与全表扫描 DoS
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

/// 有界内存固定时间窗口速率限制器（均摊 O(1) 过期与容量淘汰）
#[derive(Debug)]
pub struct RateLimiter {
    max_requests: u32,
    max_buckets: usize,
    window: Duration,
    state: Mutex<LimiterState>,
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
            state: Mutex::new(LimiterState {
                entries: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    /// 检查给定限流键是否超限；若未超限则计数 +1
    pub fn check_key(&self, key: &str) -> Result<(), ApiError> {
        let now = Instant::now();
        let mut st = self
            .state
            .lock()
            .map_err(|_| ApiError::internal("rate limiter lock poisoned"))?;

        // 惰性从队列头弹出至多 16 个已过期条目（均摊 O(1)）
        for _ in 0..16 {
            let Some((front_key, front_ts)) = st.order.front() else {
                break;
            };
            if now.duration_since(*front_ts) < self.window {
                break;
            }
            let front_key = front_key.clone();
            let front_ts = *front_ts;
            st.order.pop_front();
            if st
                .entries
                .get(&front_key)
                .is_some_and(|e| e.window_start == front_ts)
            {
                st.entries.remove(&front_key);
            }
        }

        if let Some(entry) = st.entries.get_mut(key) {
            let elapsed = now.duration_since(entry.window_start);
            if elapsed >= self.window {
                entry.count = 1;
                entry.window_start = now;
                st.order.push_back((key.to_string(), now));
                return Ok(());
            }
            if entry.count >= self.max_requests {
                let remaining = self.window.saturating_sub(elapsed).as_secs().max(1);
                return Err(ApiError::too_many_requests(
                    remaining,
                    "请求过于频繁，请稍后再试",
                ));
            }
            entry.count += 1;
            return Ok(());
        }

        // 若桶数达到硬上限，按 FIFO 驱逐最老的有效或过期条目
        while st.entries.len() >= self.max_buckets {
            let Some((evict_key, evict_ts)) = st.order.pop_front() else {
                st.entries.clear();
                break;
            };
            if st
                .entries
                .get(&evict_key)
                .is_some_and(|e| e.window_start == evict_ts)
            {
                st.entries.remove(&evict_key);
            }
        }

        st.entries.insert(
            key.to_string(),
            WindowEntry {
                count: 1,
                window_start: now,
            },
        );
        st.order.push_back((key.to_string(), now));
        Ok(())
    }

    /// 返回当前活跃桶数量（供监控与测试断言有界性）
    pub fn active_bucket_count(&self) -> usize {
        self.state.lock().map(|s| s.entries.len()).unwrap_or(0)
    }

    /// 同时校验客户端 IP 与可选目标主体键（Email 或 user_id）
    pub fn check_auth(&self, route_tag: &str, ip: &str, subject: Option<&str>) -> Result<(), ApiError> {
        self.check_key(&format!("{route_tag}:ip:{ip}"))?;
        if let Some(sub) = subject {
            self.check_key(&format!("{route_tag}:sub:{sub}"))?;
        }
        Ok(())
    }
}
