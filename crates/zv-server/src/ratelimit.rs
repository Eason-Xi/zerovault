use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::ApiError;

#[derive(Debug, Clone)]
struct WindowEntry {
    count: u32,
    window_start: Instant,
}

/// 基于滑动/固定时间窗口的内存速率限制器（按 IP 与目标账号双维度保护认证入口）
#[derive(Debug)]
pub struct RateLimiter {
    max_requests: u32,
    window: Duration,
    buckets: Mutex<HashMap<String, WindowEntry>>,
}

impl RateLimiter {
    pub fn new(max_requests_per_min: u32) -> Self {
        Self {
            max_requests: max_requests_per_min.max(1),
            window: Duration::from_secs(60),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// 检查给定限流键是否超限；若未超限则计数 +1
    pub fn check_key(&self, key: &str) -> Result<(), ApiError> {
        let now = Instant::now();
        let mut map = self
            .buckets
            .lock()
            .map_err(|_| ApiError::internal("rate limiter lock poisoned"))?;

        // 惰性清理过期桶，防止长期运行内存增长
        if map.len() > 10_000 {
            map.retain(|_, v| now.duration_since(v.window_start) < self.window);
        }

        let entry = map.entry(key.to_string()).or_insert_with(|| WindowEntry {
            count: 0,
            window_start: now,
        });

        let elapsed = now.duration_since(entry.window_start);
        if elapsed >= self.window {
            entry.count = 1;
            entry.window_start = now;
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
        Ok(())
    }

    /// 同时校验客户端 IP 与规范化邮箱（如有）
    pub fn check_auth(&self, route_tag: &str, ip: &str, email: Option<&str>) -> Result<(), ApiError> {
        self.check_key(&format!("{route_tag}:ip:{ip}"))?;
        if let Some(em) = email {
            self.check_key(&format!("{route_tag}:email:{em}"))?;
        }
        Ok(())
    }
}
