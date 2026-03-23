# ============================================================
# 速率限制器 - 支持令牌桶和滑动窗口两种算法
# 用于控制请求频率，避免被目标网站封禁
# ============================================================

import time
import asyncio
import threading
from typing import Dict, Optional
from collections import deque
from ..config_loader import get_config
from .logging import get_logger

logger = get_logger(__name__)


class TokenBucketRateLimiter:
    """
    令牌桶算法速率限制器
    - 令牌以固定速率添加到桶中
    - 每个请求消耗一个令牌
    - 桶满时新令牌被丢弃
    """

    def __init__(self, rate: float, capacity: int):
        """
        初始化令牌桶

        Args:
            rate: 令牌生成速率（个/秒）
            capacity: 桶容量
        """
        self.rate = rate
        self.capacity = capacity
        self.tokens = capacity
        self.last_update = time.time()
        self._lock = threading.Lock()

    def _refill(self):
        """补充令牌"""
        now = time.time()
        elapsed = now - self.last_update
        # 根据时间流逝补充令牌
        new_tokens = elapsed * self.rate
        self.tokens = min(self.capacity, self.tokens + new_tokens)
        self.last_update = now

    def acquire(self, tokens: int = 1) -> bool:
        """
        尝试获取令牌

        Args:
            tokens: 需要获取的令牌数量

        Returns:
            是否成功获取
        """
        with self._lock:
            self._refill()
            if self.tokens >= tokens:
                self.tokens -= tokens
                return True
            return False

    def wait_for_token(self, tokens: int = 1, timeout: Optional[float] = None) -> bool:
        """
        等待直到获取到令牌

        Args:
            tokens: 需要获取的令牌数量
            timeout: 最大等待时间（秒）

        Returns:
            是否成功获取（超时返回False）
        """
        start_time = time.time()
        while True:
            if self.acquire(tokens):
                return True
            if timeout is not None:
                elapsed = time.time() - start_time
                if elapsed >= timeout:
                    return False
            time.sleep(0.01)  # 避免忙等待


class SlidingWindowRateLimiter:
    """
    滑动窗口算法速率限制器
    - 记录每个时间窗口内的请求数
    - 使用更平滑的限流效果
    """

    def __init__(self, max_requests: int, window_size: float):
        """
        初始化滑动窗口限流器

        Args:
            max_requests: 时间窗口内最大请求数
            window_size: 时间窗口大小（秒）
        """
        self.max_requests = max_requests
        self.window_size = window_size
        self.requests = deque()
        self._lock = threading.Lock()

    def _clean_old_requests(self):
        """清理过期的请求记录"""
        now = time.time()
        cutoff = now - self.window_size
        # 移除窗口外的请求
        while self.requests and self.requests[0] < cutoff:
            self.requests.popleft()

    def is_allowed(self) -> bool:
        """
        检查是否允许请求

        Returns:
            是否允许
        """
        with self._lock:
            self._clean_old_requests()
            return len(self.requests) < self.max_requests

    def record_request(self):
        """记录一次请求"""
        with self._lock:
            self.requests.append(time.time())

    def acquire(self) -> bool:
        """
        尝试获取请求许可

        Returns:
            是否成功
        """
        if self.is_allowed():
            self.record_request()
            return True
        return False

    def wait_for_slot(self, timeout: Optional[float] = None) -> bool:
        """
        等待直到获得请求许可

        Args:
            timeout: 最大等待时间（秒）

        Returns:
            是否成功获取（超时返回False）
        """
        start_time = time.time()
        while True:
            if self.acquire():
                return True
            if timeout is not None:
                elapsed = time.time() - start_time
                if elapsed >= timeout:
                    return False
            time.sleep(0.05)


class RateLimiterManager:
    """
    速率限制管理器
    - 支持全局限流和分域名限流
    - 支持令牌桶和滑动窗口两种算法
    """

    def __init__(self):
        """初始化速率限制管理器"""
        self.config = get_config()
        rate_config = self.config.crawler.get('rate_limit', {})

        self.enabled = rate_config.get('enabled', True)
        self.global_rps = rate_config.get('requests_per_second', 10)
        self.per_domain_rps = rate_config.get('per_domain_rps', 2)
        self.algorithm = rate_config.get('algorithm', 'sliding_window')

        # 全局限流器
        self.global_limiter = self._create_limiter(self.global_rps)

        # 分域名限流器字典
        self.domain_limiters: Dict[str, SlidingWindowRateLimiter] = {}
        self._domain_lock = threading.Lock()

        logger.info(
            f"RateLimiterManager初始化完成: 算法={self.algorithm}, "
            f"全局={self.global_rps}rps, 域名={self.per_domain_rps}rps"
        )

    def _create_limiter(self, rps: float):
        """
        创建限流器实例

        Args:
            rps: 每秒请求数

        Returns:
            限流器实例
        """
        if self.algorithm == 'token_bucket':
            return TokenBucketRateLimiter(rate=rps, capacity=int(rps))
        else:
            return SlidingWindowRateLimiter(max_requests=int(rps), window_size=1.0)

    def get_domain_limiter(self, domain: str) -> SlidingWindowRateLimiter:
        """
        获取或创建域名限流器

        Args:
            domain: 域名

        Returns:
            域名限流器
        """
        with self._domain_lock:
            if domain not in self.domain_limiters:
                self.domain_limiters[domain] = self._create_limiter(self.per_domain_rps)
            return self.domain_limiters[domain]

    def acquire(self, domain: str) -> bool:
        """
        请求许可

        Args:
            domain: 目标域名

        Returns:
            是否获得许可
        """
        if not self.enabled:
            return True

        # 先检查全局限流
        if not self.global_limiter.acquire():
            logger.debug(f"全局限流触发，等待许可")
            self.global_limiter.wait_for_slot(timeout=5.0)

        # 检查域名限流
        domain_limiter = self.get_domain_limiter(domain)
        if not domain_limiter.acquire():
            logger.debug(f"域名 {domain} 限流触发，等待许可")
            return domain_limiter.wait_for_slot(timeout=5.0)

        return True

    async def async_acquire(self, domain: str) -> bool:
        """
        异步请求许可

        Args:
            domain: 目标域名

        Returns:
            是否获得许可
        """
        if not self.enabled:
            return True

        # 使用异步锁避免阻塞
        while True:
            if self.acquire(domain):
                return True
            await asyncio.sleep(0.1)


# 全局实例
_rate_limiter: Optional[RateLimiterManager] = None


def get_rate_limiter() -> RateLimiterManager:
    """获取全局速率限制管理器"""
    global _rate_limiter
    if _rate_limiter is None:
        _rate_limiter = RateLimiterManager()
    return _rate_limiter
