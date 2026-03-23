# ============================================================
# 核心功能测试
# ============================================================

import sys
import time
import pytest
from pathlib import Path

# 添加项目根目录到路径
sys.path.insert(0, str(Path(__file__).parent.parent))

from malicious_site_detector.config_loader import ConfigLoader
from malicious_site_detector.utils.user_agent import UserAgentRotator
from malicious_site_detector.utils.rate_limiter import (
    TokenBucketRateLimiter,
    SlidingWindowRateLimiter,
    RateLimiterManager
)
from malicious_site_detector.utils.retry import RetryConfig, RetryManager
from malicious_site_detector.core.url_fetcher import URLNormalizer, CandidateURL


class TestURLNormalizer:
    """URL规范化器测试"""

    def test_normalize_basic(self):
        """测试基本规范化"""
        assert URLNormalizer.normalize("http://example.com/") == "http://example.com"
        assert URLNormalizer.normalize("http://EXAMPLE.COM/path") == "http://example.com/path"

    def test_extract_fragment(self):
        """测试去除fragment"""
        url = URLNormalizer.normalize("https://example.com/page#section")
        assert "#" not in url

    def test_is_valid(self):
        """测试URL验证"""
        assert URLNormalizer.is_valid("http://example.com")
        assert URLNormalizer.is_valid("https://www.example.com:8080/path")
        assert not URLNormalizer.is_valid("ftp://example.com")
        assert not URLNormalizer.is_valid("not-a-url")

    def test_get_hash(self):
        """测试哈希生成"""
        hash1 = URLNormalizer.get_hash("http://example.com")
        hash2 = URLNormalizer.get_hash("http://EXAMPLE.COM")
        assert hash1 == hash2  # 规范化后应相同

        hash3 = URLNormalizer.get_hash("http://example.com/page")
        assert hash1 != hash3  # 不同路径应不同


class TestUserAgentRotator:
    """UA轮换器测试"""

    def test_initialization(self):
        """测试初始化"""
        rotator = UserAgentRotator()
        assert rotator.count > 0

    def test_random(self):
        """测试随机获取"""
        rotator = UserAgentRotator()
        ua1 = rotator.get_random()
        ua2 = rotator.get_random()
        # 随机性可能导致相同，但多次测试概率较低
        assert ua1 is not None
        assert ua2 is not None

    def test_round_robin(self):
        """测试轮询获取"""
        rotator = UserAgentRotator()
        count = rotator.count

        # 获取所有UA
        uas = [rotator.get_next() for _ in range(count)]
        assert len(set(uas)) == count  # 应该全部不同

        # 下一轮应该回到第一个
        next_ua = rotator.get_next()
        assert next_ua == uas[0]


class TestRateLimiters:
    """速率限制器测试"""

    def test_token_bucket(self):
        """测试令牌桶"""
        limiter = TokenBucketRateLimiter(rate=10, capacity=5)

        # 应该能获取5个
        for _ in range(5):
            assert limiter.acquire()

        # 第6个应该失败（需要等待补充）
        assert not limiter.acquire()

    def test_sliding_window(self):
        """测试滑动窗口"""
        limiter = SlidingWindowRateLimiter(max_requests=3, window_size=1.0)

        # 应该能获取3个
        for _ in range(3):
            assert limiter.acquire()

        # 第4个应该失败
        assert not limiter.acquire()


class TestRetryManager:
    """重试管理器测试"""

    def test_retry_config(self):
        """测试重试配置"""
        config = RetryConfig(max_attempts=3, base_delay=0.1, jitter=False)

        assert config.max_attempts == 3
        assert config.should_retry(Exception())
        assert not config.should_retry(KeyboardInterrupt())

        # 测试延迟计算
        assert config.get_delay(1) == 0.1
        assert config.get_delay(2) == 0.2

    def test_retry_execution(self):
        """测试重试执行"""
        manager = RetryManager(RetryConfig(max_attempts=3, base_delay=0.01, jitter=False))

        call_count = 0

        def flaky_function():
            nonlocal call_count
            call_count += 1
            if call_count < 3:
                raise ValueError("Test error")
            return "success"

        # 第3次应该成功
        result = manager.execute(flaky_function)
        assert result == "success"
        assert call_count == 3


class TestCandidateURL:
    """候选URL测试"""

    def test_creation(self):
        """测试创建"""
        url = CandidateURL(
            url="https://example.com",
            source="test",
            priority=10
        )
        assert url.url == "https://example.com"
        assert url.source == "test"
        assert url.priority == 10
        assert url.discovered_at > 0


# ============================================================
# 集成测试（需要网络连接）
# ============================================================

class TestIntegration:
    """集成测试"""

    @pytest.mark.integration
    def test_network_probe(self):
        """测试网络探测"""
        from malicious_site_detector.core.network_probe import NetworkProbe

        probe = NetworkProbe()
        result = probe.probe("https://example.com")

        assert result['domain'] == "example.com"
        assert 'dns_info' in result

    @pytest.mark.integration
    def test_data_storage(self):
        """测试数据存储（需要数据库）"""
        from malicious_site_detector.core.data_storage import MySQLStorage

        # 仅在有数据库时测试
        try:
            storage = MySQLStorage()
            # 这里会实际连接数据库
            # url_id = storage.save_url_info("https://test.com")
            # assert url_id > 0
        except Exception as e:
            pytest.skip(f"数据库不可用: {e}")


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
