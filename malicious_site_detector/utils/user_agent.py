# ============================================================
# 用户代理(User-Agent)轮换器
# 提供随机或轮询的User-Agent选择，支持多种浏览器类型
# ============================================================

import random
import threading
from typing import List, Optional
from ..config_loader import get_config
from .logging import get_logger

logger = get_logger(__name__)


class UserAgentRotator:
    """
    User-Agent轮换器 - 支持随机选择和轮询策略
    提供线程安全的UA选择功能
    """

    def __init__(self, user_agents: Optional[List[str]] = None):
        """
        初始化UA轮换器

        Args:
            user_agents: UA列表，默认从配置文件读取
        """
        self.config = get_config()
        crawler_config = self.config.crawler

        # 从配置或参数获取UA列表
        self.user_agents = user_agents or crawler_config.get(
            'user_agents',
            [
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
            ]
        )

        self._index = 0
        self._lock = threading.Lock()

        if not self.user_agents:
            raise ValueError("User-Agent列表为空")

        logger.info(f"UserAgentRotator初始化完成，包含 {len(self.user_agents)} 个UA")

    def get_random(self) -> str:
        """
        随机获取一个User-Agent

        Returns:
            随机的User-Agent字符串
        """
        return random.choice(self.user_agents)

    def get_next(self) -> str:
        """
        轮询获取下一个User-Agent

        Returns:
            下一个User-Agent字符串
        """
        with self._lock:
            ua = self.user_agents[self._index]
            self._index = (self._index + 1) % len(self.user_agents)
            return ua

    def get(self, strategy: str = "random") -> str:
        """
        根据策略获取User-Agent

        Args:
            strategy: 选择策略，"random" 或 "round_robin"

        Returns:
            User-Agent字符串
        """
        if strategy == "random":
            return self.get_random()
        elif strategy == "round_robin":
            return self.get_next()
        else:
            return self.get_random()

    @property
    def count(self) -> int:
        """获取UA列表长度"""
        return len(self.user_agents)
