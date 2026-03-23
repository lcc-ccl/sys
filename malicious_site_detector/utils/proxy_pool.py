# ============================================================
# 代理池模块
# 提供代理IP的加载、验证、轮换和动态管理功能
# 支持从文件或API加载代理，支持多种轮换策略
# ============================================================

import time
import random
import threading
import requests
from typing import List, Optional, Dict, Any, Tuple
from urllib.parse import urlparse
from dataclasses import dataclass, field
from ..config_loader import get_config
from .logging import get_logger
from .rate_limiter import get_rate_limiter

logger = get_logger(__name__)


@dataclass
class Proxy:
    """
    代理信息数据类
    封装单个代理的所有属性
    """
    protocol: str          # 协议类型 (http/https/socks5)
    host: str               # 代理主机
    port: int               # 代理端口
    username: Optional[str] = None  # 认证用户名
    password: Optional[str] = None  # 认证密码
    last_check: float = 0  # 上次验证时间
    failure_count: int = 0 # 连续失败次数
    success_count: int = 0 # 成功次数
    avg_response_time: float = 0  # 平均响应时间
    is_valid: bool = True  # 是否有效

    @property
    def address(self) -> str:
        """获取代理地址字符串"""
        return f"{self.protocol}://{self.host}:{self.port}"

    @property
    def auth_address(self) -> str:
        """获取带认证的代理地址"""
        if self.username and self.password:
            return f"{self.protocol}://{self.username}:{self.password}@{self.host}:{self.port}"
        return self.address

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            'protocol': self.protocol,
            'host': self.host,
            'port': self.port,
            'username': self.username,
            'password': self.password,
            'last_check': self.last_check,
            'failure_count': self.failure_count,
            'success_count': self.success_count,
            'avg_response_time': self.avg_response_time,
            'is_valid': self.is_valid
        }


class ProxyValidator:
    """
    代理验证器
    负责检测代理的有效性和响应速度
    """

    def __init__(self, test_url: str = "http://httpbin.org/ip", timeout: int = 10):
        """
        初始化验证器

        Args:
            test_url: 验证用的测试URL
            timeout: 超时时间（秒）
        """
        self.test_url = test_url
        self.timeout = timeout

    def validate(self, proxy: Proxy) -> Tuple[bool, float]:
        """
        验证代理是否可用

        Args:
            proxy: 代理对象

        Returns:
            (是否有效, 响应时间)
        """
        start_time = time.time()
        proxies = {
            'http': proxy.auth_address,
            'https': proxy.auth_address
        }

        try:
            response = requests.get(
                self.test_url,
                proxies=proxies,
                timeout=self.timeout,
                allow_redirects=False
            )
            elapsed = time.time() - start_time

            if response.status_code == 200:
                return True, elapsed
            return False, elapsed

        except requests.exceptions.RequestException as e:
            elapsed = time.time() - start_time
            logger.debug(f"代理 {proxy.address} 验证失败: {e}")
            return False, elapsed


class ProxyPool:
    """
    代理池管理器
    核心功能：
    - 从文件或API加载代理
    - 自动验证代理有效性
    - 支持多种轮换策略
    - 动态更新代理状态
    """

    def __init__(self):
        """初始化代理池"""
        self.config = get_config()
        proxy_config = self.config.proxy

        self.enabled = proxy_config.get('enabled', True)
        self.pool_type = proxy_config.get('pool_type', 'file')
        self.proxy_file = proxy_config.get('proxy_file', 'proxies.txt')
        self.rotation_strategy = proxy_config.get('rotation_strategy', 'random')

        # 验证配置
        validation_config = proxy_config.get('validation', {})
        self.validation_enabled = validation_config.get('enabled', True)
        self.test_url = validation_config.get('test_url', 'http://httpbin.org/ip')
        self.test_timeout = validation_config.get('timeout', 10)
        self.test_interval = validation_config.get('test_interval', 300)
        self.max_failures = validation_config.get('max_failures', 3)

        # 代理列表
        self._proxies: List[Proxy] = []
        self._lock = threading.Lock()

        # 当前索引（用于轮询策略）
        self._current_index = 0

        # 验证器
        self._validator = ProxyValidator(self.test_url, self.test_timeout)

        # 上次验证时间
        self._last_validation = 0

        # 如果启用，加载代理
        if self.enabled:
            self.load_proxies()

        logger.info(f"ProxyPool初始化完成: 策略={self.rotation_strategy}, 代理数={len(self._proxies)}")

    def load_proxies(self) -> int:
        """
        加载代理列表

        Returns:
            加载的代理数量
        """
        if self.pool_type == 'file':
            return self._load_from_file()
        elif self.pool_type == 'api':
            return self._load_from_api()
        elif self.pool_type == 'mixed':
            count = self._load_from_file()
            count += self._load_from_api()
            return count
        return 0

    def _parse_proxy_line(self, line: str) -> Optional[Proxy]:
        """
        解析代理行

        支持格式：
        - protocol://host:port
        - protocol://user:pass@host:port
        """
        line = line.strip()
        if not line or line.startswith('#'):
            return None

        try:
            # 处理带认证的代理
            if '@' in line:
                # protocol://user:pass@host:port
                auth_part, address_part = line.split('@')
                protocol = auth_part.split('://')[0]
                user, password = auth_part.split('://')[1].split(':')
                host, port = address_part.split(':')
            else:
                # protocol://host:port
                protocol_host_port = line.split('://')[1]
                parts = protocol_host_port.rsplit(':', 1)
                host = parts[0]
                port = int(parts[1])
                protocol = line.split('://')[0]
                user = password = None

            return Proxy(
                protocol=protocol,
                host=host,
                port=port,
                username=user,
                password=password
            )
        except Exception as e:
            logger.warning(f"解析代理行失败: {line}, 错误: {e}")
            return None

    def _load_from_file(self) -> int:
        """从文件加载代理"""
        count = 0
        try:
            with open(self.proxy_file, 'r', encoding='utf-8') as f:
                for line in f:
                    proxy = self._parse_proxy_line(line)
                    if proxy:
                        self._proxies.append(proxy)
                        count += 1
            logger.info(f"从文件加载了 {count} 个代理")
        except FileNotFoundError:
            logger.warning(f"代理文件不存在: {self.proxy_file}")
        except Exception as e:
            logger.error(f"加载代理文件失败: {e}")

        return count

    def _load_from_api(self) -> int:
        """
        从API加载代理
        子类可重写此方法实现自定义API
        """
        # 示例实现，实际使用时需要根据具体API定制
        logger.warning("从API加载代理需要子类实现")
        return 0

    def validate_proxies(self) -> int:
        """
        验证所有代理的有效性

        Returns:
            有效代理数量
        """
        if not self.validation_enabled:
            return len(self._proxies)

        valid_count = 0
        now = time.time()

        with self._lock:
            for proxy in self._proxies:
                is_valid, response_time = self._validator.validate(proxy)

                proxy.last_check = now
                proxy.avg_response_time = (
                    (proxy.avg_response_time * proxy.success_count + response_time)
                    / (proxy.success_count + 1)
                )

                if is_valid:
                    proxy.failure_count = 0
                    proxy.success_count += 1
                    proxy.is_valid = True
                    valid_count += 1
                else:
                    proxy.failure_count += 1
                    if proxy.failure_count >= self.max_failures:
                        proxy.is_valid = False
                        logger.warning(f"代理 {proxy.address} 已失效（连续失败{proxy.failure_count}次）")

        self._last_validation = now
        logger.info(f"代理验证完成: 有效={valid_count}, 总计={len(self._proxies)}")
        return valid_count

    def get_proxy(self, domain: Optional[str] = None) -> Optional[Proxy]:
        """
        获取一个可用代理

        Args:
            domain: 目标域名（用于粘性IP策略）

        Returns:
            代理对象，如果无可用代理返回None
        """
        if not self.enabled:
            return None

        with self._lock:
            # 过滤有效代理
            valid_proxies = [p for p in self._proxies if p.is_valid]

            if not valid_proxies:
                # 尝试重新验证
                self.validate_proxies()
                valid_proxies = [p for p in self._proxies if p.is_valid]

                if not valid_proxies:
                    logger.warning("没有可用的代理")
                    return None

            # 根据策略选择代理
            if self.rotation_strategy == 'random':
                return random.choice(valid_proxies)
            elif self.rotation_strategy == 'round_robin':
                proxy = valid_proxies[self._current_index]
                self._current_index = (self._current_index + 1) % len(valid_proxies)
                return proxy
            elif self.rotation_strategy == 'sticky':
                # 粘性IP：同一域名使用同一代理
                if domain:
                    # 简单的哈希策略
                    hash_val = hash(domain)
                    index = hash_val % len(valid_proxies)
                    return valid_proxies[index]
                return random.choice(valid_proxies)
            else:
                return random.choice(valid_proxies)

    def mark_success(self, proxy: Proxy):
        """
        标记代理成功

        Args:
            proxy: 成功的代理
        """
        with self._lock:
            proxy.failure_count = 0
            proxy.success_count += 1

    def mark_failure(self, proxy: Proxy):
        """
        标记代理失败

        Args:
            proxy: 失败的代理
        """
        with self._lock:
            proxy.failure_count += 1
            if proxy.failure_count >= self.max_failures:
                proxy.is_valid = False
                logger.warning(f"代理 {proxy.address} 已失效")

    def add_proxy(self, proxy: Proxy):
        """
        添加代理到池中

        Args:
            proxy: 代理对象
        """
        with self._lock:
            # 检查是否已存在
            for existing in self._proxies:
                if existing.host == proxy.host and existing.port == proxy.port:
                    logger.debug(f"代理已存在: {proxy.address}")
                    return

            self._proxies.append(proxy)
            logger.info(f"添加新代理: {proxy.address}")

    def remove_proxy(self, proxy: Proxy):
        """
        从池中移除代理

        Args:
            proxy: 代理对象
        """
        with self._lock:
            if proxy in self._proxies:
                self._proxies.remove(proxy)
                logger.info(f"移除代理: {proxy.address}")

    def get_statistics(self) -> Dict[str, Any]:
        """
        获取代理池统计信息

        Returns:
            统计信息字典
        """
        with self._lock:
            total = len(self._proxies)
            valid = len([p for p in self._proxies if p.is_valid])
            invalid = total - valid

            total_success = sum(p.success_count for p in self._proxies)
            total_failure = sum(p.failure_count for p in self._proxies)

            return {
                'total': total,
                'valid': valid,
                'invalid': invalid,
                'total_success': total_success,
                'total_failure': total_failure,
                'strategy': self.rotation_strategy,
                'last_validation': self._last_validation
            }


# 全局代理池实例
_proxy_pool: Optional[ProxyPool] = None


def get_proxy_pool() -> ProxyPool:
    """获取全局代理池"""
    global _proxy_pool
    if _proxy_pool is None:
        _proxy_pool = ProxyPool()
    return _proxy_pool
