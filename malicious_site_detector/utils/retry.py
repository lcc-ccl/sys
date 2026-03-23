# ============================================================
# 重试策略模块
# 实现指数退避(Exponential Backoff)重试机制
# 处理网络波动和临时性错误
# ============================================================

import time
import asyncio
import functools
import threading
from typing import (
    TypeVar, Callable, Any, Optional, Tuple, List, Type, Union
)
from ..config_loader import get_config
from .logging import get_logger

logger = get_logger(__name__)

T = TypeVar('T')  # 返回值类型


class RetryExhaustedError(Exception):
    """
    重试耗尽异常
    当所有重试次数都用尽后抛出
    """

    def __init__(self, message: str, last_exception: Optional[Exception] = None):
        super().__init__(message)
        self.last_exception = last_exception


class RetryConfig:
    """
    重试配置类
    封装重试策略的所有参数
    """

    def __init__(
        self,
        max_attempts: int = 3,
        base_delay: float = 1.0,
        max_delay: float = 60.0,
        backoff_multiplier: float = 2.0,
        jitter: bool = True,
        retry_on_exceptions: Optional[List[Type[Exception]]] = None,
        fatal_exceptions: Optional[List[Type[Exception]]] = None
    ):
        """
        初始化重试配置

        Args:
            max_attempts: 最大尝试次数
            base_delay: 基础延迟时间（秒）
            max_delay: 最大延迟时间（秒）
            backoff_multiplier: 退避倍数
            jitter: 是否添加随机抖动
            retry_on_exceptions: 需要重试的异常类型列表
            fatal_exceptions: 致命异常列表（不重试）
        """
        self.max_attempts = max_attempts
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.backoff_multiplier = backoff_multiplier
        self.jitter = jitter
        self.retry_on_exceptions = retry_on_exceptions or [Exception]
        self.fatal_exceptions = fatal_exceptions or []

    def should_retry(self, exception: Exception) -> bool:
        """
        判断异常是否应该重试

        Args:
            exception: 捕获的异常

        Returns:
            是否应该重试
        """
        # 致命异常不重试
        for fatal in self.fatal_exceptions:
            if isinstance(exception, fatal):
                return False

        # 检查是否在可重试异常列表中
        for retry_type in self.retry_on_exceptions:
            if isinstance(exception, retry_type):
                return True

        return False

    def get_delay(self, attempt: int) -> float:
        """
        计算重试延迟时间

        Args:
            attempt: 当前尝试次数（从1开始）

        Returns:
            延迟时间（秒）
        """
        # 指数退避: base_delay * (multiplier ^ (attempt - 1))
        delay = self.base_delay * (self.backoff_multiplier ** (attempt - 1))
        delay = min(delay, self.max_delay)

        # 添加随机抖动以避免惊群效应
        if self.jitter:
            import random
            # 在0.5到1.5倍之间随机
            delay = delay * (0.5 + random.random())

        return delay


class RetryManager:
    """
    重试管理器
    提供便捷的重试装饰器和执行方法
    """

    def __init__(self, config: Optional[RetryConfig] = None):
        """
        初始化重试管理器

        Args:
            config: 重试配置，默认使用配置文件
        """
        if config is not None:
            self.config = config
        else:
            self.config = self._load_from_config()

        logger.info(
            f"RetryManager初始化: 最大重试={self.config.max_attempts}, "
            f"基础延迟={self.config.base_delay}s, 倍数={self.config.backoff_multiplier}"
        )

    def _load_from_config(self) -> RetryConfig:
        """从配置文件加载重试配置"""
        cfg = get_config()
        crawler_config = cfg.crawler

        return RetryConfig(
            max_attempts=crawler_config.get('retry_times', 5),
            base_delay=1.0,
            max_delay=crawler_config.get('retry_max_delay', 60),
            backoff_multiplier=crawler_config.get('retry_backoff_base', 2),
            jitter=True
        )

    def execute(self, func: Callable[..., T], *args, **kwargs) -> T:
        """
        执行带重试的函数

        Args:
            func: 要执行的函数
            *args: 位置参数
            **kwargs: 关键字参数

        Returns:
            函数返回值

        Raises:
            RetryExhaustedError: 所有重试都失败后抛出
        """
        last_exception = None

        for attempt in range(1, self.config.max_attempts + 1):
            try:
                return func(*args, **kwargs)

            except Exception as e:
                last_exception = e

                # 检查是否应该重试
                if not self.config.should_retry(e):
                    logger.warning(f"遇到致命异常，不进行重试: {type(e).__name__}: {e}")
                    raise

                # 检查是否还有重试机会
                if attempt >= self.config.max_attempts:
                    logger.error(
                        f"重试耗尽 ({attempt}/{self.config.max_attempts}): "
                        f"{type(e).__name__}: {e}"
                    )
                    raise RetryExhaustedError(
                        f"重试耗尽，最后错误: {e}",
                        last_exception=e
                    )

                # 计算并等待延迟
                delay = self.config.get_delay(attempt)
                logger.warning(
                    f"请求失败 ({attempt}/{self.config.max_attempts}), "
                    f"{delay:.2f}秒后重试: {type(e).__name__}: {e}"
                )
                time.sleep(delay)

        # 理论上不会执行到这里
        if last_exception:
            raise RetryExhaustedError(
                f"重试耗尽，最后错误: {last_exception}",
                last_exception=last_exception
            )

    async def async_execute(self, func: Callable[..., T], *args, **kwargs) -> T:
        """
        异步执行带重试的函数

        Args:
            func: 异步函数
            *args: 位置参数
            **kwargs: 关键字参数

        Returns:
            函数返回值
        """
        last_exception = None

        for attempt in range(1, self.config.max_attempts + 1):
            try:
                if asyncio.iscoroutinefunction(func):
                    return await func(*args, **kwargs)
                else:
                    return func(*args, **kwargs)

            except Exception as e:
                last_exception = e

                if not self.config.should_retry(e):
                    logger.warning(f"遇到致命异常，不进行重试: {type(e).__name__}: {e}")
                    raise

                if attempt >= self.config.max_attempts:
                    logger.error(
                        f"重试耗尽 ({attempt}/{self.config.max_attempts}): "
                        f"{type(e).__name__}: {e}"
                    )
                    raise RetryExhaustedError(
                        f"重试耗尽，最后错误: {e}",
                        last_exception=e
                    )

                delay = self.config.get_delay(attempt)
                logger.warning(
                    f"异步请求失败 ({attempt}/{self.config.max_attempts}), "
                    f"{delay:.2f}秒后重试: {type(e).__name__}: {e}"
                )
                await asyncio.sleep(delay)

        if last_exception:
            raise RetryExhaustedError(
                f"重试耗尽，最后错误: {last_exception}",
                last_exception=last_exception
            )

    def retry(
        self,
        func: Optional[Callable] = None,
        *,
        max_attempts: Optional[int] = None,
        base_delay: Optional[float] = None
    ):
        """
        重试装饰器

        Args:
            func: 被装饰的函数
            max_attempts: 覆盖最大重试次数
            base_delay: 覆盖基础延迟

        Returns:
            装饰后的函数
        """
        def decorator(f: Callable) -> Callable:
            @functools.wraps(f)
            def wrapper(*args, **kwargs):
                # 使用实例配置或装饰器参数
                cfg = RetryConfig(
                    max_attempts=max_attempts or self.config.max_attempts,
                    base_delay=base_delay or self.config.base_delay,
                    max_delay=self.config.max_delay,
                    backoff_multiplier=self.config.backoff_multiplier
                )
                manager = RetryManager(cfg)
                return manager.execute(f, *args, **kwargs)

            @functools.wraps(f)
            async def async_wrapper(*args, **kwargs):
                cfg = RetryConfig(
                    max_attempts=max_attempts or self.config.max_attempts,
                    base_delay=base_delay or self.config.base_delay,
                    max_delay=self.config.max_delay,
                    backoff_multiplier=self.config.backoff_multiplier
                )
                manager = RetryManager(cfg)
                return await manager.async_execute(f, *args, **kwargs)

            if asyncio.iscoroutinefunction(f):
                return async_wrapper
            return wrapper

        # 支持无参数装饰器
        if func is not None:
            return decorator(func)

        return decorator


# 全局实例
_retry_manager: Optional[RetryManager] = None


def get_retry_manager() -> RetryManager:
    """获取全局重试管理器"""
    global _retry_manager
    if _retry_manager is None:
        _retry_manager = RetryManager()
    return _retry_manager
