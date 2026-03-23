# ============================================================
# 日志配置模块
# 提供统一的日志记录功能，支持文件和控制台输出
# ============================================================

import os
import logging
import logging.handlers
from pathlib import Path
from typing import Optional
from ..config_loader import get_config


def setup_logging(
    name: Optional[str] = None,
    level: Optional[str] = None,
    log_file: Optional[str] = None
) -> logging.Logger:
    """
    配置日志记录器

    Args:
        name: 日志记录器名称，默认使用根日志记录器
        level: 日志级别，默认从配置文件读取
        log_file: 日志文件路径，默认从配置文件读取

    Returns:
        配置好的日志记录器
    """
    config = get_config()
    logging_config = config.logging_config

    # 获取配置参数
    log_level = level or logging_config.get('level', 'INFO')
    log_format = logging_config.get(
        'format',
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    log_dir = logging_config.get('file', 'logs/crawler.log')
    max_bytes = logging_config.get('max_bytes', 10485760)  # 10MB
    backup_count = logging_config.get('backup_count', 5)

    # 创建日志目录
    if log_dir:
        log_path = Path(log_dir)
        log_path.parent.mkdir(parents=True, exist_ok=True)

    # 创建日志记录器
    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, log_level.upper()))

    # 避免重复添加处理器
    if logger.handlers:
        return logger

    # 设置日志格式
    formatter = logging.Formatter(log_format)

    # 控制台处理器
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    # 文件处理器（使用RotatingFileHandler实现日志轮转）
    if log_dir:
        file_handler = logging.handlers.RotatingFileHandler(
            filename=log_dir,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding='utf-8'
        )
        file_handler.setLevel(getattr(logging, log_level.upper()))
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


def get_logger(name: str) -> logging.Logger:
    """
    获取指定名称的日志记录器

    Args:
        name: 日志记录器名称，通常使用 __name__

    Returns:
        日志记录器
    """
    return logging.getLogger(name)
