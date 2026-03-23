# ============================================================
# 配置加载模块
# 统一管理系统配置，支持YAML格式配置文件
# ============================================================

import os
import yaml
import logging
from typing import Any, Dict, Optional
from pathlib import Path

logger = logging.getLogger(__name__)


class ConfigLoader:
    """
    配置加载器 - 单例模式
    负责从YAML文件加载配置并提供统一的配置访问接口
    """

    _instance: Optional['ConfigLoader'] = None
    _config: Dict[str, Any] = {}

    def __new__(cls) -> 'ConfigLoader':
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self):
        if not self._config:
            self.load_config()

    def load_config(self, config_path: Optional[str] = None) -> None:
        """
        加载配置文件

        Args:
            config_path: 配置文件路径，默认使用项目根目录的config.yaml
        """
        if config_path is None:
            # 默认查找项目根目录的config.yaml
            base_dir = Path(__file__).parent.parent
            config_path = base_dir / "config.yaml"

        config_path = Path(config_path)

        if not config_path.exists():
            raise FileNotFoundError(f"配置文件不存在: {config_path}")

        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                self._config = yaml.safe_load(f)
            logger.info(f"配置文件加载成功: {config_path}")
        except yaml.YAMLError as e:
            logger.error(f"YAML解析错误: {e}")
            raise
        except Exception as e:
            logger.error(f"配置文件加载失败: {e}")
            raise

    def get(self, key: str, default: Any = None) -> Any:
        """
        获取配置项，支持点号分隔的嵌套键

        Args:
            key: 配置键，如 'database.mysql.host'
            default: 默认值

        Returns:
            配置值
        """
        keys = key.split('.')
        value = self._config

        for k in keys:
            if isinstance(value, dict):
                value = value.get(k)
                if value is None:
                    return default
            else:
                return default

        return value if value is not None else default

    def get_section(self, section: str) -> Dict[str, Any]:
        """
        获取配置段落

        Args:
            section: 配置段落名，如 'database'

        Returns:
            配置段落字典
        """
        return self._config.get(section, {})

    @property
    def database(self) -> Dict[str, Any]:
        """获取数据库配置"""
        return self.get_section('database')

    @property
    def crawler(self) -> Dict[str, Any]:
        """获取爬虫配置"""
        return self.get_section('crawler')

    @property
    def proxy(self) -> Dict[str, Any]:
        """获取代理配置"""
        return self.get_section('proxy')

    @property
    def browser(self) -> Dict[str, Any]:
        """获取浏览器配置"""
        return self.get_section('browser')

    @property
    def dns(self) -> Dict[str, Any]:
        """获取DNS配置"""
        return self.get_section('dns')

    @property
    def ssl(self) -> Dict[str, Any]:
        """获取SSL配置"""
        return self.get_section('ssl')

    @property
    def storage(self) -> Dict[str, Any]:
        """获取存储配置"""
        return self.get_section('storage')

    @property
    def logging_config(self) -> Dict[str, Any]:
        """获取日志配置"""
        return self.get_section('logging')

    @property
    def scheduler(self) -> Dict[str, Any]:
        """获取调度配置"""
        return self.get_section('scheduler')


# 全局配置实例
config = ConfigLoader()


def get_config() -> ConfigLoader:
    """获取全局配置实例"""
    return config
