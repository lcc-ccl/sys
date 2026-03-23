# ============================================================
# 规则基类模块
# 定义所有评分规则的抽象接口和通用功能
# 采用策略模式（Strategy Pattern）设计
# ============================================================

import re
import yaml
import logging
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)


# ============================================================
# 数据结构定义
# ============================================================

@dataclass
class RuleHit:
    """
    规则命中记录
    当规则被触发时，生成此记录
    """
    rule_name: str           # 规则名称
    category: str            # 规则类别（URL/Infra/HTML）
    severity: str           # 严重程度（strong/medium/weak）
    score: int              # 该规则贡献的分值
    description: str        # 规则描述
    evidence: str = ""     # 匹配的证据/上下文
    confidence: float = 1.0 # 该规则的置信度（0-1）

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            'rule_name': self.rule_name,
            'category': self.category,
            'severity': self.severity,
            'score': self.score,
            'description': self.description,
            'evidence': self.evidence,
            'confidence': self.confidence
        }


@dataclass
class RuleMetadata:
    """
    规则元数据
    定义规则的基本属性和配置参数
    """
    name: str
    category: str            # URL / Infra / HTML
    severity: str           # strong / medium / weak
    score: int               # 规则分值
    description: str         # 规则描述
    enabled: bool = True    # 是否启用
    params: Dict[str, Any] = field(default_factory=dict)  # 规则参数
    match_type: str = "regex"  # 匹配类型：regex / exact / contains / comparison

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'RuleMetadata':
        """从字典创建元数据"""
        return cls(
            name=data.get('name', ''),
            category=data.get('category', ''),
            severity=data.get('severity', 'weak'),
            score=data.get('score', 0),
            description=data.get('description', ''),
            enabled=data.get('enabled', True),
            params=data.get('params', {}),
            match_type=data.get('match_type', 'regex')
        )


# ============================================================
# 规则基类
# ============================================================

class BaseRule(ABC):
    """
    评分规则抽象基类

    所有具体规则必须继承此类并实现 evaluate() 方法。
    规则采用策略模式设计，可独立扩展和组合。

    使用示例：
        class MyCustomRule(BaseRule):
            def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
                if some_condition:
                    return RuleHit(...)
                return None
    """

    def __init__(self, metadata: Optional[RuleMetadata] = None):
        """
        初始化规则

        Args:
            metadata: 规则元数据，如果为None则使用子类定义的默认值
        """
        self.metadata = metadata or self._get_default_metadata()
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")

        # 验证元数据
        if not self.metadata.name:
            raise ValueError("规则元数据必须包含name字段")

    @abstractmethod
    def _get_default_metadata(self) -> RuleMetadata:
        """
        获取默认规则元数据
        子类必须实现此方法定义默认配置
        """
        pass

    @abstractmethod
    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """
        执行规则评估

        Args:
            target_data: 包含完整探测数据的字典，结构如下：
                {
                    'url_info': {...},           # URL基础信息
                    'dns_record': {...},         # DNS记录
                    'whois_record': {...},       # WHOIS记录
                    'ssl_record': {...},         # SSL证书
                    'http_response': {...},      # HTTP响应
                    'html_summary': {...},       # HTML解析结果
                    'page_content': {...},       # 页面内容
                    'redirect_chain': [...],     # 重定向链
                    'blacklists': {...}          # 黑名单数据
                }

        Returns:
            RuleHit: 如果规则被触发，返回命中记录
            None: 如果规则未触发，返回None
        """
        pass

    def is_enabled(self) -> bool:
        """检查规则是否启用"""
        return self.metadata.enabled

    def get_category(self) -> str:
        """获取规则类别"""
        return self.metadata.category

    def get_severity(self) -> str:
        """获取严重程度"""
        return self.metadata.severity

    def get_score(self) -> int:
        """获取规则分值"""
        return self.metadata.score

    def get_name(self) -> str:
        """获取规则名称"""
        return self.metadata.name

    def _check_data_exists(self, target_data: Dict[str, Any],
                           required_keys: List[str]) -> bool:
        """
        检查必要数据是否存在

        Args:
            target_data: 目标数据
            required_keys: 必需的键列表

        Returns:
            是否所有键都存在
        """
        for key in required_keys:
            if key not in target_data or target_data[key] is None:
                return False
        return True

    def _safe_get(self, data: Dict[str, Any], key: str,
                  default: Any = None) -> Any:
        """
        安全获取字典值，支持嵌套键（用.分隔）

        Args:
            data: 数据字典
            key: 键（支持 "a.b.c" 格式）
            default: 默认值

        Returns:
            获取的值或默认值
        """
        keys = key.split('.')
        value = data
        for k in keys:
            if isinstance(value, dict):
                value = value.get(k)
                if value is None:
                    return default
            else:
                return default
        return value if value is not None else default

    def _extract_field(self, target_data: Dict[str, Any],
                       field_path: str, default: Any = None) -> Any:
        """
        从target_data中提取字段

        Args:
            target_data: 目标数据
            field_path: 字段路径，如 "url_info.domain"
            default: 默认值

        Returns:
            字段值
        """
        # 首先检查是否存在对应键
        if field_path in target_data:
            return target_data[field_path]

        # 尝试点号分隔的嵌套访问
        parts = field_path.split('.')
        value = target_data

        for part in parts:
            if isinstance(value, dict):
                value = value.get(part)
                if value is None:
                    return default
            else:
                return default

        return value if value is not None else default


# ============================================================
# 规则管理器基类
# ============================================================

class RuleRegistry:
    """
    规则注册表
    管理和组织所有评分规则
    """

    def __init__(self):
        """初始化规则注册表"""
        self._rules: Dict[str, BaseRule] = {}
        self._rules_by_category: Dict[str, List[BaseRule]] = {
            'URL': [],
            'Infra': [],
            'HTML': []
        }
        self._rules_by_severity: Dict[str, List[BaseRule]] = {
            'strong': [],
            'medium': [],
            'weak': []
        }

    def register(self, rule: BaseRule) -> None:
        """
        注册规则

        Args:
            rule: 规则实例
        """
        name = rule.get_name()

        if name in self._rules:
            logger.warning(f"规则 {name} 已存在，将被覆盖")

        self._rules[name] = rule
        self._rules_by_category[rule.get_category()].append(rule)
        self._rules_by_severity[rule.get_severity()].append(rule)

        logger.debug(f"规则已注册: {name} ({rule.get_category()}/{rule.get_severity()})")

    def unregister(self, name: str) -> bool:
        """
        注销规则

        Args:
            name: 规则名称

        Returns:
            是否成功注销
        """
        if name not in self._rules:
            return False

        rule = self._rules[name]
        del self._rules[name]
        self._rules_by_category[rule.get_category()].remove(rule)
        self._rules_by_severity[rule.get_severity()].remove(rule)

        return True

    def get_rule(self, name: str) -> Optional[BaseRule]:
        """根据名称获取规则"""
        return self._rules.get(name)

    def get_all_rules(self) -> List[BaseRule]:
        """获取所有规则"""
        return list(self._rules.values())

    def get_rules_by_category(self, category: str) -> List[BaseRule]:
        """获取指定类别的所有规则"""
        return self._rules_by_category.get(category, [])

    def get_rules_by_severity(self, severity: str) -> List[BaseRule]:
        """获取指定严重程度的所有规则"""
        return self._rules_by_severity.get(severity, [])

    def get_enabled_rules(self) -> List[BaseRule]:
        """获取所有已启用的规则"""
        return [r for r in self._rules.values() if r.is_enabled()]

    def __len__(self) -> int:
        """获取已注册规则数量"""
        return len(self._rules)


# ============================================================
# 配置加载辅助
# ============================================================

def load_rules_config(config_path: Optional[str] = None) -> Dict[str, Any]:
    """
    加载规则配置文件

    Args:
        config_path: 配置文件路径，默认使用项目中的配置

    Returns:
        规则配置字典
    """
    if config_path is None:
        # 默认查找项目中的配置文件
        base_dir = Path(__file__).parent.parent.parent
        config_path = base_dir / "core" / "scoring" / "rules_config.yaml"

    config_path = Path(config_path)

    if not config_path.exists():
        logger.warning(f"规则配置文件不存在: {config_path}")
        return {}

    try:
        with open(config_path, 'r', encoding='utf-8') as f:
            config = yaml.safe_load(f)
        logger.info(f"规则配置加载成功: {config_path}")
        return config or {}
    except yaml.YAMLError as e:
        logger.error(f"YAML解析错误: {e}")
        return {}
    except Exception as e:
        logger.error(f"加载规则配置失败: {e}")
        return {}


def get_rules_from_config(config: Dict[str, Any],
                          category: str) -> List[Dict[str, Any]]:
    """
    从配置中获取指定类别的规则

    Args:
        config: 规则配置字典
        category: 类别名称

    Returns:
        规则列表
    """
    key_map = {
        'URL': 'url_rules',
        'Infra': 'infra_rules',
        'HTML': 'html_rules'
    }

    key = key_map.get(category, f"{category.lower()}_rules")
    return config.get(key, [])
