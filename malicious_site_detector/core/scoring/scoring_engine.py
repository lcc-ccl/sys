# ============================================================
# 评分引擎模块 - ScoringEngine
# 核心调度引擎，加载所有规则并汇总打分
# 提供完整的风险评估报告和置信度计算
# ============================================================

import logging
import time
import json
from typing import Any, Dict, List, Optional, Set
from dataclasses import dataclass, field, asdict
from datetime import datetime

from .base_rule import (
    BaseRule, RuleHit, RuleRegistry,
    load_rules_config
)
from .url_rules import create_url_rules
from .infra_rules import create_infra_rules
from .html_rules import create_html_rules

logger = logging.getLogger(__name__)


# ============================================================
# 数据结构定义
# ============================================================

@dataclass
class RiskAssessmentResult:
    """
    风险评估结果
    包含完整的评分详情和命中规则列表
    """
    target_url: str
    total_score: int
    confidence: float
    risk_level: str           # High Risk / Suspicious / Low Risk
    hit_rules: List[Dict[str, Any]] = field(default_factory=list)

    # 分类得分
    url_score: int = 0
    infra_score: int = 0
    html_score: int = 0

    # 命中统计
    strong_hits: int = 0
    medium_hits: int = 0
    weak_hits: int = 0

    # 评估详情
    assessment_time: str = ""
    assessment_duration: float = 0.0
    rules_evaluated: int = 0
    data_coverage: Dict[str, bool] = field(default_factory=dict)

    # 策略建议
    action: str = ""          # block / warn / allow
    priority: int = 0         # 处理优先级

    # 错误信息
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            'target_url': self.target_url,
            'total_score': self.total_score,
            'confidence': round(self.confidence, 3),
            'risk_level': self.risk_level,
            'hit_rules': self.hit_rules,
            'score_breakdown': {
                'url_score': self.url_score,
                'infra_score': self.infra_score,
                'html_score': self.html_score
            },
            'hit_statistics': {
                'strong_hits': self.strong_hits,
                'medium_hits': self.medium_hits,
                'weak_hits': self.weak_hits,
                'total_hits': len(self.hit_rules)
            },
            'assessment_info': {
                'time': self.assessment_time,
                'duration_ms': round(self.assessment_duration * 1000, 2),
                'rules_evaluated': self.rules_evaluated,
                'data_coverage': self.data_coverage
            },
            'action': self.action,
            'priority': self.priority,
            'errors': self.errors
        }

    def to_summary(self) -> str:
        """生成简洁摘要"""
        summary = f"URL: {self.target_url}\n"
        summary += f"总分: {self.total_score} | 置信度: {self.confidence:.1%} | 风险等级: {self.risk_level}\n"
        summary += f"操作: {self.action}\n"

        if self.hit_rules:
            summary += f"命中规则 ({len(self.hit_rules)}):\n"
            for hit in self.hit_rules[:5]:  # 只显示前5条
                summary += f"  - [{hit['severity']}] {hit['rule_name']}: +{hit['score']}分\n"
            if len(self.hit_rules) > 5:
                summary += f"  ... 还有 {len(self.hit_rules) - 5} 条规则\n"

        return summary


# ============================================================
# 评分引擎
# ============================================================

class ScoringEngine:
    """
    多维规则打分引擎

    核心功能：
    1. 加载和管理所有评分规则
    2. 执行规则评估并汇总打分
    3. 计算置信度和风险等级
    4. 生成可解释的评估报告

    使用示例：
        engine = ScoringEngine()
        result = engine.calculate_risk_score(target_data)
        print(result.to_summary())
    """

    # 风险等级阈值
    RISK_LEVEL_HIGH = 80
    RISK_LEVEL_SUSPICIOUS = 50

    # 策略映射
    ACTION_BLOCK = "block"     # 直接拦截
    ACTION_WARN = "warn"       # 警示/复核
    ACTION_ALLOW = "allow"     # 放行

    def __init__(self, config_path: Optional[str] = None, verbose: bool = True):
        """
        初始化评分引擎

        Args:
            config_path: 规则配置文件路径
            verbose: 是否输出详细日志
        """
        self.verbose = verbose
        self.logger = logging.getLogger(f"{__name__}.ScoringEngine")

        # 加载配置
        self.config = load_rules_config(config_path)

        # 加载阈值配置
        risk_config = self.config.get('risk_thresholds', {})
        self.high_risk_threshold = risk_config.get('high_risk', self.RISK_LEVEL_HIGH)
        self.suspicious_threshold = risk_config.get('suspicious', self.RISK_LEVEL_SUSPICIOUS)

        # 置信度配置
        confidence_config = self.config.get('confidence', {})
        self.base_confidence = confidence_config.get('base', 0.5)
        self.strong_confidence = confidence_config.get('strong_boost', 0.9)
        self.medium_boost = confidence_config.get('medium_boost', 0.1)
        self.weak_boost = confidence_config.get('weak_boost', 0.05)
        self.max_confidence = confidence_config.get('max', 1.0)

        # 规则设置
        rule_settings = self.config.get('rule_settings', {})
        self.skip_if_missing_data = rule_settings.get('skip_if_missing_data', True)
        self.stop_on_strong_hit = rule_settings.get('stop_on_strong_hit', False)
        self.log_all_hits = rule_settings.get('log_all_hits', True)

        # 创建规则注册表
        self.registry = RuleRegistry()

        # 注册所有规则
        self._register_all_rules()

        # 统计信息
        self.stats = {
            'total_evaluations': 0,
            'total_rules': len(self.registry),
            'rules_by_category': {
                'URL': len(self.registry.get_rules_by_category('URL')),
                'Infra': len(self.registry.get_rules_by_category('Infra')),
                'HTML': len(self.registry.get_rules_by_category('HTML'))
            }
        }

        if self.verbose:
            self.logger.info(
                f"ScoringEngine初始化完成: "
                f"URL规则={self.stats['rules_by_category']['URL']}, "
                f"Infra规则={self.stats['rules_by_category']['Infra']}, "
                f"HTML规则={self.stats['rules_by_category']['HTML']}"
            )

    def _register_all_rules(self):
        """注册所有规则到注册表"""
        # URL规则
        url_rules = create_url_rules(self.config)
        for rule in url_rules:
            if rule.is_enabled():
                self.registry.register(rule)

        # 基础设施规则
        infra_rules = create_infra_rules(self.config)
        for rule in infra_rules:
            if rule.is_enabled():
                self.registry.register(rule)

        # HTML规则
        html_rules = create_html_rules(self.config)
        for rule in html_rules:
            if rule.is_enabled():
                self.registry.register(rule)

    def calculate_risk_score(self, target_data: Dict[str, Any]) -> RiskAssessmentResult:
        """
        计算风险评分（主入口方法）

        Args:
            target_data: 包含完整探测数据的字典，结构如下：
                {
                    'url': 'http://example.com',           # URL
                    'url_info': {...},                    # URL基础信息
                    'dns_record': {...},                  # DNS记录
                    'whois_record': {...},                # WHOIS记录
                    'ssl_record': {...},                  # SSL证书
                    'http_response': {...},               # HTTP响应
                    'html_content': '...',                 # HTML源码
                    'page_content': {...},                # 页面解析内容
                    'html_summary': {...},                 # HTML摘要
                    'redirect_chain': [...],              # 重定向链
                    'blacklists': {...}                   # 黑名单数据
                }

        Returns:
            RiskAssessmentResult: 风险评估结果对象
        """
        start_time = time.time()

        # 提取目标URL
        target_url = (
            target_data.get('url') or
            target_data.get('url_info', {}).get('url', '') or
            'unknown'
        )

        # 创建结果对象
        result = RiskAssessmentResult(
            target_url=target_url,
            total_score=0,
            confidence=self.base_confidence,
            risk_level="Unknown",
            assessment_time=datetime.utcnow().isoformat()
        )

        try:
            # 评估数据覆盖情况
            result.data_coverage = self._check_data_coverage(target_data)

            # 执行所有规则
            all_hits: List[RuleHit] = []

            # 1. URL规则评估
            url_hits = self._evaluate_rules_by_category(target_data, 'URL')
            all_hits.extend(url_hits)

            # 2. 基础设施规则评估
            infra_hits = self._evaluate_rules_by_category(target_data, 'Infra')
            all_hits.extend(infra_hits)

            # 3. HTML规则评估
            html_hits = self._evaluate_rules_by_category(target_data, 'HTML')
            all_hits.extend(html_hits)

            # 计算分类得分
            result.url_score = sum(hit.score for hit in url_hits)
            result.infra_score = sum(hit.score for hit in infra_hits)
            result.html_score = sum(hit.score for hit in html_hits)

            # 统计命中数量
            result.strong_hits = sum(1 for hit in all_hits if hit.severity == 'strong')
            result.medium_hits = sum(1 for hit in all_hits if hit.severity == 'medium')
            result.weak_hits = sum(1 for hit in all_hits if hit.severity == 'weak')

            # 计算总分（取min(100)防止超限）
            raw_score = sum(hit.score for hit in all_hits)
            result.total_score = min(raw_score, 100)

            # 计算置信度
            result.confidence = self._calculate_confidence(all_hits)

            # 确定风险等级
            result.risk_level = self._determine_risk_level(result.total_score)

            # 确定操作策略
            result.action = self._determine_action(result.total_score, result.strong_hits)

            # 计算优先级
            result.priority = self._calculate_priority(result)

            # 转换命中规则为字典
            result.hit_rules = [hit.to_dict() for hit in all_hits]

            # 规则评估数量
            result.rules_evaluated = len(self.registry.get_enabled_rules())

            # 记录日志
            if self.log_all_hits and all_hits:
                self.logger.info(
                    f"评估 {target_url}: "
                    f"总分={result.total_score}, "
                    f"置信度={result.confidence:.1%}, "
                    f"等级={result.risk_level}, "
                    f"命中{len(all_hits)}条规则"
                )

        except Exception as e:
            result.errors.append(str(e))
            self.logger.error(f"评分计算异常: {e}", exc_info=True)

        finally:
            result.assessment_duration = time.time() - start_time
            self.stats['total_evaluations'] += 1

        return result

    def _evaluate_rules_by_category(
        self,
        target_data: Dict[str, Any],
        category: str
    ) -> List[RuleHit]:
        """
        按类别评估规则

        Args:
            target_data: 目标数据
            category: 类别名称

        Returns:
            命中的规则列表
        """
        hits: List[RuleHit] = []
        rules = self.registry.get_rules_by_category(category)

        for rule in rules:
            if not rule.is_enabled():
                continue

            try:
                # 检查数据覆盖
                if self.skip_if_missing_data:
                    required_keys = self._get_rule_required_keys(rule)
                    if required_keys and not self._has_required_data(target_data, required_keys):
                        continue

                # 执行规则评估
                hit = rule.evaluate(target_data)

                if hit:
                    hits.append(hit)

                    # 如果需要命中强规则后停止
                    if self.stop_on_strong_hit and hit.severity == 'strong':
                        self.logger.debug(f"命中强规则 {hit.rule_name}，停止评估")
                        break

            except Exception as e:
                self.logger.warning(f"规则 {rule.get_name()} 评估失败: {e}")

        return hits

    def _get_rule_required_keys(self, rule: BaseRule) -> List[str]:
        """获取规则所需的键列表"""
        # 基于规则类别的默认值
        category = rule.get_category()
        defaults = {
            'URL': ['url', 'url_info'],
            'Infra': ['dns_record', 'whois_record', 'ssl_record'],
            'HTML': ['html_content', 'page_content', 'html_summary']
        }
        return defaults.get(category, [])

    def _has_required_data(
        self,
        target_data: Dict[str, Any],
        required_keys: List[str]
    ) -> bool:
        """检查是否有必需的数据"""
        for key in required_keys:
            if key in target_data and target_data[key]:
                return True
        return False

    def _check_data_coverage(self, target_data: Dict[str, Any]) -> Dict[str, bool]:
        """检查数据覆盖情况"""
        coverage = {
            'url': bool(target_data.get('url')),
            'url_info': bool(target_data.get('url_info')),
            'dns_record': bool(target_data.get('dns_record')),
            'whois_record': bool(target_data.get('whois_record')),
            'ssl_record': bool(target_data.get('ssl_record')),
            'http_response': bool(target_data.get('http_response')),
            'html_content': bool(target_data.get('html_content')),
            'page_content': bool(target_data.get('page_content')),
        }
        return coverage

    def _calculate_confidence(self, hits: List[RuleHit]) -> float:
        """
        计算置信度

        逻辑：
        1. 基础置信度为0.5
        2. 如果命中了强规则，置信度直接提升至0.9
        3. 每命中一条中规则，置信度增加0.1
        4. 每命中一条弱规则，置信度增加0.05
        5. 最高不超过1.0
        """
        confidence = self.base_confidence

        # 强规则直接提升
        strong_count = sum(1 for hit in hits if hit.severity == 'strong')
        if strong_count > 0:
            confidence = self.strong_confidence
        else:
            # 中规则加分
            medium_count = sum(1 for hit in hits if hit.severity == 'medium')
            weak_count = sum(1 for hit in hits if hit.severity == 'weak')

            confidence += medium_count * self.medium_boost
            confidence += weak_count * self.weak_boost

        # 限制最大值
        return min(confidence, self.max_confidence)

    def _determine_risk_level(self, score: int) -> str:
        """
        确定风险等级

        Args:
            score: 综合评分

        Returns:
            风险等级字符串
        """
        if score > self.high_risk_threshold:
            return "High Risk"
        elif score >= self.suspicious_threshold:
            return "Suspicious"
        else:
            return "Low Risk"

    def _determine_action(self, score: int, strong_hits: int) -> str:
        """
        确定操作策略

        Args:
            score: 综合评分
            strong_hits: 强规则命中数量

        Returns:
            操作策略字符串
        """
        # 命中强规则的黑名单直接拦截
        if strong_hits > 0 and score >= self.high_risk_threshold:
            return self.ACTION_BLOCK

        # 高危评分直接拦截
        if score > self.high_risk_threshold:
            return self.ACTION_BLOCK

        # 可疑评分警示
        if score >= self.suspicious_threshold:
            return self.ACTION_WARN

        # 低风险放行
        return self.ACTION_ALLOW

    def _calculate_priority(self, result: RiskAssessmentResult) -> int:
        """
        计算处理优先级

        优先级越高，越需要优先处理

        Args:
            result: 评估结果

        Returns:
            优先级（1-10）
        """
        priority = 1

        # 基于评分
        if result.total_score > 80:
            priority += 5
        elif result.total_score > 50:
            priority += 3
        else:
            priority += 1

        # 基于强规则命中
        priority += result.strong_hits * 2

        # 基于置信度
        if result.confidence >= 0.9:
            priority += 2
        elif result.confidence >= 0.7:
            priority += 1

        return min(priority, 10)

    # ============================================================
    # 批量评估接口
    # ============================================================

    def evaluate_batch(
        self,
        target_data_list: List[Dict[str, Any]],
        stop_on_high_risk: bool = True
    ) -> List[RiskAssessmentResult]:
        """
        批量评估多个目标

        Args:
            target_data_list: 目标数据列表
            stop_on_high_risk: 是否在发现高危目标时停止

        Returns:
            评估结果列表
        """
        results = []

        for i, target_data in enumerate(target_data_list):
            result = self.calculate_risk_score(target_data)
            results.append(result)

            if stop_on_high_risk and result.risk_level == "High Risk":
                self.logger.warning(
                    f"发现高危目标: {result.target_url}，继续处理但记录警告"
                )

        return results

    # ============================================================
    # 统计和分析接口
    # ============================================================

    def get_statistics(self) -> Dict[str, Any]:
        """获取评估统计信息"""
        return {
            'total_evaluations': self.stats['total_evaluations'],
            'total_rules': self.stats['total_rules'],
            'rules_by_category': self.stats['rules_by_category'],
            'thresholds': {
                'high_risk': self.high_risk_threshold,
                'suspicious': self.suspicious_threshold
            }
        }

    def get_rules_by_category(self, category: str) -> List[Dict[str, Any]]:
        """获取指定类别的规则列表"""
        rules = self.registry.get_rules_by_category(category)
        return [
            {
                'name': rule.get_name(),
                'severity': rule.get_severity(),
                'score': rule.get_score(),
                'enabled': rule.is_enabled(),
                'description': rule.metadata.description
            }
            for rule in rules
        ]


# ============================================================
# 便捷函数
# ============================================================

# 全局引擎实例
_scoring_engine: Optional[ScoringEngine] = None


def get_scoring_engine(config_path: Optional[str] = None) -> ScoringEngine:
    """
    获取评分引擎全局实例

    Args:
        config_path: 配置文件路径

    Returns:
        评分引擎实例
    """
    global _scoring_engine
    if _scoring_engine is None:
        _scoring_engine = ScoringEngine(config_path)
    return _scoring_engine


def calculate_risk_score(target_data: Dict[str, Any]) -> RiskAssessmentResult:
    """
    便捷函数：计算风险评分

    Args:
        target_data: 目标数据

    Returns:
        评估结果
    """
    engine = get_scoring_engine()
    return engine.calculate_risk_score(target_data)


def evaluate_single_url(
    url: str,
    url_info: Optional[Dict] = None,
    dns_record: Optional[Dict] = None,
    whois_record: Optional[Dict] = None,
    ssl_record: Optional[Dict] = None,
    html_content: Optional[str] = None,
    page_content: Optional[Dict] = None
) -> RiskAssessmentResult:
    """
    便捷函数：评估单个URL（使用关键字参数）

    Args:
        url: 目标URL
        url_info: URL信息
        dns_record: DNS记录
        whois_record: WHOIS记录
        ssl_record: SSL记录
        html_content: HTML内容
        page_content: 页面解析内容

    Returns:
        评估结果
    """
    target_data = {'url': url}

    if url_info:
        target_data['url_info'] = url_info
    if dns_record:
        target_data['dns_record'] = dns_record
    if whois_record:
        target_data['whois_record'] = whois_record
    if ssl_record:
        target_data['ssl_record'] = ssl_record
    if html_content:
        target_data['html_content'] = html_content
    if page_content:
        target_data['page_content'] = page_content

    return calculate_risk_score(target_data)
