# ============================================================
# 规则阈值自适应调优模块 - Adaptive Tuner
# 基于历史误报/漏报统计的规则阈值自动优化逻辑
# ============================================================

import os
import time
import asyncio
import logging
import yaml
import hashlib
from typing import (
    Any, Dict, List, Optional, Tuple, Callable
)
from dataclasses import dataclass, field, asdict
from enum import Enum
from datetime import datetime, timedelta
from collections import defaultdict
from itertools import product
import json

import redis.asyncio as redis

logger = logging.getLogger(__name__)


# ============================================================
# 数据结构定义
# ============================================================

class TuningStrategy(Enum):
    """
    调优策略

    不同的自动调优策略，影响规则参数更新的激进程度
    """
    # 保守调优：仅微调，每次调整幅度不超过 5%
    CONSERVATIVE = "conservative"
    # 标准调优：根据统计显著性调整
    STANDARD = "standard"
    # 激进调优：允许较大调整以快速收敛
    AGGRESSIVE = "aggressive"
    # 仅学习：不修改配置，仅记录分析结果
    LEARN_ONLY = "learn_only"


@dataclass
class RulePerformance:
    """
    单条规则的命中率与性能统计

    记录规则在历史样本上的表现，用于计算精确率和召回率
    """
    rule_name: str
    category: str                          # URL / Infra / HTML
    severity: str                         # strong / medium / weak

    # 命中统计（由 ScoringEngine 输出）
    total_evaluations: int = 0           # 总评估次数
    hit_count: int = 0                   # 命中次数
    false_positive_count: int = 0         # 误报次数
    true_positive_count: int = 0          # 正确检出次数

    # 关联统计（由 HardExampleManager 提供）
    conflict_count: int = 0               # 导致冲突的次数
    gray_zone_count: int = 0             # 导致灰区的次数

    # 计算指标
    precision: float = 0.0                # 精确率 = TP / (TP + FP)
    recall: float = 0.0                   # 召回率 = TP / (TP + FN)
    f1_score: float = 0.0                 # F1 = 2 * P * R / (P + R)
    false_positive_rate: float = 0.0       # 误报率 = FP / (FP + TN)

    # 权重相关
    current_weight: float = 1.0           # 当前权重
    suggested_weight: float = 1.0         # 建议权重
    weight_adjustment: float = 0.0        # 权重调整量

    last_updated: float = field(default_factory=time.time)

    def calculate_metrics(self) -> 'RulePerformance':
        """根据统计数据计算各项性能指标"""
        # 精确率
        if self.true_positive_count + self.false_positive_count > 0:
            self.precision = self.true_positive_count / (
                self.true_positive_count + self.false_positive_count
            )
        else:
            self.precision = 0.0

        # 召回率（这里简化，实际需要知道 FN）
        # 假设灰色地带中未检出的视为漏报
        total_malicious = self.true_positive_count + self.gray_zone_count
        if total_malicious > 0:
            self.recall = self.true_positive_count / total_malicious
        else:
            self.recall = 0.0

        # F1 分数
        if self.precision + self.recall > 0:
            self.f1_score = 2 * self.precision * self.recall / (self.precision + self.recall)
        else:
            self.f1_score = 0.0

        # 误报率（需要 TN，这里简化处理）
        total_negative = self.total_evaluations - self.hit_count
        if total_negative > 0:
            self.false_positive_rate = self.false_positive_count / total_negative
        else:
            self.false_positive_rate = 0.0

        return self

    def calculate_suggested_weight(self) -> float:
        """
        计算建议权重调整量

        策略：
        - 误报率高（>10%）且精确率低 → 降低权重
        - 命中率高且 F1 高 → 提高权重
        - 规则冲突频繁 → 降低权重

        Returns:
            建议的新权重（与 current_weight 的差值）
        """
        # 误报惩罚系数
        fp_penalty = 0.0
        if self.false_positive_rate > 0.15:
            fp_penalty = min(self.false_positive_rate * 0.5, 0.3)  # 最多惩罚 0.3
        elif self.false_positive_rate > 0.05:
            fp_penalty = -0.05  # 轻微奖励（低误报）

        # 精确率奖励/惩罚
        precision_bonus = 0.0
        if self.precision > 0.9 and self.true_positive_count > 10:
            precision_bonus = 0.1  # 高精确率且有足够样本 → 奖励
        elif self.precision < 0.5 and self.true_positive_count > 5:
            precision_bonus = -0.15  # 低精确率 → 惩罚

        # 冲突惩罚
        conflict_penalty = 0.0
        if self.conflict_count > 0 and self.total_evaluations > 0:
            conflict_ratio = self.conflict_count / self.total_evaluations
            if conflict_ratio > 0.1:
                conflict_penalty = -conflict_ratio * 0.2

        # 综合调整量
        total_adjustment = fp_penalty + precision_bonus + conflict_penalty

        # 限制调整幅度（保守策略）
        total_adjustment = max(-0.3, min(0.2, total_adjustment))

        self.weight_adjustment = total_adjustment
        self.suggested_weight = max(0.1, min(2.0, self.current_weight + total_adjustment))

        return self.suggested_weight

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            'rule_name': self.rule_name,
            'category': self.category,
            'severity': self.severity,
            'total_evaluations': self.total_evaluations,
            'hit_count': self.hit_count,
            'false_positive_count': self.false_positive_count,
            'true_positive_count': self.true_positive_count,
            'conflict_count': self.conflict_count,
            'gray_zone_count': self.gray_zone_count,
            'precision': round(self.precision, 4),
            'recall': round(self.recall, 4),
            'f1_score': round(self.f1_score, 4),
            'false_positive_rate': round(self.false_positive_rate, 4),
            'current_weight': round(self.current_weight, 4),
            'suggested_weight': round(self.suggested_weight, 4),
            'weight_adjustment': round(self.weight_adjustment, 4),
            'last_updated': self.last_updated,
        }


@dataclass
class ThresholdGrid:
    """
    阈值网格（用于网格搜索优化）

    定义了规则阈值可调的范围和步长
    """
    # 风险阈值范围
    high_risk_min: int = 70
    high_risk_max: int = 95
    high_risk_step: int = 5

    suspicious_min: int = 30
    suspicious_max: int = 65
    suspicious_step: int = 5

    # 置信度阈值范围
    high_confidence_min: float = 0.7
    high_confidence_max: float = 0.95
    high_confidence_step: float = 0.05

    # LSH 相似度阈值范围
    lsh_high_min: float = 0.75
    lsh_high_max: float = 0.95
    lsh_high_step: float = 0.05

    lsh_low_min: float = 0.4
    lsh_low_max: float = 0.7
    lsh_low_step: float = 0.05

    def generate_combinations(self) -> List[Dict[str, Any]]:
        """
        生成所有阈值组合（网格搜索空间）

        Returns:
            阈值组合列表
        """
        high_risk_values = range(
            self.high_risk_min,
            self.high_risk_max + 1,
            self.high_risk_step
        )
        suspicious_values = range(
            self.suspicious_min,
            self.suspicious_max + 1,
            self.suspicious_step
        )
        conf_values = [
            round(x, 2) for x in
            self._frange(self.high_confidence_min, self.high_confidence_max, self.high_confidence_step)
        ]
        lsh_high_values = [
            round(x, 2) for x in
            self._frange(self.lsh_high_min, self.lsh_high_max, self.lsh_high_step)
        ]

        combinations = []
        for hr, sr, cr, lr in product(
            high_risk_values, suspicious_values, conf_values, lsh_high_values
        ):
            # 约束：hr > sr
            if hr > sr:
                combinations.append({
                    'high_risk_threshold': hr,
                    'suspicious_threshold': sr,
                    'high_confidence_threshold': cr,
                    'lsh_high_similarity': lr,
                })

        return combinations

    @staticmethod
    def _frange(start: float, end: float, step: float) -> List[float]:
        """生成浮点数序列"""
        values = []
        current = start
        while current <= end + 0.0001:
            values.append(round(current, 2))
            current += step
        return values


@dataclass
class TuningResult:
    """
    调优结果

    记录一次调优周期的完整结果
    """
    timestamp: float = field(default_factory=time.time)
    strategy: TuningStrategy = TuningStrategy.STANDARD

    # 样本统计
    samples_evaluated: int = 0
    true_positives: int = 0
    false_positives: int = 0
    true_negatives: int = 0
    false_negatives: int = 0

    # 阈值调优
    threshold_changes: Dict[str, Any] = field(default_factory=dict)  # 阈值变更记录

    # 规则调优
    rule_updates: List[Dict[str, Any]] = field(default_factory=list)  # 规则权重更新

    # 情报源权重调优
    intel_source_updates: Dict[str, float] = field(default_factory=dict)  # 情报源权重变更

    # 效果评估
    precision_before: float = 0.0
    precision_after: float = 0.0
    recall_before: float = 0.0
    recall_after: float = 0.0
    f1_before: float = 0.0
    f1_after: float = 0.0

    # 状态
    applied: bool = False
    improvement: float = 0.0  # F1 改善幅度

    def calculate_improvement(self) -> float:
        """计算调优后的 F1 改善幅度"""
        before = self.f1_before
        after = self.f1_after
        if before > 0:
            self.improvement = (after - before) / before
        else:
            self.improvement = after
        return self.improvement

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            'timestamp': self.timestamp,
            'strategy': self.strategy.value,
            'samples_evaluated': self.samples_evaluated,
            'true_positives': self.true_positives,
            'false_positives': self.false_positives,
            'true_negatives': self.true_negatives,
            'false_negatives': self.false_negatives,
            'threshold_changes': self.threshold_changes,
            'rule_updates': self.rule_updates,
            'intel_source_updates': self.intel_source_updates,
            'precision_before': round(self.precision_before, 4),
            'precision_after': round(self.precision_after, 4),
            'recall_before': round(self.recall_before, 4),
            'recall_after': round(self.recall_after, 4),
            'f1_before': round(self.f1_before, 4),
            'f1_after': round(self.f1_after, 4),
            'improvement': round(self.improvement, 4),
            'applied': self.applied,
        }


# ============================================================
# 自适应调优器
# ============================================================

class AdaptiveTuner:
    """
    规则阈值自适应调优器

    核心职责：
    1. 收集规则执行统计（命中率、误报率、冲突率）
    2. 分析难例队列的探测结果（哪些规则导致了误判）
    3. 计算规则权重调整建议
    4. 执行阈值网格搜索，找到最优阈值组合
    5. 将优化结果回写至 rules_config.yaml

    调优触发机制：
    - 定时触发（如每天一次）
    - 累积样本量达到阈值时触发
    - 手动触发（API）

    调优策略：
    - 保守调优（CONSERVATIVE）：仅微调，每次调整不超过 5%
    - 标准调优（STANDARD）：根据统计显著性调整
    - 激进调优（AGGRESSIVE）：允许较大调整以快速收敛
    - 仅学习（LEARN_ONLY）：仅记录分析结果，不修改配置
    """

    # Redis 键前缀
    KEY_RULE_STATS_PREFIX = "tuning:rule_stats:"  # 规则统计数据
    KEY_TUNING_HISTORY = "tuning:history"         # 调优历史
    KEY_TUNING_CONFIG = "tuning:config"           # 调优配置
    KEY_EVALUATION_LOG = "tuning:eval_log"        # 评估日志（用于网格搜索）

    # 触发阈值
    DEFAULT_MIN_SAMPLES = 100      # 最小样本量
    DEFAULT_TUNING_INTERVAL = 86400  # 默认调优间隔（24小时）

    def __init__(
        self,
        redis_host: str = "localhost",
        redis_port: int = 6379,
        redis_db: int = 0,
        password: Optional[str] = None,
        rules_config_path: Optional[str] = None,
        strategy: TuningStrategy = TuningStrategy.STANDARD,
        min_samples: int = DEFAULT_MIN_SAMPLES,
        tuning_interval: int = DEFAULT_TUNING_INTERVAL,
    ):
        """
        初始化自适应调优器

        Args:
            redis_host: Redis 主机
            redis_port: Redis 端口
            redis_db: Redis 数据库编号
            password: Redis 密码
            rules_config_path: 规则配置文件路径（rules_config.yaml）
            strategy: 调优策略
            min_samples: 触发调优的最小样本量
            tuning_interval: 调优间隔（秒）
        """
        self._redis_pool: Optional[redis.ConnectionPool] = None
        self._redis: Optional[redis.Redis] = None

        self._rules_config_path = rules_config_path
        self._strategy = strategy
        self._min_samples = min_samples
        self._tuning_interval = tuning_interval

        # 阈值网格
        self._threshold_grid = ThresholdGrid()

        # 规则性能统计（内存缓存）
        self._rule_performance: Dict[str, RulePerformance] = {}

        # 回调函数
        self._on_tuning_complete_callbacks: List[Callable[[TuningResult], Awaitable]] = []

        # 调度器
        self._scheduler: Optional[Any] = None
        self._scheduler_initialized = False
        self._last_tuning_at: Optional[float] = None

        # 统计
        self._stats = {
            'total_tunings': 0,
            'tunings_applied': 0,
            'avg_improvement': 0.0,
        }

        self.logger = logging.getLogger(f"{__name__}.AdaptiveTuner")

    async def initialize(self) -> 'AdaptiveTuner':
        """初始化连接"""
        self._redis_pool = redis.ConnectionPool(
            host=redis_host,
            port=redis_port,
            db=redis_db,
            password=password,
            max_connections=10,
            decode_responses=False
        )
        self._redis = redis.Redis(connection_pool=self._redis_pool)
        await self._redis.ping()

        # 加载规则配置
        self._load_rules_config()

        self.logger.info("AdaptiveTuner 初始化完成")
        return self

    async def close(self):
        """关闭连接"""
        if self._redis:
            await self._redis.close()
        if self._redis_pool:
            await self._redis_pool.disconnect()
        if self._scheduler:
            self._scheduler.shutdown(wait=False)
        self.logger.info("AdaptiveTuner 已关闭")

    def add_tuning_complete_callback(self, callback: Callable[[TuningResult], Awaitable]):
        """添加调优完成回调"""
        self._on_tuning_complete_callbacks.append(callback)

    def _load_rules_config(self):
        """加载规则配置"""
        if self._rules_config_path and os.path.exists(self._rules_config_path):
            try:
                with open(self._rules_config_path, 'r', encoding='utf-8') as f:
                    self._rules_config = yaml.safe_load(f) or {}
                self.logger.info(f"规则配置加载成功: {self._rules_config_path}")
            except Exception as e:
                self.logger.warning(f"规则配置加载失败: {e}")
                self._rules_config = {}
        else:
            self._rules_config = {}

    def _save_rules_config(self) -> bool:
        """保存规则配置回文件"""
        if not self._rules_config_path:
            self.logger.warning("规则配置路径未设置，跳过保存")
            return False

        try:
            with open(self._rules_config_path, 'w', encoding='utf-8') as f:
                yaml.dump(self._rules_config, f, allow_unicode=True, default_flow_style=False)
            self.logger.info(f"规则配置已保存: {self._rules_config_path}")
            return True
        except Exception as e:
            self.logger.error(f"规则配置保存失败: {e}")
            return False

    # ============================================================
    # 规则统计收集
    # ============================================================

    async def record_rule_hit(
        self,
        rule_name: str,
        category: str,
        severity: str,
        is_true_positive: bool,
        is_false_positive: bool,
        caused_conflict: bool = False,
        caused_gray_zone: bool = False,
    ):
        """
        记录规则命中事件

        由 ScoringEngine 在每次评估后调用，用于收集统计数据

        Args:
            rule_name: 规则名称
            category: 规则类别
            severity: 规则严重程度
            is_true_positive: 是否为真阳性（正确检出）
            is_false_positive: 是否为误报
            caused_conflict: 是否导致规则冲突
            caused_gray_zone: 是否导致灰区
        """
        try:
            key = f"{self.KEY_RULE_STATS_PREFIX}{hashlib.md5(rule_name.encode()).hexdigest()}"

            # 读取现有统计
            existing = await self._redis.get(key)
            if existing:
                stats = json.loads(existing)
            else:
                stats = {
                    'rule_name': rule_name,
                    'category': category,
                    'severity': severity,
                    'total_evaluations': 0,
                    'hit_count': 0,
                    'true_positive_count': 0,
                    'false_positive_count': 0,
                    'conflict_count': 0,
                    'gray_zone_count': 0,
                }

            # 更新统计
            stats['total_evaluations'] += 1
            if is_true_positive or is_false_positive:
                stats['hit_count'] += 1

            if is_true_positive:
                stats['true_positive_count'] += 1
            if is_false_positive:
                stats['false_positive_count'] += 1
            if caused_conflict:
                stats['conflict_count'] += 1
            if caused_gray_zone:
                stats['gray_zone_count'] += 1

            # 写回 Redis
            await self._redis.set(
                key,
                json.dumps(stats).encode(),
                ex=2592000  # 30 天过期
            )

        except Exception as e:
            self.logger.error(f"记录规则命中失败: {e}")

    async def get_rule_performance(self, rule_name: str) -> Optional[RulePerformance]:
        """获取规则的命中率统计"""
        try:
            key = f"{self.KEY_RULE_STATS_PREFIX}{hashlib.md5(rule_name.encode()).hexdigest()}"
            data = await self._redis.get(key)
            if data:
                stats = json.loads(data)
                rp = RulePerformance(**stats)
                rp.calculate_metrics()
                rp.calculate_suggested_weight()
                return rp
            return None
        except Exception as e:
            self.logger.error(f"获取规则性能失败: {e}")
            return None

    async def get_all_rule_performance(self) -> List[RulePerformance]:
        """获取所有规则的命中率统计"""
        results = []
        try:
            cursor = 0
            while True:
                cursor, keys = await self._redis.scan(
                    cursor=cursor,
                    match=f"{self.KEY_RULE_STATS_PREFIX}*",
                    count=100
                )
                for key in keys:
                    data = await self._redis.get(key)
                    if data:
                        try:
                            stats = json.loads(data)
                            rp = RulePerformance(**stats)
                            rp.calculate_metrics()
                            rp.calculate_suggested_weight()
                            results.append(rp)
                        except Exception:
                            continue

                if cursor == 0:
                    break

        except Exception as e:
            self.logger.error(f"获取所有规则性能失败: {e}")

        return results

    # ============================================================
    # 阈值调优
    # ============================================================

    async def tune_thresholds(self) -> TuningResult:
        """
        执行阈值调优（网格搜索）

        简化版网格搜索逻辑：
        1. 从 Redis 读取评估日志
        2. 用不同阈值组合重新评估样本
        3. 找 F1 最高的组合
        4. 与当前配置比较，决定是否应用

        Returns:
            调优结果
        """
        result = TuningResult(strategy=self._strategy)

        self.logger.info("开始阈值调优...")

        # 获取评估日志
        eval_logs = await self._get_evaluation_logs(limit=1000)

        if len(eval_logs) < self._min_samples:
            self.logger.warning(
                f"样本量不足: {len(eval_logs)} < {self._min_samples}，跳过调优"
            )
            return result

        result.samples_evaluated = len(eval_logs)

        # 计算当前配置的 F1
        current_f1 = self._evaluate_thresholds(
            eval_logs,
            self._get_current_thresholds()
        )
        result.f1_before = current_f1

        # 网格搜索最优阈值
        best_thresholds, best_f1 = await self._grid_search(eval_logs)
        result.f1_after = best_f1

        # 计算改善
        result.calculate_improvement()

        # 如果改善超过阈值，应用新配置
        if result.improvement > 0.01:  # 改善超过 1%
            result.threshold_changes = {
                'before': self._get_current_thresholds(),
                'after': best_thresholds,
            }
            await self._apply_threshold_changes(best_thresholds, result)

        self.logger.info(
            f"阈值调优完成: F1 {current_f1:.4f} → {best_f1:.4f} "
            f"(改善 {result.improvement:.2%})"
        )

        # 保存调优历史
        await self._save_tuning_history(result)

        return result

    def _get_current_thresholds(self) -> Dict[str, Any]:
        """获取当前阈值配置"""
        risk_config = self._rules_config.get('risk_thresholds', {})
        confidence_config = self._rules_config.get('confidence', {})

        return {
            'high_risk_threshold': risk_config.get('high_risk', 80),
            'suspicious_threshold': risk_config.get('suspicious', 50),
            'high_confidence_threshold': confidence_config.get('strong_boost', 0.9),
            'lsh_high_similarity': 0.85,  # 从 fast_path 读取
        }

    async def _apply_threshold_changes(
        self,
        new_thresholds: Dict[str, Any],
        result: TuningResult
    ):
        """应用阈值变更"""
        if self._strategy == TuningStrategy.LEARN_ONLY:
            self.logger.info("策略为 LEARN_ONLY，仅记录，不应用变更")
            return

        try:
            # 更新配置
            if 'risk_thresholds' not in self._rules_config:
                self._rules_config['risk_thresholds'] = {}

            self._rules_config['risk_thresholds']['high_risk'] = new_thresholds['high_risk_threshold']
            self._rules_config['risk_thresholds']['suspicious'] = new_thresholds['suspicious_threshold']

            if 'confidence' not in self._rules_config:
                self._rules_config['confidence'] = {}

            self._rules_config['confidence']['strong_boost'] = new_thresholds['high_confidence_threshold']

            # 保存
            if self._save_rules_config():
                result.applied = True
                self._stats['tunings_applied'] += 1
                self.logger.info(f"阈值变更已应用: {new_thresholds}")

        except Exception as e:
            self.logger.error(f"应用阈值变更失败: {e}")

    def _evaluate_thresholds(
        self,
        eval_logs: List[Dict[str, Any]],
        thresholds: Dict[str, Any]
    ) -> float:
        """
        使用给定阈值评估样本，计算 F1 分数

        Args:
            eval_logs: 评估日志
            thresholds: 阈值配置

        Returns:
            F1 分数
        """
        tp = fp = tn = fn = 0

        for log in eval_logs:
            total_score = log.get('total_score', 0)
            confidence = log.get('confidence', 0.0)
            actual_label = log.get('actual_label', 0)  # 0=干净, 1=恶意

            # 模拟决策
            if total_score > thresholds['high_risk_threshold']:
                predicted_label = 1
            elif total_score < thresholds['suspicious_threshold']:
                predicted_label = 0
            else:
                # 灰区，根据置信度决定
                predicted_label = 1 if confidence > thresholds.get('high_confidence_threshold', 0.8) else 0

            # 更新混淆矩阵
            if actual_label == 1 and predicted_label == 1:
                tp += 1
            elif actual_label == 0 and predicted_label == 1:
                fp += 1
            elif actual_label == 0 and predicted_label == 0:
                tn += 1
            else:
                fn += 1

        # 计算 F1
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

        return f1

    async def _grid_search(
        self,
        eval_logs: List[Dict[str, Any]]
    ) -> Tuple[Dict[str, Any], float]:
        """
        执行网格搜索

        遍历所有阈值组合，找出 F1 最高的配置

        Args:
            eval_logs: 评估日志

        Returns:
            (最优阈值配置, 最高 F1 分数)
        """
        combinations = self._threshold_grid.generate_combinations()

        best_thresholds = None
        best_f1 = 0.0

        for combo in combinations:
            f1 = self._evaluate_thresholds(eval_logs, combo)
            if f1 > best_f1:
                best_f1 = f1
                best_thresholds = combo

        if best_thresholds is None:
            best_thresholds = self._get_current_thresholds()

        return best_thresholds, best_f1

    async def _get_evaluation_logs(self, limit: int = 1000) -> List[Dict[str, Any]]:
        """获取评估日志"""
        logs = []
        try:
            raw_logs = await self._redis.lrange(self.KEY_EVALUATION_LOG, 0, limit - 1)
            for raw in raw_logs:
                if raw:
                    try:
                        logs.append(json.loads(raw))
                    except json.JSONDecodeError:
                        continue
        except Exception as e:
            self.logger.error(f"获取评估日志失败: {e}")
        return logs

    async def record_evaluation(
        self,
        url: str,
        total_score: int,
        confidence: float,
        actual_label: int,
    ):
        """记录一次评估（用于后续分析）"""
        try:
            entry = {
                'url': url,
                'total_score': total_score,
                'confidence': confidence,
                'actual_label': actual_label,
                'timestamp': time.time(),
            }
            await self._redis.lpush(self.KEY_EVALUATION_LOG, json.dumps(entry).encode())
            # 限制长度
            await self._redis.ltrim(self.KEY_EVALUATION_LOG, 0, 9999)
        except Exception as e:
            self.logger.error(f"记录评估失败: {e}")

    # ============================================================
    # 规则权重调优
    # ============================================================

    async def tune_rule_weights(self) -> TuningResult:
        """
        执行规则权重调优

        策略：
        1. 获取所有规则的命中率统计
        2. 计算每条规则的精确率和 F1
        3. 根据 F1 和误报率计算建议权重
        4. 应用权重调整（限制幅度）

        Returns:
            调优结果
        """
        result = TuningResult(strategy=self._strategy)

        self.logger.info("开始规则权重调优...")

        # 获取所有规则的统计
        all_performance = await self.get_all_rule_performance()

        if not all_performance:
            self.logger.info("没有规则统计数据，跳过调优")
            return result

        result.samples_evaluated = sum(p.total_evaluations for p in all_performance)

        # 计算当前平均 F1
        current_f1_list = [p.f1_score for p in all_performance if p.f1_score > 0]
        if current_f1_list:
            result.f1_before = sum(current_f1_list) / len(current_f1_list)

        # 计算建议权重并应用
        rule_updates = []
        for rp in all_performance:
            # 计算建议权重
            rp.calculate_suggested_weight()

            # 应用调整（根据策略限制幅度）
            if self._strategy != TuningStrategy.LEARN_ONLY:
                await self._apply_rule_weight(rp, result.strategy)

            rule_updates.append({
                'rule_name': rp.rule_name,
                'category': rp.category,
                'current_weight': rp.current_weight,
                'suggested_weight': rp.suggested_weight,
                'adjustment': rp.weight_adjustment,
                'precision': rp.precision,
                'f1_score': rp.f1_score,
                'false_positive_rate': rp.false_positive_rate,
            })

        result.rule_updates = rule_updates

        # 计算调优后平均 F1
        after_f1_list = [rp.calculate_metrics().f1_score for rp in all_performance]
        if after_f1_list:
            result.f1_after = sum(after_f1_list) / len(after_f1_list)

        result.calculate_improvement()

        # 保存历史
        await self._save_tuning_history(result)

        self.logger.info(
            f"规则权重调优完成: {len(rule_updates)} 条规则已分析，"
            f"改善 {result.improvement:.2%}"
        )

        return result

    async def _apply_rule_weight(
        self,
        rp: RulePerformance,
        strategy: TuningStrategy
    ):
        """应用单条规则的权重调整"""
        if strategy == TuningStrategy.LEARN_ONLY:
            return

        # 计算实际调整量（根据策略）
        if strategy == TuningStrategy.CONSERVATIVE:
            max_adjustment = 0.05
        elif strategy == TuningStrategy.STANDARD:
            max_adjustment = 0.15
        else:  # AGGRESSIVE
            max_adjustment = 0.3

        adjustment = max(
            -max_adjustment,
            min(max_adjustment, rp.weight_adjustment)
        )

        new_weight = max(0.1, min(2.0, rp.current_weight + adjustment))

        # 更新配置
        if 'rule_settings' not in self._rules_config:
            self._rules_config['rule_settings'] = {}

        if 'weights' not in self._rules_config['rule_settings']:
            self._rules_config['rule_settings']['weights'] = {}

        self._rules_config['rule_settings']['weights'][rp.rule_name] = round(new_weight, 3)

    # ============================================================
    # 情报源权重调优
    # ============================================================

    async def tune_intel_source_weights(
        self,
        source_stats: Dict[str, Dict[str, Any]]
    ) -> TuningResult:
        """
        根据情报源的实际表现调整其权重

        Args:
            source_stats: 各情报源的统计，格式：
                {
                    'phishtank': {'true_positive': 100, 'false_positive': 5},
                    'urlhaus': {'true_positive': 200, 'false_positive': 2},
                    ...
                }

        Returns:
            调优结果
        """
        result = TuningResult(strategy=self._strategy)

        self.logger.info("开始情报源权重调优...")

        intel_updates = {}

        for source, stats in source_stats.items():
            tp = stats.get('true_positive', 0)
            fp = stats.get('false_positive', 0)

            # 计算精确率
            precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0

            # 计算误报率
            fp_rate = fp / (tp + fp) if (tp + fp) > 0 else 0.0

            # 基础权重
            base_weight = 0.9

            # 根据精确率调整
            if precision >= 0.95:
                new_weight = min(1.0, base_weight + 0.05)
            elif precision >= 0.85:
                new_weight = base_weight
            elif precision >= 0.70:
                new_weight = max(0.5, base_weight - 0.2)
            else:
                new_weight = max(0.3, base_weight - 0.4)

            # 根据误报率惩罚
            if fp_rate > 0.1:
                new_weight *= 0.8

            new_weight = round(new_weight, 3)

            intel_updates[source] = new_weight

            self.logger.info(
                f"情报源权重 [{source}]: "
                f"精确率={precision:.1%}, 误报率={fp_rate:.1%}, "
                f"新权重={new_weight}"
            )

        result.intel_source_updates = intel_updates

        # 应用变更（通知 IntelSyncer）
        if self._strategy != TuningStrategy.LEARN_ONLY:
            for source, new_weight in intel_updates.items():
                await self._notify_intel_weight_change(source, new_weight, "自适应调优")

        await self._save_tuning_history(result)

        return result

    async def _notify_intel_weight_change(
        self,
        source: str,
        new_weight: float,
        reason: str
    ):
        """
        通知 IntelSyncer 权重变更

        此方法由 FeedbackEngine 调用，传入 IntelSyncer 的回调
        """
        # 实际回调通过 FeedbackEngine 注入
        pass

    # ============================================================
    # 综合调优
    # ============================================================

    async def run_full_tuning_cycle(self) -> List[TuningResult]:
        """
        执行完整调优周期

        依次执行：
        1. 阈值调优（网格搜索）
        2. 规则权重调优
        3. 情报源权重调优（如果有统计）

        Returns:
            调优结果列表
        """
        results: List[TuningResult] = []

        self.logger.info("=== 开始完整调优周期 ===")
        self._last_tuning_at = time.time()

        # 1. 阈值调优
        threshold_result = await self.tune_thresholds()
        results.append(threshold_result)
        self._stats['total_tunings'] += 1

        # 2. 规则权重调优
        rule_result = await self.tune_rule_weights()
        results.append(rule_result)

        # 3. 触发回调
        for callback in self._on_tuning_complete_callbacks:
            try:
                await callback(results[-1])
            except Exception as e:
                self.logger.error(f"调优完成回调失败: {e}")

        self.logger.info("=== 调优周期完成 ===")

        # 更新统计
        applied_count = sum(1 for r in results if r.applied)
        improvements = [r.improvement for r in results if r.improvement != 0]
        self._stats['avg_improvement'] = (
            sum(improvements) / len(improvements) if improvements else 0.0
        )

        return results

    # ============================================================
    # 历史与统计
    # ============================================================

    async def _save_tuning_history(self, result: TuningResult):
        """保存调优历史"""
        try:
            await self._redis.lpush(
                self.KEY_TUNING_HISTORY,
                json.dumps(result.to_dict()).encode()
            )
            # 限制长度（保留最近 100 条）
            await self._redis.ltrim(self.KEY_TUNING_HISTORY, 0, 99)
        except Exception as e:
            self.logger.error(f"保存调优历史失败: {e}")

    async def get_tuning_history(self, limit: int = 10) -> List[Dict[str, Any]]:
        """获取调优历史"""
        results = []
        try:
            raw = await self._redis.lrange(self.KEY_TUNING_HISTORY, 0, limit - 1)
            for entry in raw:
                if entry:
                    try:
                        results.append(json.loads(entry))
                    except json.JSONDecodeError:
                        continue
        except Exception as e:
            self.logger.error(f"获取调优历史失败: {e}")
        return results

    def get_statistics(self) -> Dict[str, Any]:
        """获取调优统计"""
        return {
            **self._stats,
            'strategy': self._strategy.value,
            'min_samples': self._min_samples,
            'last_tuning_at': self._last_tuning_at,
            'threshold_grid_combinations': len(self._threshold_grid.generate_combinations()),
        }

    # ============================================================
    # 调度管理
    # ============================================================

    def start_scheduler(self, check_interval: int = 3600):
        """
        启动调优定时调度

        Args:
            check_interval: 检查间隔（秒）
        """
        if self._scheduler_initialized:
            return

        try:
            from apscheduler.schedulers.asyncio import AsyncIOScheduler
            from apscheduler.triggers.interval import IntervalTrigger

            self._scheduler = AsyncIOScheduler()

            # 定时调优任务
            self._scheduler.add_job(
                self._scheduled_tuning,
                IntervalTrigger(seconds=check_interval),
                id='adaptive_tuning_job',
                name='自适应调优任务',
                replace_existing=True
            )

            self._scheduler.start()
            self._scheduler_initialized = True
            self.logger.info(f"调优调度器已启动，检查间隔: {check_interval}s")

        except ImportError:
            self.logger.warning("APScheduler 未安装，无法启动调优调度")


# ============================================================
# 便捷函数
# ============================================================

async def create_adaptive_tuner(
    redis_host: str = "localhost",
    redis_port: int = 6379,
    redis_db: int = 0,
    password: Optional[str] = None,
    rules_config_path: Optional[str] = None,
    strategy: TuningStrategy = TuningStrategy.STANDARD,
    min_samples: int = DEFAULT_MIN_SAMPLES,
    tuning_interval: int = DEFAULT_TUNING_INTERVAL,
) -> AdaptiveTuner:
    """
    创建自适应调优器

    Args:
        redis_host: Redis 主机
        redis_port: Redis 端口
        redis_db: Redis 数据库编号
        password: Redis 密码
        rules_config_path: 规则配置文件路径
        strategy: 调优策略
        min_samples: 最小样本量
        tuning_interval: 调优间隔

    Returns:
        配置好的 AdaptiveTuner 实例
    """
    tuner = AdaptiveTuner(
        redis_host=redis_host,
        redis_port=redis_port,
        redis_db=redis_db,
        password=password,
        rules_config_path=rules_config_path,
        strategy=strategy,
        min_samples=min_samples,
        tuning_interval=tuning_interval,
    )
    await tuner.initialize()
    return tuner
