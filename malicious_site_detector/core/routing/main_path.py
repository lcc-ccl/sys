# ============================================================
# 主判通道模块 - Main Path
# 整合 ScoringEngine 执行多维规则打分
# 目标：根据规则评分决定拦截/放行/复核
# ============================================================

import time
import asyncio
import logging
from typing import Any, Dict, List, Optional, Callable
from dataclasses import dataclass, field
from enum import Enum

from ..scoring.scoring_engine import (
    ScoringEngine,
    RiskAssessmentResult
)

logger = logging.getLogger(__name__)


# ============================================================
# 数据结构定义
# ============================================================

class RouteDecision(Enum):
    """主判通道路由决策"""
    BLOCK = "block"      # 直接拦截
    PASS = "pass"        # 直接放行
    REVIEW = "review"   # 进入复核通道
    UNKNOWN = "unknown"  # 无法确定


@dataclass
class MainPathResult:
    """
    主判通道评估结果
    """
    decision: RouteDecision
    scoring_result: RiskAssessmentResult
    route_to: str  # block / pass / review
    confidence: float
    evidence: str = ""
    processing_time_ms: float = 0.0

    @property
    def is_decisive(self) -> bool:
        """是否做出明确决策"""
        return self.decision in (RouteDecision.BLOCK, RouteDecision.PASS)


@dataclass
class MainPathConfig:
    """
    主判通道配置
    """
    # 拦截阈值
    block_threshold: float = 80.0    # 综合评分 > 80 且置信度 > 0.8 → 拦截
    block_confidence: float = 0.8

    # 放行阈值
    pass_threshold: float = 50.0     # 综合评分 < 50 且置信度 > 0.8 → 放行
    pass_confidence: float = 0.8

    # 灰区（触发复核）
    gray_zone_low: float = 50.0    # 评分 50-80
    gray_zone_high: float = 80.0
    gray_zone_confidence: float = 0.8  # 置信度 < 0.8 也触发复核

    # 异步执行
    async_mode: bool = True

    # 缓存
    enable_caching: bool = True
    cache_ttl: int = 3600


# ============================================================
# 主判通道评估器
# ============================================================

class MainPathEvaluator:
    """
    主判通道评估器
    调用 ScoringEngine 执行多维规则打分，并根据结果决定路由
    """

    def __init__(
        self,
        scoring_engine: Optional[ScoringEngine] = None,
        config: Optional[MainPathConfig] = None
    ):
        """
        初始化主判通道

        Args:
            scoring_engine: 评分引擎实例
            config: 通道配置
        """
        self.config = config or MainPathConfig()
        self._scoring_engine = scoring_engine
        self._result_cache: Dict[str, MainPathResult] = {}

    @property
    def scoring_engine(self) -> ScoringEngine:
        """获取评分引擎（懒加载）"""
        if self._scoring_engine is None:
            self._scoring_engine = ScoringEngine(verbose=False)
        return self._scoring_engine

    async def evaluate(self, target_data: Dict[str, Any]) -> MainPathResult:
        """
        执行主判通道评估

        评估流程：
        1. 检查缓存
        2. 调用 ScoringEngine 执行打分
        3. 根据阈值决定路由

        Args:
            target_data: 目标数据（包含探测结果）

        Returns:
            主判通道评估结果
        """
        start_time = time.time()

        # 提取 URL 用于缓存
        url = target_data.get('url', 'unknown')

        # ===== 步骤1：检查缓存 =====
        if self.config.enable_caching and url in self._result_cache:
            cached_result = self._result_cache[url]

            # 检查缓存是否过期
            cached_time = getattr(cached_result, '_cached_at', 0)
            if time.time() - cached_time < self.config.cache_ttl:
                logger.debug(f"主判通道缓存命中: {url}")
                return cached_result

        # ===== 步骤2：执行评分 =====
        try:
            # 异步执行评分
            if self.config.async_mode and asyncio.iscoroutinefunction(
                self.scoring_engine.calculate_risk_score
            ):
                scoring_result = await self.scoring_engine.calculate_risk_score(target_data)
            else:
                scoring_result = self.scoring_engine.calculate_risk_score(target_data)

        except Exception as e:
            logger.error(f"评分执行失败: {e}")
            # 评分失败时，返回UNKNOWN让系统进行复核
            return MainPathResult(
                decision=RouteDecision.UNKNOWN,
                scoring_result=None,
                route_to='review',
                confidence=0.0,
                evidence=f"评分异常: {str(e)}",
                processing_time_ms=(time.time() - start_time) * 1000
            )

        # ===== 步骤3：根据阈值决定路由 =====
        result = self._route_by_thresholds(scoring_result)
        result.processing_time_ms = (time.time() - start_time) * 1000

        # ===== 步骤4：更新缓存 =====
        if self.config.enable_caching:
            result._cached_at = time.time()  # 标记缓存时间
            self._result_cache[url] = result

        return result

    def _route_by_thresholds(self, scoring_result: RiskAssessmentResult) -> MainPathResult:
        """
        根据阈值决定路由

        路由逻辑：
        - 综合评分 > 80 且置信度 > 0.8 → 直接拦截
        - 综合评分 < 50 且置信度 > 0.8 → 直接放行
        - 落在"灰区"（评分 50-80）或置信度低 → 触发复核通道
        """
        total_score = scoring_result.total_score
        confidence = scoring_result.confidence

        # === 拦截判断 ===
        if (total_score > self.config.block_threshold and
            confidence >= self.config.block_confidence):
            return MainPathResult(
                decision=RouteDecision.BLOCK,
                scoring_result=scoring_result,
                route_to='block',
                confidence=confidence,
                evidence=(
                    f"综合评分 {total_score} > {self.config.block_threshold} "
                    f"且置信度 {confidence:.1%} >= {self.config.block_confidence:.1%}"
                )
            )

        # === 放行判断 ===
        if (total_score < self.config.pass_threshold and
            confidence >= self.config.pass_confidence):
            return MainPathResult(
                decision=RouteDecision.PASS,
                scoring_result=scoring_result,
                route_to='pass',
                confidence=confidence,
                evidence=(
                    f"综合评分 {total_score} < {self.config.pass_threshold} "
                    f"且置信度 {confidence:.1%} >= {self.config.pass_confidence:.1%}"
                )
            )

        # === 灰区处理 ===
        # 评分在灰区但高置信度 → 也需要复核确认
        if (self.config.gray_zone_low <= total_score <= self.config.gray_zone_high or
            confidence < self.config.gray_zone_confidence):
            return MainPathResult(
                decision=RouteDecision.REVIEW,
                scoring_result=scoring_result,
                route_to='review',
                confidence=confidence,
                evidence=(
                    f"落在灰区: 评分={total_score}, 置信度={confidence:.1%} "
                    f"(灰区范围: {self.config.gray_zone_low}-{self.config.gray_zone_high})"
                )
            )

        # === 默认进入复核 ===
        return MainPathResult(
            decision=RouteDecision.UNKNOWN,
            scoring_result=scoring_result,
            route_to='review',
            confidence=confidence,
            evidence="默认路由至复核通道"
        )

    def clear_cache(self):
        """清空结果缓存"""
        self._result_cache.clear()
        logger.info("主判通道缓存已清空")

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息"""
        return {
            'cached_results': len(self._result_cache),
            'config': {
                'block_threshold': self.config.block_threshold,
                'pass_threshold': self.config.pass_threshold,
                'gray_zone': f"{self.config.gray_zone_low}-{self.config.gray_zone_high}",
                'confidence_threshold': self.config.block_confidence
            }
        }


# ============================================================
# 批量评估支持
# ============================================================

class MainPathBatchEvaluator:
    """
    主判通道批量评估器
    支持并发评估多个目标
    """

    def __init__(
        self,
        evaluator: Optional[MainPathEvaluator] = None,
        max_concurrency: int = 10
    ):
        """
        初始化批量评估器

        Args:
            evaluator: 主判通道评估器
            max_concurrency: 最大并发数
        """
        self.evaluator = evaluator or MainPathEvaluator()
        self._semaphore = asyncio.Semaphore(max_concurrency)

    async def evaluate_batch(
        self,
        targets: List[Dict[str, Any]],
        stop_on_decisive: bool = False
    ) -> List[MainPathResult]:
        """
        批量评估

        Args:
            targets: 目标数据列表
            stop_on_decisive: 遇到明确决策（BLOCK）时是否停止

        Returns:
            评估结果列表
        """
        results = []

        for target in targets:
            async with self._semaphore:
                result = await self.evaluator.evaluate(target)
                results.append(result)

                # 如果遇到明确的拦截决策，可以提前停止
                if stop_on_decisive and result.decision == RouteDecision.BLOCK:
                    logger.warning(
                        f"批量评估中遇到高危目标: {target.get('url', 'unknown')}"
                    )
                    # 继续处理但不停止

        return results

    async def evaluate_parallel(
        self,
        targets: List[Dict[str, Any]]
    ) -> List[MainPathResult]:
        """
        并行评估（所有目标同时评估）

        Args:
            targets: 目标数据列表

        Returns:
            评估结果列表
        """
        tasks = [self.evaluator.evaluate(target) for target in targets]
        return await asyncio.gather(*tasks, return_exceptions=True)


# ============================================================
# 结果聚合器
# ============================================================

class MainPathResultAggregator:
    """
    主判通道结果聚合器
    将多个评估结果聚合成最终决策
    """

    @staticmethod
    def aggregate(results: List[MainPathResult]) -> MainPathResult:
        """
        聚合多个评估结果

        使用投票机制：
        1. 统计 BLOCK / PASS / REVIEW 数量
        2. 按多数票决定最终结果
        3. 置信度取平均值
        """
        if not results:
            return MainPathResult(
                decision=RouteDecision.UNKNOWN,
                scoring_result=None,
                route_to='review',
                confidence=0.0,
                evidence="无评估结果"
            )

        # 投票统计
        votes = {
            RouteDecision.BLOCK: 0,
            RouteDecision.PASS: 0,
            RouteDecision.REVIEW: 0,
            RouteDecision.UNKNOWN: 0
        }

        avg_confidence = 0.0
        scoring_results = []

        for result in results:
            votes[result.decision] += 1
            avg_confidence += result.confidence
            if result.scoring_result:
                scoring_results.append(result.scoring_result)

        avg_confidence /= len(results)

        # 多数票决定
        max_vote = max(votes.values())
        winners = [d for d, v in votes.items() if v == max_vote]

        # 优先选择明确决策
        if RouteDecision.BLOCK in winners:
            final_decision = RouteDecision.BLOCK
        elif RouteDecision.PASS in winners:
            final_decision = RouteDecision.PASS
        else:
            final_decision = RouteDecision.REVIEW

        # 选择一个代表性的评分结果
        representative = scoring_results[0] if scoring_results else None

        return MainPathResult(
            decision=final_decision,
            scoring_result=representative,
            route_to=final_decision.value,
            confidence=avg_confidence,
            evidence=f"聚合结果: BLOCK={votes[RouteDecision.BLOCK]}, "
                    f"PASS={votes[RouteDecision.PASS]}, "
                    f"REVIEW={votes[RouteDecision.REVIEW]}",
        )

    @staticmethod
    def summarize(results: List[MainPathResult]) -> Dict[str, Any]:
        """
        生成结果摘要

        Returns:
            包含统计信息的字典
        """
        if not results:
            return {'total': 0}

        votes = {d: 0 for d in RouteDecision}
        total_score = 0
        avg_confidence = 0
        high_risk_count = 0

        for result in results:
            votes[result.decision] += 1
            avg_confidence += result.confidence

            if result.scoring_result:
                total_score += result.scoring_result.total_score
                if result.scoring_result.risk_level == 'High Risk':
                    high_risk_count += 1

        return {
            'total': len(results),
            'by_decision': {d.value: v for d, v in votes.items()},
            'block_rate': votes[RouteDecision.BLOCK] / len(results),
            'pass_rate': votes[RouteDecision.PASS] / len(results),
            'review_rate': votes[RouteDecision.REVIEW] / len(results),
            'avg_confidence': avg_confidence / len(results),
            'avg_score': total_score / len(results) if results else 0,
            'high_risk_count': high_risk_count
        }
