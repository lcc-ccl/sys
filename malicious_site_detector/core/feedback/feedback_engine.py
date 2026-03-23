# ============================================================
# 信誉情报与闭环反馈主控引擎 - Feedback Engine
# 统筹所有反馈子模块，实现情报融合与规则演进的闭环
# ============================================================

import os
import time
import asyncio
import logging
import threading
from typing import (
    Any, Dict, List, Optional, Callable, Awaitable
)
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timezone
import json

import aiohttp
import redis.asyncio as redis

from .intel_syncer import (
    IntelSyncer, IntelSource, IntelSourceType,
    create_intel_syncer,
)
from .result_feedback import (
    ResultFeedbackProcessor, HighRiskResult,
    create_result_feedback_processor,
)
from .hard_example_manager import (
    HardExampleManager, HardExample, HardExampleStatus,
    create_hard_example_manager,
)
from .adaptive_tuner import (
    AdaptiveTuner, TuningStrategy, TuningResult,
    create_adaptive_tuner,
)

logger = logging.getLogger(__name__)


# ============================================================
# 配置与数据结构
# ============================================================

class FeedbackMode(Enum):
    """
    反馈引擎运行模式

    - STANDALONE: 独立运行（测试/演示）
    - INTEGRATED: 集成模式（与 RouterEngine 深度集成）
    - SERVER: 服务模式（提供 REST API）
    """
    STANDALONE = "standalone"
    INTEGRATED = "integrated"
    SERVER = "server"


@dataclass
class FeedbackConfig:
    """
    反馈引擎配置

    所有子模块的配置在此统一管理
    """
    # 运行模式
    mode: FeedbackMode = FeedbackMode.STANDALONE

    # Redis 连接
    redis_host: str = "localhost"
    redis_port: int = 6379
    redis_db: int = 0
    redis_password: Optional[str] = None

    # 情报同步配置
    intel_sync_enabled: bool = True
    intel_sync_interval_seconds: int = 300     # 情报同步间隔
    intel_sources: List[str] = field(default_factory=list)  # 启用的情报源列表

    # 结果反馈配置
    feedback_enabled: bool = True
    high_risk_threshold: int = 80              # 高危阈值（与 ScoringEngine 一致）
    blacklist_ttl_seconds: int = 604800        # 黑名单 TTL（7天）
    fingerprint_ttl_seconds: int = 2592000     # 指纹 TTL（30天）

    # 难例管理配置
    hard_example_enabled: bool = True
    gray_zone_low: int = 50                   # 灰区下界
    gray_zone_high: int = 80                  # 灰区上界
    reprobe_interval_seconds: int = 86400      # 二次探测间隔（24小时）
    max_reprobe_count: int = 3                # 最大探测次数

    # 自适应调优配置
    tuning_enabled: bool = True
    tuning_strategy: TuningStrategy = TuningStrategy.STANDARD
    tuning_interval_seconds: int = 86400       # 调优间隔（24小时）
    tuning_min_samples: int = 100             # 调优最小样本量

    # 外部上报配置
    reporting_enabled: bool = True
    report_batch_size: int = 50              # 上报批次大小
    report_interval_seconds: int = 300        # 上报间隔

    # 规则配置文件路径
    rules_config_path: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'FeedbackConfig':
        """从字典创建配置"""
        if 'mode' in data and isinstance(data['mode'], str):
            data['mode'] = FeedbackMode(data['mode'])
        if 'tuning_strategy' in data and isinstance(data['tuning_strategy'], str):
            data['tuning_strategy'] = TuningStrategy(data['tuning_strategy'])
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


@dataclass
class FeedbackStatistics:
    """
    反馈引擎整体统计

    汇总所有子模块的统计信息
    """
    # 引擎状态
    running: bool = False
    uptime_seconds: float = 0.0
    start_time: float = 0.0

    # 情报同步
    intel_sync_total: int = 0
    intel_entries_synced: int = 0
    intel_sources_active: int = 0

    # 结果反馈
    high_risk_processed: int = 0
    blacklist_added: int = 0
    fingerprint_added: int = 0
    external_reports_sent: int = 0

    # 难例管理
    hard_examples_captured: int = 0
    hard_examples_resolved: int = 0
    hard_examples_pending: int = 0
    reprobes_executed: int = 0

    # 自适应调优
    tuning_cycles_run: int = 0
    tuning_improvement_avg: float = 0.0
    rules_adjusted: int = 0
    thresholds_changed: int = 0

    # 子模块统计
    intel_stats: Dict[str, Any] = field(default_factory=dict)
    feedback_stats: Dict[str, Any] = field(default_factory=dict)
    hard_example_stats: Dict[str, Any] = field(default_factory=dict)
    tuning_stats: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            'running': self.running,
            'uptime_seconds': round(self.uptime_seconds, 2),
            'start_time': datetime.fromtimestamp(self.start_time).isoformat(),
            'intel_sync': {
                'total_syncs': self.intel_sync_total,
                'total_entries': self.intel_entries_synced,
                'active_sources': self.intel_sources_active,
            },
            'result_feedback': {
                'high_risk_processed': self.high_risk_processed,
                'blacklist_added': self.blacklist_added,
                'fingerprint_added': self.fingerprint_added,
                'external_reports': self.external_reports_sent,
            },
            'hard_examples': {
                'captured': self.hard_examples_captured,
                'resolved': self.hard_examples_resolved,
                'pending': self.hard_examples_pending,
                'reprobes': self.reprobes_executed,
            },
            'adaptive_tuning': {
                'cycles_run': self.tuning_cycles_run,
                'avg_improvement': round(self.tuning_improvement_avg, 4),
                'rules_adjusted': self.rules_adjusted,
                'thresholds_changed': self.thresholds_changed,
            },
            'submodule_stats': {
                'intel': self.intel_stats,
                'feedback': self.feedback_stats,
                'hard_example': self.hard_example_stats,
                'tuning': self.tuning_stats,
            }
        }


# ============================================================
# 主控引擎
# ============================================================

class FeedbackEngine:
    """
    信誉情报与闭环反馈主控引擎

    核心职责：
    1. 统一管理所有反馈子模块的生命周期
    2. 建立子模块间的协作链路
    3. 提供统一的事件总线和回调机制
    4. 汇总统计信息，提供监控接口

    整体架构：
    ┌──────────────────────────────────────────────────────────────┐
    │                     FeedbackEngine                          │
    │  ┌─────────────────────────────────────────────────────────┐│
    │  │  IntelSyncer（外部情报同步）                            ││
    │  │  - 定时拉取 Google SB / PhishTank / URLhaus 等        ││
    │  │  - 写入 Redis intel:* 键                               ││
    │  │  - 动态调整情报源权重 ←─────────┐                      ││
    │  └─────────────────────────────────────────────────────────┘│
    │                            │                                 │
    │  ┌─────────────────────────────────────────────────────────┐│
    │  │  ResultFeedbackProcessor（高危结果反馈）                 ││
    │  │  - 监听 RouterEngine 高危判定                           ││
    │  │  - 写入黑名单 / 存储 HTML 指纹                         ││
    │  │  - 触发外部上报（URLhaus / PhishTank）                 ││
    │  └─────────────────────────────────────────────────────────┘│
    │                            │                                 │
    │  ┌─────────────────────────────────────────────────────────┐│
    │  │  HardExampleManager（难例管理与二次探测）               ││
    │  │  - 捕获灰区难例                                        ││
    │  │  - 定期二次探测                                        ││
    │  │  - 状态演化（RESOLVED / ESCALATED）                   ││
    │  │  → 升级的 ESCALATED → 触发 ResultFeedback             ││
    │  │  → 降级的 RESOLVED → 提供误报样本给 AdaptiveTuner     ││
    │  └─────────────────────────────────────────────────────────┘│
    │                            │                                 │
    │  ┌─────────────────────────────────────────────────────────┐│
    │  │  AdaptiveTuner（自适应规则调优）                        ││
    │  │  - 收集规则命中率 / 误报率 / 冲突率                     ││
    │  │  - 执行网格搜索找最优阈值                               ││
    │  │  - 调整规则权重                                        ││
    │  │  → 调整后的权重 → 通知 ScoringEngine 重载规则          ││
    │  │  → 情报源权重变化 → 通知 IntelSyncer 调整             ││
    │  └─────────────────────────────────────────────────────────┘│
    └──────────────────────────────────────────────────────────────┘

    使用示例：
        config = FeedbackConfig(
            redis_host='localhost',
            intel_sync_enabled=True,
            hard_example_enabled=True,
            tuning_enabled=True,
        )
        engine = FeedbackEngine(config)
        await engine.initialize()

        # 注册高危结果回调（来自 RouterEngine）
        engine.register_routing_result_callback(my_router.on_result)

        # 启动引擎
        await engine.start()

        # 主动触发一次调优
        await engine.trigger_tuning()

        # 获取统计
        stats = engine.get_statistics()

        # 关闭
        await engine.shutdown()
    """

    def __init__(self, config: Optional[FeedbackConfig] = None):
        """
        初始化反馈引擎

        Args:
            config: 反馈引擎配置
        """
        self.config = config or FeedbackConfig()
        self.logger = logging.getLogger(f"{__name__}.FeedbackEngine")

        # 子模块实例
        self._intel_syncer: Optional[IntelSyncer] = None
        self._result_feedback: Optional[ResultFeedbackProcessor] = None
        self._hard_example_manager: Optional[HardExampleManager] = None
        self._adaptive_tuner: Optional[AdaptiveTuner] = None

        # HTTP 会话（共享）
        self._http_session: Optional[aiohttp.ClientSession] = None

        # 回调函数
        self._routing_result_callbacks: List[Callable[[Dict[str, Any]], Awaitable]] = []
        self._on_high_risk_callbacks: List[Callable[[HighRiskResult], Awaitable]] = []
        self._on_hard_example_resolved_callbacks: List[Callable[[HardExample], Awaitable]] = []
        self._on_tuning_complete_callbacks: List[Callable[[List[TuningResult]], Awaitable]] = []

        # 后台任务
        self._background_tasks: List[asyncio.Task] = []
        self._running = False
        self._start_time: float = 0.0

        # 统计
        self._stats = FeedbackStatistics()

        # Redis 连接
        self._redis_pool: Optional[redis.ConnectionPool] = None
        self._redis: Optional[redis.Redis] = None

    # ============================================================
    # 生命周期管理
    # ============================================================

    async def initialize(self) -> 'FeedbackEngine':
        """
        初始化所有子模块

        按照依赖关系顺序初始化：
        1. Redis 连接（基础依赖）
        2. HTTP 会话（网络请求）
        3. IntelSyncer（情报同步）
        4. ResultFeedbackProcessor（结果反馈）
        5. HardExampleManager（难例管理）
        6. AdaptiveTuner（自适应调优）
        """
        self.logger.info("=" * 60)
        self.logger.info("初始化反馈引擎...")
        self.logger.info("=" * 60)

        # 1. Redis 连接
        self._redis_pool = redis.ConnectionPool(
            host=self.config.redis_host,
            port=self.config.redis_port,
            db=self.config.redis_db,
            password=self.config.redis_password,
            max_connections=30,
            decode_responses=False
        )
        self._redis = redis.Redis(connection_pool=self._redis_pool)
        await self._redis.ping()
        self.logger.info(f"Redis 连接成功: {self.config.redis_host}:{self.config.redis_port}")

        # 2. HTTP 会话
        self._http_session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=30),
            connector=aiohttp.TCPConnector(limit=50)
        )
        self.logger.info("HTTP 会话已创建")

        # 3. 情报同步器
        if self.config.intel_sync_enabled:
            self.logger.info("初始化情报同步器...")
            self._intel_syncer = IntelSyncer(
                redis_host=self.config.redis_host,
                redis_port=self.config.redis_port,
                redis_db=self.config.redis_db,
                password=self.config.redis_password,
                http_session=self._http_session,
            )
            await self._intel_syncer.initialize()

            # 注册本地黑名单文件源
            base_dir = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
            local_bl_path = os.path.join(base_dir, 'input', 'blacklist.txt')
            if os.path.exists(local_bl_path):
                self._intel_syncer.register_local_file(local_bl_path, 'local_blacklist')
                self.logger.info(f"已注册本地黑名单文件: {local_bl_path}")

            self.logger.info("情报同步器初始化完成")

        # 4. 结果反馈处理器
        if self.config.feedback_enabled:
            self.logger.info("初始化结果反馈处理器...")
            self._result_feedback = ResultFeedbackProcessor(
                redis_host=self.config.redis_host,
                redis_port=self.config.redis_port,
                redis_db=self.config.redis_db,
                password=self.config.redis_password,
                http_session=self._http_session,
            )
            await self._result_feedback.initialize()

            # 注册高危结果回调
            self._result_feedback.add_high_risk_callback(self._on_high_risk_handler)
            self.logger.info("结果反馈处理器初始化完成")

        # 5. 难例管理器
        if self.config.hard_example_enabled:
            self.logger.info("初始化难例管理器...")
            self._hard_example_manager = HardExampleManager(
                redis_host=self.config.redis_host,
                redis_port=self.config.redis_port,
                redis_db=self.config.redis_db,
                password=self.config.redis_password,
                network_probe_callback=None,  # 可注入真实 NetworkProbe
                default_probe_interval=self.config.reprobe_interval_seconds,
                max_probe_count=self.config.max_reprobe_count,
            )
            await self._hard_example_manager.initialize()

            # 注册难例解决/升级回调
            self._hard_example_manager.add_resolved_callback(
                self._on_hard_example_resolved_handler
            )
            self._hard_example_manager.add_escalated_callback(
                self._on_hard_example_escalated_handler
            )
            self.logger.info("难例管理器初始化完成")

        # 6. 自适应调优器
        if self.config.tuning_enabled:
            self.logger.info("初始化自适应调优器...")
            self._adaptive_tuner = AdaptiveTuner(
                redis_host=self.config.redis_host,
                redis_port=self.config.redis_port,
                redis_db=self.config.redis_db,
                password=self.config.redis_password,
                rules_config_path=self.config.rules_config_path,
                strategy=self.config.tuning_strategy,
                min_samples=self.config.tuning_min_samples,
            )
            await self._adaptive_tuner.initialize()

            # 注册调优完成回调
            self._adaptive_tuner.add_tuning_complete_callback(
                self._on_tuning_complete_handler
            )
            self.logger.info("自适应调优器初始化完成")

        # 建立子模块间的协作链路
        await self._establish_wiring()

        self.logger.info("=" * 60)
        self.logger.info("反馈引擎初始化完成")
        self.logger.info("=" * 60)

        return self

    async def _establish_wiring(self):
        """
        建立子模块间的协作链路

        这是在 initialize() 中调用的关键方法，
        确保各子模块之间能够正确通信
        """
        # IntelSyncer → ScoringEngine 权重回调
        # 当情报源权重变化时，通知评分引擎
        if self._intel_syncer:
            async def on_intel_weight_change(source_name: str, new_weight: float):
                self.logger.info(f"情报源权重变更: [{source_name}] → {new_weight}")
                # 实际实现中，这里会通知 ScoringEngine 重载配置
                # scoring_engine.update_intel_source_weight(source_name, new_weight)

            self._intel_syncer.add_weight_change_callback(on_intel_weight_change)

        # AdaptiveTuner → IntelSyncer 情报源权重回调
        # 当调优器发现某情报源误报率高时，自动降低其权重
        if self._adaptive_tuner and self._intel_syncer:
            async def on_tuning_adjust_intel(source: str, new_weight: float):
                await self._intel_syncer.adjust_source_weight(
                    source,
                    new_weight,
                    reason="自适应调优器误报率分析"
                )

            # 将此回调注册到调优器（通过 IntelSyncer 的 adjust 方法间接调用）
            # 这里简化处理：tuner 会在 tune_intel_source_weights 后直接写回 Redis
            pass

        self.logger.debug("子模块协作链路已建立")

    async def start(self):
        """启动反馈引擎（启动后台任务）"""
        if self._running:
            self.logger.warning("反馈引擎已在运行中，跳过")
            return

        self._running = True
        self._start_time = time.time()
        self._stats.start_time = self._start_time
        self._stats.running = True

        self.logger.info("=" * 60)
        self.logger.info("启动反馈引擎...")
        self.logger.info("=" * 60)

        # 1. 启动情报同步调度器
        if self._intel_syncer and self.config.intel_sync_enabled:
            self._intel_syncer.start_scheduler(
                check_interval=self.config.intel_sync_interval_seconds
            )
            # 立即执行一次同步
            asyncio.create_task(self._intel_syncer.sync_all(force=True))

        # 2. 启动外部上报队列处理循环
        if self._result_feedback and self.config.reporting_enabled:
            task = asyncio.create_task(self._report_queue_processor_loop())
            self._background_tasks.append(task)

        # 3. 启动难例二次探测处理循环
        if self._hard_example_manager and self.config.hard_example_enabled:
            task = asyncio.create_task(self._reprobe_processor_loop())
            self._background_tasks.append(task)

        # 4. 启动自适应调优调度器
        if self._adaptive_tuner and self.config.tuning_enabled:
            self._adaptive_tuner.start_scheduler(
                check_interval=self.config.tuning_interval_seconds
            )

        self.logger.info("反馈引擎已启动，所有后台任务已创建")

    async def shutdown(self):
        """关闭反馈引擎"""
        if not self._running:
            return

        self.logger.info("关闭反馈引擎...")

        # 1. 停止后台任务
        for task in self._background_tasks:
            task.cancel()

        # 2. 关闭各子模块
        if self._intel_syncer:
            await self._intel_syncer.close()

        if self._result_feedback:
            await self._result_feedback.close()

        if self._hard_example_manager:
            await self._hard_example_manager.close()

        if self._adaptive_tuner:
            await self._adaptive_tuner.close()

        # 3. 关闭 HTTP 会话
        if self._http_session:
            await self._http_session.close()

        # 4. 关闭 Redis
        if self._redis:
            await self._redis.close()
        if self._redis_pool:
            await self._redis_pool.disconnect()

        self._running = False
        self._stats.running = False
        self.logger.info("反馈引擎已关闭")

    # ============================================================
    # 后台任务循环
    # ============================================================

    async def _report_queue_processor_loop(self):
        """
        外部上报队列处理循环

        定期从 Redis 队列中取出待上报的威胁情报，
        批量向 URLhaus / PhishTank 等平台发送
        """
        self.logger.info("启动外部上报队列处理器")
        while self._running:
            try:
                await asyncio.sleep(self.config.report_interval_seconds)

                if not self._result_feedback:
                    continue

                results = await self._result_feedback.process_report_queue()

                if results:
                    total = sum(results.values())
                    self._stats.external_reports_sent += total
                    self.logger.info(f"外部上报完成: {total} 条 ({results})")

            except asyncio.CancelledError:
                break
            except Exception as e:
                self.logger.error(f"上报队列处理异常: {e}")

        self.logger.info("外部上报队列处理器已停止")

    async def _reprobe_processor_loop(self):
        """
        难例二次探测处理循环

        定期从 Redis ZSET 中取出已到期的难例，
        执行二次探测并根据结果更新状态
        """
        self.logger.info("启动难例二次探测处理器")
        while self._running:
            try:
                await asyncio.sleep(60)  # 每分钟检查一次

                if not self._hard_example_manager:
                    continue

                results = await self._hard_example_manager.process_due_reprobes(max_items=50)

                if results.get('processed', 0) > 0:
                    self._stats.reprobes_executed += results.get('processed', 0)
                    self.logger.info(
                        f"二次探测完成: 处理 {results['processed']} 个，"
                        f"确认干净 {results.get('resolved_clean', 0)}，"
                        f"确认恶意 {results.get('resolved_malicious', 0)}，"
                        f"升级 {results.get('escalated', 0)}"
                    )

            except asyncio.CancelledError:
                break
            except Exception as e:
                self.logger.error(f"二次探测处理异常: {e}")

        self.logger.info("难例二次探测处理器已停止")

    # ============================================================
    # 核心事件处理
    # ============================================================

    async def _on_high_risk_handler(self, high_risk: HighRiskResult):
        """处理高危结果（内部回调）"""
        self.logger.info(f"处理高危结果: {high_risk.url}")
        self._stats.high_risk_processed += 1
        self._stats.blacklist_added += 1

        # 触发外部注册的回调
        for callback in self._on_high_risk_callbacks:
            try:
                await callback(high_risk)
            except Exception as e:
                self.logger.error(f"高危结果回调失败: {e}")

    async def _on_hard_example_resolved_handler(self, hard_example: HardExample):
        """
        处理难例解决事件

        当难例被确认为干净后，将样本反馈给 AdaptiveTuner
        用于降低相关规则的权重（减少误报）
        """
        self.logger.info(
            f"难例确认干净: {hard_example.url} "
            f"(probe_count={hard_example.probe_count})"
        )
        self._stats.hard_examples_resolved += 1

        # 记录为误报样本（用于调优）
        if self._adaptive_tuner and hard_example.hit_rules:
            for rule in hard_example.hit_rules:
                await self._adaptive_tuner.record_rule_hit(
                    rule_name=rule.get('rule_name', ''),
                    category=rule.get('category', ''),
                    severity=rule.get('severity', ''),
                    is_true_positive=False,
                    is_false_positive=True,  # 确认为误报
                    caused_conflict=hard_example.category == 'conflict',
                )

    async def _on_hard_example_escalated_handler(self, hard_example: HardExample):
        """
        处理难例升级事件

        当难例被确认为恶意后，将其作为新发现的威胁
        加入黑名单和指纹库
        """
        self.logger.info(
            f"难例升级为高危: {hard_example.url} "
            f"(final_score={hard_example.total_score})"
        )

        # 将升级的难例作为高危结果处理
        if self._result_feedback:
            routing_result = {
                'target_url': hard_example.url,
                'total_score': 85,  # 升级后使用较高评分
                'confidence': 0.7,
                'risk_level': 'High Risk',
                'main_path_result': {
                    'scoring_result': {
                        'hit_rules': hard_example.hit_rules,
                        'score_breakdown': {
                            'url_score': hard_example.url_score,
                            'infra_score': hard_example.infra_score,
                            'html_score': hard_example.html_score,
                        }
                    }
                },
                'probe_data': {},
            }
            await self._result_feedback.process_result(routing_result)

        # 触发外部注册的回调
        for callback in self._on_hard_example_resolved_callbacks:
            try:
                await callback(hard_example)
            except Exception as e:
                self.logger.error(f"难例升级回调失败: {e}")

    async def _on_tuning_complete_handler(self, result: TuningResult):
        """处理调优完成事件"""
        self.logger.info(
            f"调优周期完成: F1 {result.f1_before:.4f} → {result.f1_after:.4f} "
            f"(改善 {result.improvement:.2%}, 应用={result.applied})"
        )
        self._stats.tuning_cycles_run += 1
        self._stats.rules_adjusted += len(result.rule_updates)
        if result.threshold_changes:
            self._stats.thresholds_changed += 1

        # 触发外部注册的回调
        for callback in self._on_tuning_complete_callbacks:
            try:
                await callback([result])
            except Exception as e:
                self.logger.error(f"调优完成回调失败: {e}")

    # ============================================================
    # 公共 API
    # ============================================================

    async def process_routing_result(self, routing_result: Dict[str, Any]) -> bool:
        """
        处理来自 RouterEngine 的路由结果（主入口）

        这是 FeedbackEngine 被 RouterEngine 调用的主要入口方法。
        根据结果类型，自动触发相应的反馈处理：

        - 高危（score ≥ 80） → ResultFeedbackProcessor → 黑名单 + 指纹 + 外部上报
        - 灰区（50 ≤ score < 80） → HardExampleManager → 难例捕获

        Args:
            routing_result: 路由结果字典

        Returns:
            是否被反馈引擎处理
        """
        url = routing_result.get('target_url', '')
        total_score = routing_result.get('total_score', 0)

        self.logger.debug(f"处理路由结果: {url} (score={total_score})")

        processed = False

        # 1. 高危结果 → 结果反馈处理器
        if (self._result_feedback and
            self.config.feedback_enabled and
                total_score >= self.config.high_risk_threshold):
            result = await self._result_feedback.process_result(routing_result)
            if result:
                processed = True
                self.logger.info(f"高危结果已处理: {url}")

        # 2. 灰区结果 → 难例管理器
        if (self._hard_example_manager and
            self.config.hard_example_enabled and
                self.config.gray_zone_low <= total_score < self.config.gray_zone_high):
            he = await self._hard_example_manager.capture(routing_result)
            if he:
                processed = True
                self._stats.hard_examples_captured += 1
                self.logger.info(f"灰区难例已捕获: {url} (category={he.category})")

        # 3. 记录评估日志（用于后续调优）
        if self._adaptive_tuner and self.config.tuning_enabled:
            # 从路由结果中提取实际标签（如果有）
            actual_label = routing_result.get('actual_label', 0)
            await self._adaptive_tuner.record_evaluation(
                url=url,
                total_score=total_score,
                confidence=routing_result.get('confidence', 0.0),
                actual_label=actual_label,
            )

        return processed

    def register_routing_result_callback(
        self,
        callback: Callable[[Dict[str, Any]], Awaitable]
    ):
        """
        注册路由结果回调

        当 FeedbackEngine 处理完一个结果后，会调用这些回调
        """
        self._routing_result_callbacks.append(callback)

    def register_high_risk_callback(
        self,
        callback: Callable[[HighRiskResult], Awaitable]
    ):
        """注册高危结果回调"""
        self._on_high_risk_callbacks.append(callback)

    def register_tuning_complete_callback(
        self,
        callback: Callable[[List[TuningResult]], Awaitable]
    ):
        """注册调优完成回调"""
        self._on_tuning_complete_callbacks.append(callback)

    async def trigger_sync(self, force: bool = False) -> Dict[str, int]:
        """
        手动触发情报同步

        Args:
            force: 是否强制同步（忽略时间间隔）

        Returns:
            同步统计
        """
        if not self._intel_syncer:
            return {}
        return await self._intel_syncer.sync_all(force=force)

    async def trigger_tuning(self) -> List[TuningResult]:
        """
        手动触发一次完整调优

        Returns:
            调优结果列表
        """
        if not self._adaptive_tuner:
            return []
        return await self._adaptive_tuner.run_full_tuning_cycle()

    async def get_statistics(self) -> Dict[str, Any]:
        """
        获取完整统计信息

        Returns:
            统计字典
        """
        # 更新时间
        self._stats.uptime_seconds = time.time() - self._start_time

        # 汇总子模块统计
        if self._intel_syncer:
            self._stats.intel_stats = self._intel_syncer.get_statistics()
            self._stats.intel_sync_total = self._stats.intel_stats.get('total_syncs', 0)
            self._stats.intel_entries_synced = self._stats.intel_stats.get('total_entries_synced', 0)
            self._stats.intel_sources_active = sum(
                1 for s in self._stats.intel_stats.get('sources', {}).values()
                if s.get('enabled', False)
            )

        if self._result_feedback:
            self._stats.feedback_stats = self._result_feedback.get_statistics()
            self._stats.high_risk_processed = self._stats.feedback_stats.get(
                'total_high_risk_processed', 0
            )
            self._stats.blacklist_added = self._stats.feedback_stats.get(
                'blacklist_added', 0
            )
            self._stats.fingerprint_added = self._stats.feedback_stats.get(
                'fingerprint_added', 0
            )

        if self._hard_example_manager:
            self._stats.hard_example_stats = await self._hard_example_manager.get_statistics()
            self._stats.hard_examples_captured = self._stats.hard_example_stats.get(
                'total_captured', 0
            )
            self._stats.hard_examples_resolved = self._stats.hard_example_stats.get(
                'total_resolved', 0
            )
            self._stats.hard_examples_pending = self._stats.hard_example_stats.get(
                'queue_size', 0
            )

        if self._adaptive_tuner:
            self._stats.tuning_stats = self._adaptive_tuner.get_statistics()
            self._stats.tuning_cycles_run = self._stats.tuning_stats.get('total_tunings', 0)
            self._stats.tuning_improvement_avg = self._stats.tuning_stats.get(
                'avg_improvement', 0.0
            )

        return self._stats.to_dict()

    async def get_recent_high_risk(self, limit: int = 100) -> List[Dict[str, Any]]:
        """获取最近的高危记录"""
        if self._result_feedback:
            return await self._result_feedback.get_recent_high_risk(limit)
        return []

    async def get_hard_examples(
        self,
        status: Optional[HardExampleStatus] = None,
        limit: int = 100
    ) -> List[HardExample]:
        """获取难例列表"""
        if not self._hard_example_manager:
            return []

        if status:
            return await self._hard_example_manager.get_by_status(status)
        return await self._hard_example_manager.get_recent(limit)

    async def get_tuning_history(self, limit: int = 10) -> List[Dict[str, Any]]:
        """获取调优历史"""
        if self._adaptive_tuner:
            return await self._adaptive_tuner.get_tuning_history(limit)
        return []

    # ============================================================
    # 便捷属性
    # ============================================================

    @property
    def is_running(self) -> bool:
        """检查引擎是否在运行"""
        return self._running

    @property
    def intel_syncer(self) -> Optional[IntelSyncer]:
        """获取情报同步器"""
        return self._intel_syncer

    @property
    def result_feedback(self) -> Optional[ResultFeedbackProcessor]:
        """获取结果反馈处理器"""
        return self._result_feedback

    @property
    def hard_example_manager(self) -> Optional[HardExampleManager]:
        """获取难例管理器"""
        return self._hard_example_manager

    @property
    def adaptive_tuner(self) -> Optional[AdaptiveTuner]:
        """获取自适应调优器"""
        return self._adaptive_tuner


# ============================================================
# 便捷函数
# ============================================================

async def create_feedback_engine(
    config: Optional[FeedbackConfig] = None,
) -> FeedbackEngine:
    """
    创建反馈引擎

    Args:
        config: 反馈引擎配置

    Returns:
        配置好的 FeedbackEngine 实例
    """
    engine = FeedbackEngine(config)
    await engine.initialize()
    return engine


# ============================================================
# 演示入口
# ============================================================

async def demo_feedback_engine():
    """
    演示：反馈引擎完整工作流

    展示如何：
    1. 初始化引擎
    2. 模拟 RouterEngine 的路由结果
    3. 触发高危反馈
    4. 触发难例捕获
    5. 获取统计信息
    """
    print("\n" + "=" * 60)
    print("演示：反馈引擎完整工作流")
    print("=" * 60 + "\n")

    # 创建配置
    config = FeedbackConfig(
        redis_host='localhost',
        redis_port=6379,
        intel_sync_enabled=True,
        feedback_enabled=True,
        hard_example_enabled=True,
        tuning_enabled=True,
    )

    # 初始化引擎
    engine = FeedbackEngine(config)
    await engine.initialize()

    try:
        # 1. 模拟高危路由结果（来自 RouterEngine）
        high_risk_result = {
            'target_url': 'https://example-phishing.demo/fake-login',
            'total_score': 85,
            'confidence': 0.92,
            'risk_level': 'High Risk',
            'final_decision': 'block',
            'main_path_result': {
                'scoring_result': {
                    'hit_rules': [
                        {
                            'rule_name': 'PhishingKeywordDetector',
                            'category': 'URL',
                            'severity': 'strong',
                            'score': 30,
                            'description': '检测到钓鱼关键词'
                        },
                        {
                            'rule_name': 'SuspiciousTLSCert',
                            'category': 'Infra',
                            'severity': 'medium',
                            'score': 20,
                            'description': 'SSL证书可疑'
                        }
                    ],
                    'score_breakdown': {
                        'url_score': 30,
                        'infra_score': 25,
                        'html_score': 30,
                    }
                }
            },
            'probe_data': {
                'html_content': '<html><body>Fake Login Page</body></html>',
                'page_title': 'Login - Secure Bank',
            }
        }

        print("1. 处理高危路由结果...")
        processed = await engine.process_routing_result(high_risk_result)
        print(f"   处理结果: {'已处理' if processed else '未处理'}")

        # 2. 模拟灰区路由结果
        gray_zone_result = {
            'target_url': 'https://unclear-site.demo/page',
            'total_score': 65,  # 灰区
            'confidence': 0.45,  # 低置信度
            'risk_level': 'Suspicious',
            'main_path_result': {
                'scoring_result': {
                    'hit_rules': [
                        {
                            'rule_name': 'ShortDomainRule',
                            'category': 'URL',
                            'severity': 'weak',
                            'score': 10,
                        },
                        {
                            'rule_name': 'OldDomain',
                            'category': 'Infra',
                            'severity': 'strong',
                            'score': 35,
                        }
                    ],
                    'score_breakdown': {
                        'url_score': 10,
                        'infra_score': 35,
                        'html_score': 20,
                    }
                }
            },
            'probe_data': {}
        }

        print("\n2. 处理灰区路由结果（难例捕获）...")
        processed2 = await engine.process_routing_result(gray_zone_result)
        print(f"   处理结果: {'已捕获为难例' if processed2 else '未处理'}")

        # 3. 获取统计
        print("\n3. 获取引擎统计...")
        stats = await engine.get_statistics()
        print(f"   高危已处理: {stats['result_feedback']['high_risk_processed']}")
        print(f"   黑名单已添加: {stats['result_feedback']['blacklist_added']}")
        print(f"   指纹已存储: {stats['result_feedback']['fingerprint_added']}")
        print(f"   难例已捕获: {stats['hard_examples']['captured']}")
        print(f"   难例待探测: {stats['hard_examples']['pending']}")

        print("\n演示完成！")

    finally:
        await engine.shutdown()


if __name__ == '__main__':
    asyncio.run(demo_feedback_engine())
