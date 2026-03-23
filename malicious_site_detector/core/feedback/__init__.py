# ============================================================
# 信誉情报与闭环反馈模块
# Feedback Module - Intel Integration, Result Feedback & Adaptive Tuning
#
# 本模块包含四个核心子模块：
# 1. IntelSyncer      - 外部情报定时拉取与Redis同步
# 2. ResultFeedback   - 高危结果沉淀、指纹提取与外部上报
# 3. HardExampleManager - 难例队列维护与二次探测触发
# 4. AdaptiveTuner     - 基于统计数据的规则权重微调逻辑
# 5. FeedbackEngine   - 主控引擎，统筹上述流程
# ============================================================

from .feedback_engine import (
    FeedbackEngine,
    FeedbackConfig,
    FeedbackStatistics,
    create_feedback_engine,
)

from .result_feedback import (
    ResultFeedbackProcessor,
    HighRiskResult,
    FingerprintCache,
    ExternalReporter,
    ThreatIntelReport,
    create_result_feedback_processor,
)

from .hard_example_manager import (
    HardExampleManager,
    HardExample,
    HardExampleStatus,
    ReProbeScheduler,
    create_hard_example_manager,
)

from .intel_syncer import (
    IntelSyncer,
    IntelSource,
    IntelSourceType,
    IntelEntry,
    GoogleSafeBrowsingSyncer,
    PhishTankSyncer,
    OpenPhishSyncer,
    VirusTotalSyncer,
    create_intel_syncer,
)

from .adaptive_tuner import (
    AdaptiveTuner,
    TuningStrategy,
    ThresholdGrid,
    TuningResult,
    RulePerformance,
    create_adaptive_tuner,
)

__all__ = [
    # 主控引擎
    'FeedbackEngine',
    'FeedbackConfig',
    'FeedbackStatistics',
    'create_feedback_engine',
    # 结果反馈
    'ResultFeedbackProcessor',
    'HighRiskResult',
    'FingerprintCache',
    'ExternalReporter',
    'ThreatIntelReport',
    'create_result_feedback_processor',
    # 难例管理
    'HardExampleManager',
    'HardExample',
    'HardExampleStatus',
    'ReProbeScheduler',
    'create_hard_example_manager',
    # 情报同步
    'IntelSyncer',
    'IntelSource',
    'IntelSourceType',
    'IntelEntry',
    'GoogleSafeBrowsingSyncer',
    'PhishTankSyncer',
    'OpenPhishSyncer',
    'VirusTotalSyncer',
    'create_intel_syncer',
    # 自适应调优
    'AdaptiveTuner',
    'TuningStrategy',
    'ThresholdGrid',
    'TuningResult',
    'RulePerformance',
    'create_adaptive_tuner',
]
