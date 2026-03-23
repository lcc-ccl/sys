# ============================================================
# 核心模块
# ============================================================

from .url_fetcher import (
    URLFetcher,
    URLNormalizer,
    CandidateURL,
    PhishTankSource,
    OpenPhishSource,
    LocalFileSource
)

from .network_probe import (
    NetworkProbe,
    DNSProbe,
    WHOISProbe,
    SSLProbe,
    HTTPProbe,
    DNSInfo,
    WHOISInfo,
    SSLInfo,
    HTTPResponse,
    RedirectHop,
    get_network_probe
)

from .page_renderer import (
    PageRenderer,
    PageContent,
    SuspiciousPatternMatcher,
    get_page_renderer
)

from .data_storage import (
    DataStorage,
    MySQLStorage,
    MongoDBStorage,
    get_data_storage
)

# 评分引擎模块
from .scoring import (
    ScoringEngine,
    RiskAssessmentResult,
    calculate_risk_score,
    evaluate_single_url,
    get_scoring_engine,
    BaseRule,
    RuleHit,
)

# 路由引擎模块
from .routing import (
    RouterEngine,
    RoutingResult,
    FinalDecision,
    RouterConfig,
    create_router_engine,
    evaluate_url,
    FastPathEvaluator,
    MainPathEvaluator,
    ReviewPathProcessor,
    DynamicController,
    LoadState,
    MetricsCollector,
)

# 反馈引擎模块
from .feedback import (
    FeedbackEngine,
    FeedbackConfig,
    FeedbackStatistics,
    create_feedback_engine,
    ResultFeedbackProcessor,
    HighRiskResult,
    FingerprintCache,
    ExternalReporter,
    ThreatIntelReport,
    create_result_feedback_processor,
    HardExampleManager,
    HardExample,
    HardExampleStatus,
    ReProbeScheduler,
    create_hard_example_manager,
    IntelSyncer,
    IntelSource,
    IntelSourceType,
    IntelEntry,
    GoogleSafeBrowsingSyncer,
    PhishTankSyncer,
    OpenPhishSyncer,
    VirusTotalSyncer,
    create_intel_syncer,
    AdaptiveTuner,
    TuningStrategy,
    ThresholdGrid,
    TuningResult,
    RulePerformance,
    create_adaptive_tuner,
)

__all__ = [
    # URL获取
    'URLFetcher',
    'URLNormalizer',
    'CandidateURL',
    'PhishTankSource',
    'OpenPhishSource',
    'LocalFileSource',
    # 网络探测
    'NetworkProbe',
    'DNSProbe',
    'WHOISProbe',
    'SSLProbe',
    'HTTPProbe',
    'DNSInfo',
    'WHOISInfo',
    'SSLInfo',
    'HTTPResponse',
    'RedirectHop',
    'get_network_probe',
    # 页面渲染
    'PageRenderer',
    'PageContent',
    'SuspiciousPatternMatcher',
    'get_page_renderer',
    # 数据存储
    'DataStorage',
    'MySQLStorage',
    'MongoDBStorage',
    'get_data_storage',
    # 评分引擎
    'ScoringEngine',
    'RiskAssessmentResult',
    'calculate_risk_score',
    'evaluate_single_url',
    'get_scoring_engine',
    'BaseRule',
    'RuleHit',
    # 路由引擎
    'RouterEngine',
    'RoutingResult',
    'FinalDecision',
    'RouterConfig',
    'create_router_engine',
    'evaluate_url',
    'FastPathEvaluator',
    'MainPathEvaluator',
    'ReviewPathProcessor',
    'DynamicController',
    'LoadState',
    'MetricsCollector',
    # 反馈引擎
    'FeedbackEngine',
    'FeedbackConfig',
    'FeedbackStatistics',
    'create_feedback_engine',
    'ResultFeedbackProcessor',
    'HighRiskResult',
    'FingerprintCache',
    'ExternalReporter',
    'ThreatIntelReport',
    'create_result_feedback_processor',
    'HardExampleManager',
    'HardExample',
    'HardExampleStatus',
    'ReProbeScheduler',
    'create_hard_example_manager',
    'IntelSyncer',
    'IntelSource',
    'IntelSourceType',
    'IntelEntry',
    'GoogleSafeBrowsingSyncer',
    'PhishTankSyncer',
    'OpenPhishSyncer',
    'VirusTotalSyncer',
    'create_intel_syncer',
    'AdaptiveTuner',
    'TuningStrategy',
    'ThresholdGrid',
    'TuningResult',
    'RulePerformance',
    'create_adaptive_tuner',
]
