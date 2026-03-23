# ============================================================
# 可解释的多维规则与特征打分体系
# ============================================================

from .base_rule import (
    BaseRule,
    RuleMetadata,
    RuleHit,
    RuleRegistry,
    load_rules_config,
    get_rules_from_config
)

from .url_rules import (
    create_url_rules,
    BlacklistExactMatchRule,
    BrandPhishingStrongRule,
    IPAddressAsHostRule,
    SuspiciousTLDRule,
    BrandNameConfusionRule,
    ShortURLServiceRule,
    LongURLRule,
    DeepPathRule,
    SuspiciousCharsRule,
    HTTPSDowngradeRule,
)

from .infra_rules import (
    create_infra_rules,
    SelfSignedCertRule,
    CertDomainMismatchRule,
    UntrustedCARule,
    ExpiredCertRule,
    VeryNewDomainRule,
    RecentlyRegisteredDomainRule,
    ExpiredDomainRule,
    FreeDNSServiceRule,
    ManyNameserversRule,
    CNAMERecordRule,
    MultipleIPsRule,
    ASNHighRiskCountryRule,
    BlacklistedIPRule,
    LongTTLRule,
)

from .html_rules import (
    create_html_rules,
    PasswordFormNoHTTPSRule,
    LoginFormPresentRule,
    PhishingKitIndicatorsRule,
    DataExfiltrationCodeRule,
    BrandLogoPresentRule,
    ExternalResourceHeavyRule,
    HiddenElementsRule,
    IFramePresentRule,
    ScriptObfuscationRule,
    RedirectScriptRule,
    ManyFormsRule,
    GenericTitleRule,
    SuspiciousMetaTagsRule,
    NoContactInfoRule,
)

from .scoring_engine import (
    ScoringEngine,
    RiskAssessmentResult,
    get_scoring_engine,
    calculate_risk_score,
    evaluate_single_url,
)

__all__ = [
    # 基础类
    'BaseRule',
    'RuleMetadata',
    'RuleHit',
    'RuleRegistry',
    'load_rules_config',
    'get_rules_from_config',
    # URL规则
    'create_url_rules',
    'BlacklistExactMatchRule',
    'BrandPhishingStrongRule',
    'IPAddressAsHostRule',
    'SuspiciousTLDRule',
    'BrandNameConfusionRule',
    'ShortURLServiceRule',
    'LongURLRule',
    'DeepPathRule',
    'SuspiciousCharsRule',
    'HTTPSDowngradeRule',
    # 基础设施规则
    'create_infra_rules',
    'SelfSignedCertRule',
    'CertDomainMismatchRule',
    'UntrustedCARule',
    'ExpiredCertRule',
    'VeryNewDomainRule',
    'RecentlyRegisteredDomainRule',
    'ExpiredDomainRule',
    'FreeDNSServiceRule',
    'ManyNameserversRule',
    'CNAMERecordRule',
    'MultipleIPsRule',
    'ASNHighRiskCountryRule',
    'BlacklistedIPRule',
    'LongTTLRule',
    # HTML规则
    'create_html_rules',
    'PasswordFormNoHTTPSRule',
    'LoginFormPresentRule',
    'PhishingKitIndicatorsRule',
    'DataExfiltrationCodeRule',
    'BrandLogoPresentRule',
    'ExternalResourceHeavyRule',
    'HiddenElementsRule',
    'IFramePresentRule',
    'ScriptObfuscationRule',
    'RedirectScriptRule',
    'ManyFormsRule',
    'GenericTitleRule',
    'SuspiciousMetaTagsRule',
    'NoContactInfoRule',
    # 评分引擎
    'ScoringEngine',
    'RiskAssessmentResult',
    'get_scoring_engine',
    'calculate_risk_score',
    'evaluate_single_url',
]
