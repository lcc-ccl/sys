# ============================================================
# URL规则模块
# 实现URL语法与模式特征检查规则
# 包含：黑名单匹配、品牌钓鱼、IP主机名、可疑TLD、短链接等规则
# ============================================================

import re
import os
import logging
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

from .base_rule import (
    BaseRule, RuleMetadata, RuleHit,
    RuleRegistry, load_rules_config, get_rules_from_config
)

logger = logging.getLogger(__name__)


# ============================================================
# 黑名单精确匹配规则
# ============================================================

class BlacklistExactMatchRule(BaseRule):
    """
    黑名单精确命中规则

    检查URL是否精确匹配本地或外部黑名单。
    命中此规则通常意味着极高的风险。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="BlacklistExactMatch",
            category="URL",
            severity="strong",
            score=100,
            description="URL精确命中本地或外部黑名单"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """
        检查URL是否命中黑名单

        检查来源：
        1. target_data['blacklists']['local'] - 本地黑名单
        2. target_data['blacklists']['external'] - 外部黑名单
        3. target_data['url_info']['in_blacklist'] - 已标记的黑名单URL
        """
        # 直接从url_info获取黑名单标记
        url_info = target_data.get('url_info', {})
        if url_info.get('in_blacklist'):
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"URL在黑名单中: {url_info.get('blacklist_source', 'unknown')}",
                confidence=1.0
            )

        # 从blacklists字段检查
        blacklists = target_data.get('blacklists', {})
        current_url = target_data.get('url', '') or target_data.get('url_info', {}).get('url', '')

        if not current_url:
            return None

        current_url_lower = current_url.lower()

        # 检查本地黑名单
        local_bl = blacklists.get('local', [])
        if isinstance(local_bl, list) and current_url_lower in [u.lower() for u in local_bl]:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"命中本地黑名单: {current_url}",
                confidence=1.0
            )

        # 检查外部黑名单
        external_bl = blacklists.get('external', [])
        if isinstance(external_bl, list) and current_url_lower in [u.lower() for u in external_bl]:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"命中外部黑名单: {current_url}",
                confidence=1.0
            )

        return None


# ============================================================
# 强品牌钓鱼规则
# ============================================================

class BrandPhishingStrongRule(BaseRule):
    """
    强品牌钓鱼规则

    检测页面标题包含知名品牌词但URL域名完全不匹配的情况。
    这是钓鱼网站的典型特征。
    """

    # 品牌关键词列表
    BRANDS = [
        'paypal', 'apple', 'microsoft', 'google', 'amazon',
        'facebook', 'netflix', 'ebay', 'bank', 'chase',
        'wellsfargo', 'citi', 'facebook', 'instagram',
        'twitter', 'linkedin', 'dropbox', 'adobe'
    ]

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="BrandPhishingStrong",
            category="URL",
            severity="strong",
            score=50,
            description="页面标题包含知名品牌词但URL域名完全不匹配"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """
        检测品牌钓鱼

        逻辑：
        1. 获取页面标题，检查是否包含品牌词
        2. 获取URL域名
        3. 检查域名是否与品牌相关（不包含品牌名）
        """
        # 获取URL域名
        url_info = target_data.get('url_info', {})
        domain = url_info.get('domain', '').lower()

        if not domain:
            return None

        # 提取纯域名（不含TLD）
        domain_parts = domain.split('.')
        base_domain = domain_parts[0] if domain_parts else ''

        # 获取页面标题
        page_content = target_data.get('page_content', {})
        html_summary = target_data.get('html_summary', {})
        title = (
            page_content.get('title', '') or
            html_summary.get('title', '') or
            target_data.get('title', '')
        ).lower()

        if not title:
            return None

        # 检查标题是否包含品牌词
        matched_brand = None
        for brand in self.BRANDS:
            if brand in title:
                matched_brand = brand
                break

        if not matched_brand:
            return None

        # 检查域名是否与品牌相关
        # 如果域名中不包含品牌名，且不是官方域名，则可能是钓鱼
        official_domains = {
            'paypal': ['paypal.com'],
            'apple': ['apple.com', 'icloud.com'],
            'microsoft': ['microsoft.com', 'live.com', 'outlook.com'],
            'google': ['google.com', 'googleusercontent.com'],
            'amazon': ['amazon.com', 'amazonaws.com'],
            'facebook': ['facebook.com', 'fb.com'],
            'netflix': ['netflix.com'],
            'ebay': ['ebay.com'],
            'chase': ['chase.com'],
            'wellsfargo': ['wellsfargo.com'],
            'citi': ['citi.com', 'citibank.com'],
        }

        # 检查是否是官方域名
        official_list = official_domains.get(matched_brand, [])
        is_official = any(official in domain for official in official_list)

        if is_official:
            return None

        # 检查域名中是否包含品牌名的混淆变体
        brand_variants = self._get_brand_variants(matched_brand)
        domain_contains_brand = any(variant in base_domain for variant in brand_variants)

        if not domain_contains_brand:
            # 域名完全不包含品牌，且标题中有品牌 → 高度可疑
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"标题包含'{matched_brand}'但域名'{domain}'不包含品牌",
                confidence=0.95
            )

        return None

    def _get_brand_variants(self, brand: str) -> List[str]:
        """获取品牌名的常见混淆变体"""
        variants = [brand]

        # 数字替换
        leet_map = {'o': '0', 'i': '1', 'e': '3', 'a': '4', 's': '5'}
        for char, replacement in leet_map.items():
            if char in brand:
                variant = brand.replace(char, replacement)
                variants.append(variant)

        # 去除重复字母
        import re
        variant = re.sub(r'(.)\1+', r'\1', brand)
        if variant != brand:
            variants.append(variant)

        return variants


# ============================================================
# IP地址作为主机名规则
# ============================================================

class IPAddressAsHostRule(BaseRule):
    """
    IP地址主机名规则

    检测URL中使用IP地址代替域名的可疑行为。
    正常网站通常使用域名，而非直接使用IP。
    """

    IP_PATTERN = re.compile(
        r'^https?://(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d+)?(/.*)?$'
    )

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="IPAddressAsHost",
            category="URL",
            severity="medium",
            score=30,
            description="URL使用IP地址作为主机名"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查URL是否使用IP作为主机名"""
        url = target_data.get('url') or target_data.get('url_info', {}).get('url', '')

        if not url:
            return None

        match = self.IP_PATTERN.match(url)
        if match:
            ip_address = match.group(1)
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"URL使用IP地址: {ip_address}",
                confidence=0.85
            )

        return None


# ============================================================
# 可疑TLD规则
# ============================================================

class SuspiciousTLDRule(BaseRule):
    """
    可疑TLD规则

    检测使用免费域名或已知高危TLD的URL。
    这些TLD常被用于临时钓鱼站点。
    """

    HIGH_RISK_TLDS = {
        'tk', 'ml', 'ga', 'cf', 'gq',  # 免费域名
        'xyz', 'top', 'pw', 'cc', 'su',  # 新兴/低价域名
        'racing', 'work', 'party', 'click',  # 高风险域名
        'loan', 'download', 'stream', 'review',  # 欺诈高发
        'gdn', 'bid', 'win', 'download'  # 广告/欺诈
    }

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="SuspiciousTLD",
            category="URL",
            severity="medium",
            score=20,
            description="使用免费域名或已知高危TLD"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查URL是否使用高危TLD"""
        url_info = target_data.get('url_info', {})
        url = target_data.get('url') or url_info.get('url', '')

        if not url:
            return None

        parsed = urlparse(url)
        domain = parsed.netloc.lower()

        # 提取TLD
        if ':' in domain:
            domain = domain.split(':')[0]

        parts = domain.split('.')
        if len(parts) >= 2:
            tld = parts[-1]
        else:
            return None

        if tld in self.HIGH_RISK_TLDS:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"URL使用高危TLD: .{tld}",
                confidence=0.8
            )

        return None


# ============================================================
# 品牌名混淆规则
# ============================================================

class BrandNameConfusionRule(BaseRule):
    """
    品牌名混淆规则

    检测URL中是否存在对知名品牌名的混淆/伪装。
    例如：paypa1、app1e、micros0ft 等。
    """

    # 品牌混淆模式
    BRAND_PATTERNS = {
        'paypal': [r'paypa[1lI]', r'payp[ao]', r'0paypal', r'paypal-'],
        'apple': [r'app[3l]e', r'app1e', r'apple-', r'appl3'],
        'microsoft': [r'micros[0o]ft', r'micr[o0]soft', r'microsoft-'],
        'google': [r'g[o0][o0]gle', r'goog[1l]e', r'google-'],
        'amazon': [r'amaz[o0]n', r'amaz0n', r'amazon-'],
        'facebook': [r'faceb[o0]ok', r'facebook-'],
        'netflix': [r'netf[1l]ix', r'netflix-'],
        'ebay': [r'eb[ao]y', r'ebay-'],
    }

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="BrandNameConfusion",
            category="URL",
            severity="medium",
            score=25,
            description="存在品牌词混淆（如paypa1替换paypal）"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检测品牌名混淆"""
        url_info = target_data.get('url_info', {})
        url = target_data.get('url') or url_info.get('url', '')

        if not url:
            return None

        parsed = urlparse(url)
        host = parsed.netloc.lower()

        # 检查主机名中的混淆模式
        for brand, patterns in self.BRAND_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, host):
                    return RuleHit(
                        rule_name=self.metadata.name,
                        category=self.metadata.category,
                        severity=self.metadata.severity,
                        score=self.metadata.score,
                        description=self.metadata.description,
                        evidence=f"检测到'{brand}'的品牌名混淆: {host}",
                        confidence=0.9
                    )

        return None


# ============================================================
# 短链接服务规则
# ============================================================

class ShortURLServiceRule(BaseRule):
    """
    短链接服务规则

    检测使用短链接服务隐藏真实目标的URL。
    短链接常被用于混淆钓鱼URL的真实目的地。
    """

    SHORTENER_DOMAINS = {
        'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
        'is.gd', 'buff.ly', 'adf.ly', 'j.mp', 'tr.im',
        'tiny.cc', 'short.to', 'cutt.ly', 'rb.gy', 'shorturl.at',
        'short.link', 'clck.ru', 'bit.do', 'mcaf.ee', 'su.pr',
        'tinyurl', 'bitly', 'goo.gl', 'tiny.cc', 'is.gd'
    }

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="ShortURLService",
            category="URL",
            severity="medium",
            score=20,
            description="使用短链接服务隐藏真实目标"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查URL是否使用短链接服务"""
        url_info = target_data.get('url_info', {})
        url = target_data.get('url') or url_info.get('url', '')

        if not url:
            return None

        parsed = urlparse(url)
        domain = parsed.netloc.lower()

        # 移除端口
        if ':' in domain:
            domain = domain.split(':')[0]

        if domain in self.SHORTENER_DOMAINS:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"使用短链接服务: {domain}",
                confidence=0.75
            )

        return None


# ============================================================
# URL长度规则
# ============================================================

class LongURLRule(BaseRule):
    """
    URL长度过长规则

    检测URL长度超过阈值的可疑行为。
    过长的URL通常是混淆或编码攻击的迹象。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="LongURL",
            category="URL",
            severity="weak",
            score=10,
            description="URL长度超过75字符"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查URL长度"""
        url_info = target_data.get('url_info', {})
        url = target_data.get('url') or url_info.get('url', '')

        if not url:
            return None

        threshold = self.metadata.params.get('threshold', 75)

        if len(url) > threshold:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"URL长度 {len(url)} 超过阈值 {threshold}",
                confidence=0.7
            )

        return None


# ============================================================
# URL路径深度规则
# ============================================================

class DeepPathRule(BaseRule):
    """
    URL路径深度过深规则

    检测URL路径层级过多的可疑行为。
    过深的路径可能是临时生成的文件或目录。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="DeepPath",
            category="URL",
            severity="weak",
            score=10,
            description="URL路径深度超过5层"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查URL路径深度"""
        url_info = target_data.get('url_info', {})
        url = target_data.get('url') or url_info.get('url', '')

        if not url:
            return None

        parsed = urlparse(url)
        path = parsed.path

        # 计算路径深度（过滤空路径段）
        depth = len([p for p in path.split('/') if p])
        threshold = self.metadata.params.get('threshold', 5)

        if depth > threshold:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"URL路径深度 {depth} 超过阈值 {threshold}",
                confidence=0.65
            )

        return None


# ============================================================
# 可疑字符规则
# ============================================================

class SuspiciousCharsRule(BaseRule):
    """
    可疑字符规则

    检测URL中包含可疑字符的情况。
    例如：@符号、连续连字符、编码字符等。
    """

    SUSPICIOUS_PATTERNS = [
        r'@',                          # @符号用于认证混淆
        r'-{3,}',                      # 连续连字符
        r'//{2,}',                     # 连续斜杠
        r'\.{2,}/',                    # 路径中的多点
        r'%[0-9a-fA-F]{2}',           # URL编码字符（过多）
        r'\+',                         # 过多加号
    ]

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="SuspiciousChars",
            category="URL",
            severity="weak",
            score=10,
            description="URL包含可疑字符（如@、连续连字符）"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查URL中的可疑字符"""
        url_info = target_data.get('url_info', {})
        url = target_data.get('url') or url_info.get('url', '')

        if not url:
            return None

        matched_patterns = []
        for pattern in self.SUSPICIOUS_PATTERNS:
            if re.search(pattern, url):
                matched_patterns.append(pattern)

        if matched_patterns:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"检测到可疑字符模式: {', '.join(matched_patterns)}",
                confidence=0.7
            )

        return None


# ============================================================
# HTTPS降级规则
# ============================================================

class HTTPSDowngradeRule(BaseRule):
    """
    HTTPS降级规则

    检测HTTPS页面中存在明文HTTP资源引用的情况。
    混合内容可能用于窃取数据或注入恶意代码。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="HTTPSDowngrade",
            category="URL",
            severity="weak",
            score=10,
            description="HTTPS页面存在明文HTTP资源引用"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查是否存在HTTP资源在HTTPS页面中"""
        url_info = target_data.get('url_info', {})
        http_response = target_data.get('http_response', {})
        html_content = target_data.get('html_content', '')

        # 检查URL是否使用HTTPS
        url = target_data.get('url') or url_info.get('url', '')
        if not url or not url.startswith('https://'):
            return None

        # 检查HTML内容中是否有HTTP链接
        if 'http://' in html_content:
            # 计算HTTP链接数量
            http_matches = re.findall(r'["\']?(https?://[^"\']+)["\']?', html_content)
            http_count = sum(1 for m in http_matches if m.startswith('http://'))

            if http_count > 0:
                return RuleHit(
                    rule_name=self.metadata.name,
                    category=self.metadata.category,
                    severity=self.metadata.severity,
                    score=self.metadata.score,
                    description=self.metadata.description,
                    evidence=f"在HTTPS页面中发现 {http_count} 个HTTP资源引用",
                    confidence=0.8
                )

        return None


# ============================================================
# 规则注册工厂
# ============================================================

def create_url_rules(config: Optional[Dict[str, Any]] = None) -> List[BaseRule]:
    """
    创建所有URL规则实例

    Args:
        config: 规则配置字典

    Returns:
        URL规则实例列表
    """
    rules = []

    if config:
        # 从配置创建规则
        url_rules_config = get_rules_from_config(config, 'URL')

        # 规则类映射
        rule_classes = {
            'BlacklistExactMatch': BlacklistExactMatchRule,
            'BrandPhishingStrong': BrandPhishingStrongRule,
            'IPAddressAsHost': IPAddressAsHostRule,
            'SuspiciousTLD': SuspiciousTLDRule,
            'BrandNameConfusion': BrandNameConfusionRule,
            'ShortURLService': ShortURLServiceRule,
            'LongURL': LongURLRule,
            'DeepPath': DeepPathRule,
            'SuspiciousChars': SuspiciousCharsRule,
            'HTTPSDowngrade': HTTPSDowngradeRule,
        }

        for rule_config in url_rules_config:
            rule_name = rule_config.get('name')
            rule_class = rule_classes.get(rule_name)

            if rule_class:
                metadata = RuleMetadata.from_dict(rule_config)
                rules.append(rule_class(metadata=metadata))
            else:
                logger.warning(f"未找到规则类: {rule_name}")
    else:
        # 使用默认规则
        rules = [
            BlacklistExactMatchRule(),
            BrandPhishingStrongRule(),
            IPAddressAsHostRule(),
            SuspiciousTLDRule(),
            BrandNameConfusionRule(),
            ShortURLServiceRule(),
            LongURLRule(),
            DeepPathRule(),
            SuspiciousCharsRule(),
            HTTPSDowngradeRule(),
        ]

    return rules
