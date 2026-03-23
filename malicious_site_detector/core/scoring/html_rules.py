# ============================================================
# HTML内容规则模块
# 实现DOM结构、表单、内容提示特征检查规则
# 包含：密码表单检测、钓鱼工具包、数据外传代码等规则
# ============================================================

import re
import json
import logging
from typing import Any, Dict, List, Optional, Set

from .base_rule import (
    BaseRule, RuleMetadata, RuleHit,
    load_rules_config, get_rules_from_config
)

logger = logging.getLogger(__name__)


# ============================================================
# 表单相关规则
# ============================================================

class PasswordFormNoHTTPSRule(BaseRule):
    """
    密码表单无HTTPS规则（强规则）

    检测存在密码输入表单但未使用HTTPS通信的情况。
    这是非常严重的安全问题，可能是钓鱼站点。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="PasswordFormNoHTTPS",
            category="HTML",
            severity="strong",
            score=50,
            description="存在密码输入表单但未使用HTTPS"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """
        检查密码表单是否使用HTTPS

        逻辑：
        1. 检查URL是否使用HTTPS
        2. 检查页面中是否存在密码表单
        3. 如果有密码表单但无HTTPS，则触发
        """
        # 获取URL
        url_info = target_data.get('url_info', {})
        url = target_data.get('url') or url_info.get('url', '')

        is_https = url.startswith('https://')

        if is_https:
            # 如果已经是HTTPS，不触发
            return None

        # 检查是否有密码表单
        page_content = target_data.get('page_content', {})
        html_summary = target_data.get('html_summary', {})
        forms = (
            page_content.get('forms', []) or
            html_summary.get('forms', [])
        )

        has_password_field = False
        form_details = []

        for form in forms:
            inputs = form.get('inputs', [])
            for inp in inputs:
                if inp.get('type', '').lower() == 'password':
                    has_password_field = True
                    form_details.append({
                        'action': form.get('action', ''),
                        'method': form.get('method', 'get')
                    })
                    break

        if has_password_field:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"在非HTTPS页面中发现密码表单: {json.dumps(form_details)[:200]}",
                confidence=0.95
            )

        return None


class LoginFormPresentRule(BaseRule):
    """
    登录表单存在规则

    检测页面中是否存在登录表单。
    登录表单结合其他特征可能表示钓鱼风险。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="LoginFormPresent",
            category="HTML",
            severity="medium",
            score=20,
            description="页面存在登录表单"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查是否存在登录表单"""
        page_content = target_data.get('page_content', {})
        html_summary = target_data.get('html_summary', {})
        html_content = target_data.get('html_content', '')

        forms = (
            page_content.get('forms', []) or
            html_summary.get('forms', [])
        )

        if not forms:
            return None

        # 检测登录表单特征
        has_login_form = False
        login_indicators = 0
        form_details = []

        # 登录相关的关键词
        login_keywords = [
            'login', 'signin', 'sign in', 'log in', 'username',
            'password', 'email', 'remember me', 'forgot password'
        ]

        for form in forms:
            # 检查表单关键词
            form_html = json.dumps(form).lower()
            keyword_matches = sum(1 for kw in login_keywords if kw in form_html)

            if keyword_matches >= 2:
                has_login_form = True
                login_indicators += keyword_matches
                form_details.append({
                    'action': form.get('action', ''),
                    'keyword_count': keyword_matches
                })

        if has_login_form:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"发现 {len(form_details)} 个登录表单，共 {login_indicators} 个登录关键词",
                confidence=0.8
            )

        return None


# ============================================================
# 钓鱼工具包规则
# ============================================================

class PhishingKitIndicatorsRule(BaseRule):
    """
    钓鱼工具包指标规则（强规则）

    检测页面中是否存在钓鱼工具包的特征代码。
    钓鱼工具包通常有明显的特征模式。
    """

    PHISHING_INDICATORS = [
        'password_capture',
        'credential_collector',
        'fake_login',
        'imitation_framework',
        'login_bridge',
        'credential_forwarder',
    ]

    # 可疑的JavaScript模式
    SUSPICIOUS_JS_PATTERNS = [
        r'document\.getElementById\(["\']?password',
        r'addEventListener\(["\']key',
        r'\.submit\(\)',
        r'password.*value',
        r'base64.*password',
        r'postMessage.*password',
        r'localStorage\.setItem.*password',
    ]

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="PhishingKitIndicators",
            category="HTML",
            severity="strong",
            score=45,
            description="检测到钓鱼工具包特征"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查是否存在钓鱼工具包特征"""
        html_content = target_data.get('html_content', '')
        page_content = target_data.get('page_content', {})

        if not html_content:
            return None

        matched_indicators = []

        # 检查钓鱼指标
        content_lower = html_content.lower()
        for indicator in self.PHISHING_INDICATORS:
            if indicator in content_lower:
                matched_indicators.append(indicator)

        # 检查可疑JS模式
        scripts = page_content.get('scripts', [])
        suspicious_scripts = []

        for script in scripts:
            src = script.get('src', '')
            if src:
                # 检查外部脚本
                if any(pattern in src.lower() for pattern in ['phish', 'collect', 'capture']):
                    suspicious_scripts.append(src)

        # 内联脚本检查
        script_patterns = self._find_inline_scripts(html_content)
        for pattern in self.SUSPICIOUS_JS_PATTERNS:
            if re.search(pattern, html_content, re.IGNORECASE):
                suspicious_scripts.append(f"inline_pattern:{pattern}")

        if matched_indicators or suspicious_scripts:
            evidence_parts = []
            if matched_indicators:
                evidence_parts.append(f"钓鱼指标: {', '.join(matched_indicators)}")
            if suspicious_scripts[:3]:  # 只取前3个
                evidence_parts.append(f"可疑脚本: {', '.join(suspicious_scripts[:3])}")

            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=" | ".join(evidence_parts),
                confidence=0.9
            )

        return None

    def _find_inline_scripts(self, html: str) -> List[str]:
        """查找内联脚本"""
        patterns = []
        script_tags = re.findall(r'<script[^>]*>(.*?)</script>', html, re.DOTALL)
        for script in script_tags:
            if script.strip() and not re.search(r'<\w+', script):
                # 排除空脚本和HTML脚本
                patterns.append(script[:100])
        return patterns


# ============================================================
# 数据外传代码规则
# ============================================================

class DataExfiltrationCodeRule(BaseRule):
    """
    数据外传代码规则（强规则）

    检测页面中是否存在数据外传代码。
    例如：键盘记录器、数据发送函数等。
    """

    EXFILTRATION_PATTERNS = [
        # 键盘记录相关
        (r'onkeypress', '键盘事件监听'),
        (r'onkeydown', '键盘事件监听'),
        (r'onkeyup', '键盘事件监听'),
        (r'event\.key', '键盘事件访问'),
        (r'e\.which', '键盘事件访问'),
        (r'String\.fromCharCode', '字符编码转换'),

        # 数据发送相关
        (r'\.sendBeacon', '数据发送'),
        (r'navigator\.send', '浏览器数据发送'),
        (r'fetch\(.*\{.*method.*POST', 'POST请求发送数据'),
        (r'XMLHttpRequest', 'Ajax请求'),
        (r'\.postMessage', '跨域消息发送'),

        # 敏感数据访问
        (r'\.value.*base64', 'Base64编码敏感数据'),
        (r'atob\(.*password', '密码Base64编码'),
        (r'btoa\(.*password', '密码Base64编码'),
        (r'localStorage\.getItem', '本地存储访问'),
        (r'sessionStorage\.getItem', '会话存储访问'),
    ]

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="DataExfiltrationCode",
            category="HTML",
            severity="strong",
            score=50,
            description="检测到数据外传代码（如键盘记录器）"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查是否存在数据外传代码"""
        html_content = target_data.get('html_content', '')

        if not html_content:
            return None

        matched_patterns = []

        for pattern, description in self.EXFILTRATION_PATTERNS:
            matches = re.findall(pattern, html_content, re.IGNORECASE)
            if matches:
                matched_patterns.append(f"{description}({len(matches)})")

        if len(matched_patterns) >= 2:  # 至少2个模式才触发
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"发现 {len(matched_patterns)} 个数据外传特征: {', '.join(matched_patterns[:5])}",
                confidence=0.9
            )

        return None


# ============================================================
# 品牌Logo规则
# ============================================================

class BrandLogoPresentRule(BaseRule):
    """
    品牌Logo存在规则

    检测页面中是否包含品牌Logo但可能是伪造的。
    结合域名不匹配可判断为钓鱼。
    """

    BRANDS = ['paypal', 'apple', 'microsoft', 'google', 'amazon', 'facebook', 'netflix']

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="BrandLogoPresent",
            category="HTML",
            severity="medium",
            score=15,
            description="页面包含品牌Logo但可能是伪造"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查是否存在品牌Logo"""
        html_content = target_data.get('html_content', '')
        page_content = target_data.get('page_content', {})

        if not html_content:
            return None

        content_lower = html_content.lower()

        # 检查图片Alt文本或src中的品牌词
        found_brands = []

        # 检查img标签
        img_tags = re.findall(r'<img[^>]*alt=["\']([^"\']+)["\'][^>]*>', content_lower)
        img_srcs = re.findall(r'<img[^>]*src=["\']([^"\']+)["\'][^>]*>', content_lower)

        for brand in self.BRANDS:
            if brand in ' '.join(img_tags):
                found_brands.append(f"{brand}(alt)")

            for src in img_srcs:
                if brand in src:
                    found_brands.append(f"{brand}(src)")
                    break

        # 检查meta标签
        meta_content = re.findall(
            r'<meta[^>]*(?:name|property)=["\']([^"\']+)["\'][^>]*content=["\']([^"\']+)["\']',
            content_lower
        )
        for name, content in meta_content:
            if any(brand in f"{name} {content}" for brand in self.BRANDS):
                found_brands.append(name)

        if found_brands:
            # 去重
            unique_brands = list(set(found_brands))

            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"检测到品牌标识: {', '.join(unique_brands)}",
                confidence=0.6
            )

        return None


# ============================================================
# 外部资源规则
# ============================================================

class ExternalResourceHeavyRule(BaseRule):
    """
    外部资源过多规则

    检测页面中外部资源引用比例是否过高。
    高比例的外部资源可能表示依赖第三方钓鱼框架。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="ExternalResourceHeavy",
            category="HTML",
            severity="medium",
            score=20,
            description="外部资源引用比例过高"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查外部资源比例"""
        page_content = target_data.get('page_content', {})
        html_content = target_data.get('html_content', '')

        if not html_content:
            return None

        # 获取外部资源列表
        external_resources = page_content.get('external_resources', [])
        all_resources = page_content.get('scripts', []) + page_content.get('images', [])

        if not all_resources:
            return None

        # 计算外部资源比例
        external_count = len(external_resources)
        total_count = len(all_resources)

        if total_count == 0:
            return None

        ratio = external_count / total_count
        threshold = self.metadata.params.get('threshold', 0.7)

        if ratio > threshold:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"外部资源比例 {ratio:.1%} 超过阈值 {threshold:.1%}（{external_count}/{total_count}）",
                confidence=0.75
            )

        return None


# ============================================================
# 隐藏元素规则
# ============================================================

class HiddenElementsRule(BaseRule):
    """
    隐藏元素规则

    检测页面中是否存在隐藏元素。
    隐藏元素可能被用于隐藏钓鱼内容或点击劫持。
    """

    HIDDEN_SELECTORS = [
        r'display\s*:\s*none',
        r'visibility\s*:\s*hidden',
        r'opacity\s*:\s*0',
        r'width\s*:\s*0',
        r'height\s*:\s*0',
        r'position\s*:\s*absolute.*left\s*:\s*-9999',
        r'text-indent\s*:\s*-9999',
    ]

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="HiddenElements",
            category="HTML",
            severity="medium",
            score=25,
            description="存在隐藏元素（可能用于隐藏钓鱼内容）"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查是否存在隐藏元素"""
        html_content = target_data.get('html_content', '')

        if not html_content:
            return None

        matched_selectors = []
        for selector in self.HIDDEN_SELECTORS:
            matches = re.findall(selector, html_content, re.IGNORECASE)
            if matches:
                matched_selectors.append(selector)

        if matched_selectors:
            # 统计隐藏元素数量
            hidden_count = len(re.findall(
                r'(?:style=["\'][^"\']*(?:' + '|'.join(self.HIDDEN_SELECTORS) + ')[^"\']*["\']|class=["\'][^"\']*(?:hidden|visually-hidden)[^"\']*["\'])',
                html_content,
                re.IGNORECASE
            ))

            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"发现 {hidden_count} 个隐藏元素",
                confidence=0.7
            )

        return None


# ============================================================
# IFrame规则
# ============================================================

class IFramePresentRule(BaseRule):
    """
    IFrame存在规则

    检测页面中是否存在IFrame。
    IFrame常被用于点击劫持攻击。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="IFramePresent",
            category="HTML",
            severity="medium",
            score=20,
            description="页面包含IFrame（可能用于点击劫持）"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查是否存在IFrame"""
        page_content = target_data.get('page_content', {})
        html_content = target_data.get('html_content', '')

        iframes = page_content.get('iframes', [])

        if not iframes:
            return None

        # 分析iframe特征
        suspicious_iframes = []
        for iframe in iframes:
            src = iframe.get('src', '')
            # 空白src或外部src
            if not src or (src.startswith('http') and '://' in src):
                suspicious_iframes.append(src or '(空白src)')

        if suspicious_iframes:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"发现 {len(suspicious_iframes)} 个可疑IFrame: {', '.join(suspicious_iframes[:3])}",
                confidence=0.75
            )

        return None


# ============================================================
# 脚本混淆规则
# ============================================================

class ScriptObfuscationRule(BaseRule):
    """
    脚本混淆规则

    检测JavaScript代码是否存在混淆。
    混淆的代码通常用于隐藏恶意行为。
    """

    OBFUSCATION_PATTERNS = [
        (r'eval\s*\(', 'eval执行'),
        (r'document\.write\s*\(', '动态document.write'),
        (r'unescape\s*\(', 'unescape解码'),
        (r'atob\s*\(', 'Base64解码'),
        (r'btoa\s*\(', 'Base64编码'),
        (r'String\.fromCharCode\s*\(', '字符码转换'),
        (r'\\x[0-9a-f]{2}', '十六进制转义'),
        (r'\\u[0-9a-f]{4}', 'Unicode转义'),
        (r'\+\s*""\s*\+', '字符串拼接混淆'),
    ]

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="ScriptObfuscation",
            category="HTML",
            severity="medium",
            score=30,
            description="JavaScript代码存在混淆"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查是否存在代码混淆"""
        html_content = target_data.get('html_content', '')

        if not html_content:
            return None

        matched_patterns = []
        for pattern, description in self.OBFUSCATION_PATTERNS:
            matches = re.findall(pattern, html_content, re.IGNORECASE)
            if matches:
                matched_patterns.append(f"{description}({len(matches)})")

        if len(matched_patterns) >= 2:  # 至少2个模式
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"发现 {len(matched_patterns)} 种混淆特征: {', '.join(matched_patterns[:5])}",
                confidence=0.8
            )

        return None


# ============================================================
# 自动重定向规则
# ============================================================

class RedirectScriptRule(BaseRule):
    """
    自动重定向脚本规则

    检测页面是否包含自动重定向脚本。
    """

    REDIRECT_PATTERNS = [
        r'window\.location\s*=\s*["\']',
        r'document\.location\s*=\s*["\']',
        r'top\.location\s*=\s*["\']',
        r'window\.location\.href\s*=',
        r'self\.location\s*=\s*["\']',
        r'<meta[^>]*http-equiv=["\']refresh["\'][^>]*>',
    ]

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="RedirectScript",
            category="HTML",
            severity="medium",
            score=25,
            description="页面包含自动重定向脚本"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查是否存在自动重定向"""
        html_content = target_data.get('html_content', '')

        if not html_content:
            return None

        matched_patterns = []
        for pattern in self.REDIRECT_PATTERNS:
            matches = re.findall(pattern, html_content, re.IGNORECASE)
            if matches:
                matched_patterns.append(pattern)

        if matched_patterns:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"发现自动重定向特征: {', '.join(matched_patterns[:3])}",
                confidence=0.8
            )

        return None


# ============================================================
# 弱规则
# ============================================================

class ManyFormsRule(BaseRule):
    """
    表单过多规则

    检测页面是否包含过多表单。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="ManyForms",
            category="HTML",
            severity="weak",
            score=10,
            description="页面包含过多表单"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查表单数量"""
        page_content = target_data.get('page_content', {})
        html_summary = target_data.get('html_summary', {})

        forms = (
            page_content.get('forms', []) or
            html_summary.get('forms', [])
        )

        threshold = self.metadata.params.get('threshold', 3)

        if len(forms) > threshold:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"发现 {len(forms)} 个表单（阈值: {threshold}）",
                confidence=0.6
            )

        return None


class GenericTitleRule(BaseRule):
    """
    通用标题规则

    检测页面标题是否过于通用或缺失。
    """

    GENERIC_TITLES = {'', 'login', 'sign in', 'welcome', 'home', 'index', 'page'}

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="GenericTitle",
            category="HTML",
            severity="weak",
            score=5,
            description="页面标题过于通用或缺失"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查页面标题"""
        page_content = target_data.get('page_content', {})
        html_summary = target_data.get('html_summary', {})

        title = (
            page_content.get('title', '') or
            html_summary.get('title', '') or
            target_data.get('title', '')
        ).strip().lower()

        if not title:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description="页面标题缺失",
                evidence="<title>标签为空或不存在",
                confidence=0.7
            )

        if title in self.GENERIC_TITLES:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"页面标题为通用词: '{title}'",
                confidence=0.5
            )

        return None


class SuspiciousMetaTagsRule(BaseRule):
    """
    可疑Meta标签规则

    检测是否存在可疑的Meta标签。
    """

    SUSPICIOUS_PATTERNS = [
        r'<meta[^>]*robots[^>]*noindex',
        r'<meta[^>]*robots[^>]*nofollow',
        r'<meta[^>]*google[^>]*nostore',
    ]

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="SuspiciousMetaTags",
            category="HTML",
            severity="weak",
            score=10,
            description="存在可疑的Meta标签"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查可疑Meta标签"""
        html_content = target_data.get('html_content', '')

        if not html_content:
            return None

        matched_tags = []
        for pattern in self.SUSPICIOUS_PATTERNS:
            matches = re.findall(pattern, html_content, re.IGNORECASE)
            if matches:
                matched_tags.extend(matches)

        if matched_tags:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"发现可疑Meta: {', '.join(matched_tags[:3])}",
                confidence=0.6
            )

        return None


class NoContactInfoRule(BaseRule):
    """
    无联系信息规则

    检测页面是否缺少联系信息。
    正规网站通常会提供联系信息。
    """

    CONTACT_KEYWORDS = [
        'contact', 'about', 'phone', 'email', 'address',
        'support', 'help', 'tel', 'fax', 'location'
    ]

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="NoContactInfo",
            category="HTML",
            severity="weak",
            score=5,
            description="页面缺少联系信息"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查联系信息"""
        html_content = target_data.get('html_content', '')

        if not html_content:
            return None

        content_lower = html_content.lower()

        # 检查联系信息关键词
        contact_count = sum(1 for kw in self.CONTACT_KEYWORDS if kw in content_lower)

        if contact_count == 0:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence="页面中未找到任何联系信息关键词",
                confidence=0.5
            )

        return None


# ============================================================
# 规则注册工厂
# ============================================================

def create_html_rules(config: Optional[Dict[str, Any]] = None) -> List[BaseRule]:
    """
    创建所有HTML规则实例

    Args:
        config: 规则配置字典

    Returns:
        HTML规则实例列表
    """
    rules = []

    if config:
        # 从配置创建规则
        html_rules_config = get_rules_from_config(config, 'HTML')

        # 规则类映射
        rule_classes = {
            'PasswordFormNoHTTPS': PasswordFormNoHTTPSRule,
            'LoginFormPresent': LoginFormPresentRule,
            'PhishingKitIndicators': PhishingKitIndicatorsRule,
            'DataExfiltrationCode': DataExfiltrationCodeRule,
            'BrandLogoPresent': BrandLogoPresentRule,
            'ExternalResourceHeavy': ExternalResourceHeavyRule,
            'HiddenElements': HiddenElementsRule,
            'IFramePresent': IFramePresentRule,
            'ScriptObfuscation': ScriptObfuscationRule,
            'RedirectScript': RedirectScriptRule,
            'ManyForms': ManyFormsRule,
            'GenericTitle': GenericTitleRule,
            'SuspiciousMetaTags': SuspiciousMetaTagsRule,
            'NoContactInfo': NoContactInfoRule,
        }

        for rule_config in html_rules_config:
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
            PasswordFormNoHTTPSRule(),
            LoginFormPresentRule(),
            PhishingKitIndicatorsRule(),
            DataExfiltrationCodeRule(),
            BrandLogoPresentRule(),
            ExternalResourceHeavyRule(),
            HiddenElementsRule(),
            IFramePresentRule(),
            ScriptObfuscationRule(),
            RedirectScriptRule(),
            ManyFormsRule(),
            GenericTitleRule(),
            SuspiciousMetaTagsRule(),
            NoContactInfoRule(),
        ]

    return rules
