# ============================================================
# 基础设施规则模块
# 实现DNS、IP、WHOIS、SSL证书检查规则
# 包含：自签名证书、新注册域名、过期证书、IP黑名单等规则
# ============================================================

import re
import json
import logging
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set

from .base_rule import (
    BaseRule, RuleMetadata, RuleHit,
    load_rules_config, get_rules_from_config
)

logger = logging.getLogger(__name__)


# ============================================================
# SSL证书规则
# ============================================================

class SelfSignedCertRule(BaseRule):
    """
    自签名证书规则

    检测使用自签名SSL证书的情况。
    自签名证书不被浏览器信任，是钓鱼网站的常见特征。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="SelfSignedCert",
            category="Infra",
            severity="strong",
            score=40,
            description="使用自签名SSL证书"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查是否为自签名证书"""
        ssl_record = target_data.get('ssl_record', {})

        # 检查自签名标志
        if ssl_record.get('self_signed'):
            issuer_cn = ssl_record.get('issuer_cn', '')
            subject_cn = ssl_record.get('subject_cn', '')

            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"证书自签名: 颁发者={issuer_cn}, 主体={subject_cn}",
                confidence=0.95
            )

        return None


class CertDomainMismatchRule(BaseRule):
    """
    证书域名不匹配规则

    检测SSL证书的CN/SAN是否与目标域名匹配。
    域名不匹配通常意味着证书被滥用或站点配置错误。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="CertDomainMismatch",
            category="Infra",
            severity="strong",
            score=40,
            description="SSL证书域名与目标域名不匹配"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查证书域名是否匹配"""
        ssl_record = target_data.get('ssl_record', {})
        url_info = target_data.get('url_info', {})

        domain = url_info.get('domain', '').lower()
        if not domain:
            return None

        # 获取证书中的域名
        subject_cn = ssl_record.get('subject_cn', '').lower()
        san_list = ssl_record.get('subject_alt_names', [])

        # 尝试解析为列表
        if isinstance(san_list, str):
            try:
                san_list = json.loads(san_list)
            except json.JSONDecodeError:
                san_list = [san_list]

        if not isinstance(san_list, list):
            san_list = []

        # 检查匹配
        def matches_domain(cert_domain: str) -> bool:
            cert_domain = cert_domain.lower()
            # 完全匹配
            if cert_domain == domain:
                return True
            # 通配符匹配
            if cert_domain.startswith('*.'):
                base = cert_domain[2:]
                if domain.endswith(base) or domain == base:
                    return True
            return False

        # 检查CN
        if subject_cn and not matches_domain(subject_cn):
            # 也可能是www子域名的情况
            if not (domain.startswith('www.') and matches_domain(domain[4:])):
                return RuleHit(
                    rule_name=self.metadata.name,
                    category=self.metadata.category,
                    severity=self.metadata.severity,
                    score=self.metadata.score,
                    description=self.metadata.description,
                    evidence=f"证书CN '{subject_cn}' 不匹配目标域名 '{domain}'",
                    confidence=0.9
                )

        # 检查SAN
        if san_list:
            has_valid_san = any(matches_domain(san) for san in san_list)
            if not has_valid_san and subject_cn:
                return RuleHit(
                    rule_name=self.metadata.name,
                    category=self.metadata.category,
                    severity=self.metadata.severity,
                    score=self.metadata.score,
                    description=self.metadata.description,
                    evidence=f"证书SAN列表中无匹配域名 '{domain}'",
                    confidence=0.85
                )

        return None


class UntrustedCARule(BaseRule):
    """
    不可信证书颁发机构规则

    检测SSL证书是否由可信CA颁发。
    非可信CA颁发的证书可能是自签名或被入侵的CA。
    """

    TRUSTED_CAS = {
        'digicert', 'globalsign', 'comodo', "let's encrypt",
        'godaddy', 'entrust', 'microsoft', 'google', 'amazon',
        'sectigo', 'geotrust', 'rapidssl', 'thawte',
        'verisign', 'symantec', 'network solutions',
        'identrust', 'baltimore', 'cybertrust'
    }

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="UntrustedCA",
            category="Infra",
            severity="strong",
            score=40,
            description="证书颁发机构不可信"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查证书颁发机构是否可信"""
        ssl_record = target_data.get('ssl_record', {})

        issuer_org = ssl_record.get('issuer_org', '').lower()
        issuer_cn = ssl_record.get('issuer_cn', '').lower()

        if not issuer_org and not issuer_cn:
            return None

        # 检查是否在可信CA列表中
        issuer_text = f"{issuer_org} {issuer_cn}".lower()

        is_trusted = any(ca in issuer_text for ca in self.TRUSTED_CAS)

        if not is_trusted:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"证书颁发机构不可信: {issuer_org or issuer_cn}",
                confidence=0.9
            )

        return None


class ExpiredCertRule(BaseRule):
    """
    过期证书规则

    检测SSL证书是否已过期。
    过期证书可能导致安全警告，也可能是弃用站点的标志。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="ExpiredCert",
            category="Infra",
            severity="medium",
            score=25,
            description="SSL证书已过期"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查证书是否过期"""
        ssl_record = target_data.get('ssl_record', {})

        valid_until = ssl_record.get('valid_until')
        if not valid_until:
            return None

        # 处理字符串格式
        if isinstance(valid_until, str):
            try:
                valid_until = datetime.fromisoformat(valid_until.replace('Z', '+00:00'))
            except ValueError:
                try:
                    valid_until = datetime.strptime(valid_until, '%Y-%m-%d %H:%M:%S')
                except ValueError:
                    return None

        if isinstance(valid_until, datetime) and valid_until < datetime.utcnow():
            days_expired = (datetime.utcnow() - valid_until).days

            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"证书已于 {valid_until.date()} 过期（已过期 {days_expired} 天）",
                confidence=1.0
            )

        return None


# ============================================================
# WHOIS/域名注册规则
# ============================================================

class VeryNewDomainRule(BaseRule):
    """
    新注册域名规则（强规则）

    检测域名注册时间极短（< 3天）的情况。
    新注册域名是钓鱼攻击的强烈信号。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="VeryNewDomain",
            category="Infra",
            severity="strong",
            score=40,
            description="域名注册时间极短（< 3天）"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查域名注册时间"""
        whois_record = target_data.get('whois_record', {})

        created_date = whois_record.get('created_date')
        if not created_date:
            return None

        # 处理字符串格式
        if isinstance(created_date, str):
            try:
                created_date = datetime.fromisoformat(created_date.replace('Z', '+00:00'))
            except ValueError:
                try:
                    created_date = datetime.strptime(created_date, '%Y-%m-%d %H:%M:%S')
                except ValueError:
                    try:
                        created_date = datetime.strptime(created_date, '%Y-%m-%d')
                    except ValueError:
                        return None

        if not isinstance(created_date, datetime):
            return None

        age_days = (datetime.utcnow() - created_date).days
        threshold = self.metadata.params.get('max_age_days', 3)

        if age_days < threshold:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"域名注册于 {created_date.date()}（仅 {age_days} 天前）",
                confidence=0.95
            )

        return None


class RecentlyRegisteredDomainRule(BaseRule):
    """
    近期注册域名规则（中规则）

    检测域名注册时间较短（< 30天）的情况。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="RecentlyRegisteredDomain",
            category="Infra",
            severity="medium",
            score=20,
            description="域名注册时间较短（< 30天）"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查域名注册时间是否较短"""
        whois_record = target_data.get('whois_record', {})

        created_date = whois_record.get('created_date')
        if not created_date:
            return None

        # 处理字符串格式
        if isinstance(created_date, str):
            try:
                created_date = datetime.fromisoformat(created_date.replace('Z', '+00:00'))
            except ValueError:
                try:
                    created_date = datetime.strptime(created_date, '%Y-%m-%d')
                except ValueError:
                    return None

        if not isinstance(created_date, datetime):
            return None

        age_days = (datetime.utcnow() - created_date).days
        threshold = self.metadata.params.get('max_age_days', 30)

        if 0 < age_days < threshold:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"域名注册于 {created_date.date()}（ {age_days} 天前）",
                confidence=0.7
            )

        return None


class ExpiredDomainRule(BaseRule):
    """
    过期域名规则

    检测域名已过期或即将过期的情况。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="ExpiredDomain",
            category="Infra",
            severity="medium",
            score=15,
            description="域名已过期或即将过期"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查域名是否过期"""
        whois_record = target_data.get('whois_record', {})

        expires_date = whois_record.get('expires_date')
        if not expires_date:
            return None

        # 处理字符串格式
        if isinstance(expires_date, str):
            try:
                expires_date = datetime.fromisoformat(expires_date.replace('Z', '+00:00'))
            except ValueError:
                try:
                    expires_date = datetime.strptime(expires_date, '%Y-%m-%d')
                except ValueError:
                    return None

        if not isinstance(expires_date, datetime):
            return None

        days_until = (expires_date - datetime.utcnow()).days
        threshold = self.metadata.params.get('days_until_expiry_threshold', 7)

        if days_until <= 0:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"域名已于 {expires_date.date()} 过期",
                confidence=1.0
            )
        elif 0 < days_until <= threshold:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description="域名即将过期（< 7天）",
                evidence=f"域名将于 {expires_date.date()} 过期（仅剩 {days_until} 天）",
                confidence=0.8
            )

        return None


# ============================================================
# DNS相关规则
# ============================================================

class FreeDNSServiceRule(BaseRule):
    """
    免费DNS服务规则

    检测域名是否使用免费DNS服务。
    免费DNS服务常被用于临时站点。
    """

    FREE_DNS_PROVIDERS = {
        'freenom.com', 'freenom.net', 'no-ip.com', 'dyndns.org',
        'duckdns.org', 'changeip.com', 'afraid.org', 'no-ip.org',
        'dyn.com', 'dnsdynamic.org', 'editdns.net'
    }

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="FreeDNSService",
            category="Infra",
            severity="medium",
            score=15,
            description="使用免费DNS服务"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查是否使用免费DNS"""
        whois_record = target_data.get('whois_record', {})
        dns_record = target_data.get('dns_record', {})

        # 检查名称服务器
        name_servers = whois_record.get('name_servers', [])

        # 尝试解析为列表
        if isinstance(name_servers, str):
            try:
                name_servers = json.loads(name_servers)
            except json.JSONDecodeError:
                name_servers = [name_servers]

        if not isinstance(name_servers, list):
            name_servers = []

        for ns in name_servers:
            ns_lower = ns.lower()
            for provider in self.FREE_DNS_PROVIDERS:
                if provider in ns_lower:
                    return RuleHit(
                        rule_name=self.metadata.name,
                        category=self.metadata.category,
                        severity=self.metadata.severity,
                        score=self.metadata.score,
                        description=self.metadata.description,
                        evidence=f"使用免费DNS服务: {ns}",
                        confidence=0.85
                    )

        return None


class ManyNameserversRule(BaseRule):
    """
    过多名称服务器规则

    检测域名配置过多名称服务器的情况。
    过多NS通常是临时站点的特征。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="ManyNameservers",
            category="Infra",
            severity="medium",
            score=15,
            description="配置过多名称服务器"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查名称服务器数量"""
        whois_record = target_data.get('whois_record', {})

        name_servers = whois_record.get('name_servers', [])

        # 尝试解析为列表
        if isinstance(name_servers, str):
            try:
                name_servers = json.loads(name_servers)
            except json.JSONDecodeError:
                name_servers = [name_servers]

        if not isinstance(name_servers, list):
            return None

        threshold = self.metadata.params.get('threshold', 6)

        if len(name_servers) > threshold:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"配置了 {len(name_servers)} 个名称服务器（阈值: {threshold}）",
                confidence=0.7
            )

        return None


class CNAMERecordRule(BaseRule):
    """
    CNAME记录规则

    检测域名是否存在CNAME记录。
    CNAME可能指向临时托管服务。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="CNAMERecord",
            category="Infra",
            severity="weak",
            score=5,
            description="存在CNAME记录（可能指向临时托管服务）"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查是否存在CNAME记录"""
        dns_record = target_data.get('dns_record', {})

        cname = dns_record.get('cname_record')

        if cname:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"存在CNAME记录: {cname}",
                confidence=0.5
            )

        return None


class MultipleIPsRule(BaseRule):
    """
    多IP解析规则

    检测域名是否解析到多个IP地址。
    多个IP可能是负载均衡，也可能是动态IP。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="MultipleIPs",
            category="Infra",
            severity="weak",
            score=5,
            description="域名解析到多个IP地址"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查是否解析到多个IP"""
        dns_record = target_data.get('dns_record', {})

        ipv4_addresses = dns_record.get('ipv4_addresses', [])

        # 尝试解析为列表
        if isinstance(ipv4_addresses, str):
            try:
                ipv4_addresses = json.loads(ipv4_addresses)
            except json.JSONDecodeError:
                ipv4_addresses = [ipv4_addresses]

        if not isinstance(ipv4_addresses, list):
            return None

        threshold = self.metadata.params.get('threshold', 3)

        if len(ipv4_addresses) > threshold:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"域名解析到 {len(ipv4_addresses)} 个IP地址",
                confidence=0.4
            )

        return None


# ============================================================
# ASN/地理位置规则
# ============================================================

class ASNHighRiskCountryRule(BaseRule):
    """
    高风险国家ASN规则

    检测ASN归属国是否为高风险地区。
    """

    HIGH_RISK_COUNTRIES = {
        'RU', 'CN', 'KP', 'IR', 'BY',  # 政治高风险
        'NG', 'ZA', 'EG',               # 非洲高风险
        'UA',                           # 乌克兰（冲突地区）
    }

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="ASNHighRiskCountry",
            category="Infra",
            severity="medium",
            score=20,
            description="ASN归属国为高风险地区"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查ASN归属国家"""
        dns_record = target_data.get('dns_record', {})

        country = dns_record.get('country', '').upper()
        asn_country = dns_record.get('asn_country', '').upper()
        asn_name = dns_record.get('asn_name', '')

        target_country = country or asn_country

        if not target_country:
            return None

        if target_country in self.HIGH_RISK_COUNTRIES:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"ASN归属国为 {target_country}（ASN: {asn_name}）",
                confidence=0.75
            )

        return None


# ============================================================
# IP黑名单规则
# ============================================================

class BlacklistedIPRule(BaseRule):
    """
    IP黑名单规则

    检测IP是否在恶意IP黑名单中。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="BlacklistedIP",
            category="Infra",
            severity="strong",
            score=100,
            description="IP命中恶意IP黑名单"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查IP是否在黑名单"""
        # 检查黑名单标记
        dns_record = target_data.get('dns_record', {})
        blacklists = target_data.get('blacklists', {})

        # 检查是否被标记为黑名单IP
        if dns_record.get('ip_blacklisted'):
            ip = dns_record.get('ipv4_addresses', [''])[0]
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"IP {ip} 在黑名单中",
                confidence=1.0
            )

        # 从黑名单数据检查
        blacklisted_ips = blacklists.get('ip_blacklist', [])
        if isinstance(blacklisted_ips, list):
            for ip in dns_record.get('ipv4_addresses', []):
                if ip in blacklisted_ips:
                    return RuleHit(
                        rule_name=self.metadata.name,
                        category=self.metadata.category,
                        severity=self.metadata.severity,
                        score=self.metadata.score,
                        description=self.metadata.description,
                        evidence=f"IP {ip} 在黑名单中",
                        confidence=1.0
                    )

        return None


# ============================================================
# TTL异常规则
# ============================================================

class LongTTLRule(BaseRule):
    """
    TTL异常规则

    检测DNS TTL值是否异常（过长或过短）。
    """

    def _get_default_metadata(self) -> RuleMetadata:
        return RuleMetadata(
            name="LongTTL",
            category="Infra",
            severity="weak",
            score=5,
            description="DNS TTL值异常"
        )

    def evaluate(self, target_data: Dict[str, Any]) -> Optional[RuleHit]:
        """检查TTL值是否异常"""
        dns_record = target_data.get('dns_record', {})

        ttl = dns_record.get('ttl', 0)
        if not ttl:
            return None

        min_ttl = self.metadata.params.get('min_ttl', 60)
        max_ttl = self.metadata.params.get('max_ttl', 86400)

        if ttl < min_ttl or ttl > max_ttl:
            return RuleHit(
                rule_name=self.metadata.name,
                category=self.metadata.category,
                severity=self.metadata.severity,
                score=self.metadata.score,
                description=self.metadata.description,
                evidence=f"DNS TTL值为 {ttl}（正常范围: {min_ttl}-{max_ttl}）",
                confidence=0.5
            )

        return None


# ============================================================
# 规则注册工厂
# ============================================================

def create_infra_rules(config: Optional[Dict[str, Any]] = None) -> List[BaseRule]:
    """
    创建所有基础设施规则实例

    Args:
        config: 规则配置字典

    Returns:
        基础设施规则实例列表
    """
    rules = []

    if config:
        # 从配置创建规则
        infra_rules_config = get_rules_from_config(config, 'Infra')

        # 规则类映射
        rule_classes = {
            'SelfSignedCert': SelfSignedCertRule,
            'CertDomainMismatch': CertDomainMismatchRule,
            'UntrustedCA': UntrustedCARule,
            'ExpiredCert': ExpiredCertRule,
            'VeryNewDomain': VeryNewDomainRule,
            'RecentlyRegisteredDomain': RecentlyRegisteredDomainRule,
            'ExpiredDomain': ExpiredDomainRule,
            'FreeDNSService': FreeDNSServiceRule,
            'ManyNameservers': ManyNameserversRule,
            'CNAMERecord': CNAMERecordRule,
            'MultipleIPs': MultipleIPsRule,
            'ASNHighRiskCountry': ASNHighRiskCountryRule,
            'BlacklistedIP': BlacklistedIPRule,
            'LongTTL': LongTTLRule,
        }

        for rule_config in infra_rules_config:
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
            SelfSignedCertRule(),
            CertDomainMismatchRule(),
            UntrustedCARule(),
            ExpiredCertRule(),
            VeryNewDomainRule(),
            RecentlyRegisteredDomainRule(),
            ExpiredDomainRule(),
            FreeDNSServiceRule(),
            ManyNameserversRule(),
            CNAMERecordRule(),
            MultipleIPsRule(),
            ASNHighRiskCountryRule(),
            BlacklistedIPRule(),
            LongTTLRule(),
        ]

    return rules
