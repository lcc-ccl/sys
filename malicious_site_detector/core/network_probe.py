# ============================================================
# 网络探测模块 - NetworkProbe
# 核心功能：
# - DNS解析：获取A记录、CNAME、TTL、ASN和地理位置
# - WHOIS查询：获取域名注册信息
# - SSL握手：获取证书信息
# - HTTP/HTTPS请求：追踪重定向链
# ============================================================

import os
import re
import ssl
import time
import json
import socket
import asyncio
import hashlib
from typing import List, Optional, Dict, Any, Tuple
from urllib.parse import urlparse, urljoin
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
import OpenSSL  # pyOpenSSL库
import dns.resolver
import whois

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from ..config_loader import get_config
from ..utils.logging import get_logger
from ..utils.retry import get_retry_manager, RetryConfig
from ..utils.proxy_pool import get_proxy_pool
from ..utils.user_agent import UserAgentRotator
from ..utils.rate_limiter import get_rate_limiter

logger = get_logger(__name__)


# ============================================================
# 数据类定义
# ============================================================

@dataclass
class DNSInfo:
    """DNS解析信息"""
    domain: str
    ipv4_addresses: List[str] = field(default_factory=list)
    ipv6_addresses: List[str] = field(default_factory=list)
    cname_record: Optional[str] = None
    ttl: int = 0
    nameserver: Optional[str] = None
    asn_number: Optional[int] = None
    asn_name: Optional[str] = None
    asn_country: Optional[str] = None
    country: Optional[str] = None
    country_name: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    resolved_at: datetime = field(default_factory=datetime.utcnow)
    error: Optional[str] = None


@dataclass
class WHOISInfo:
    """WHOIS注册信息"""
    domain: str
    registrar: Optional[str] = None
    registrar_url: Optional[str] = None
    registrant_name: Optional[str] = None
    registrant_org: Optional[str] = None
    registrant_country: Optional[str] = None
    registrant_email: Optional[str] = None
    created_date: Optional[datetime] = None
    updated_date: Optional[datetime] = None
    expires_date: Optional[datetime] = None
    name_servers: List[str] = field(default_factory=list)
    dnssec: Optional[str] = None
    raw_whois: Optional[str] = None
    fetched_at: datetime = field(default_factory=datetime.utcnow)
    error: Optional[str] = None


@dataclass
class SSLInfo:
    """SSL证书信息"""
    domain: str
    ip_address: Optional[str] = None
    port: int = 443
    subject_cn: Optional[str] = None
    issuer_cn: Optional[str] = None
    issuer_org: Optional[str] = None
    issuer_country: Optional[str] = None
    serial_number: Optional[str] = None
    valid_from: Optional[datetime] = None
    valid_until: Optional[datetime] = None
    days_until_expiry: Optional[int] = None
    is_valid: bool = True
    is_expired: bool = False
    self_signed: bool = False
    certificate_chain: List[str] = field(default_factory=list)
    protocol_version: Optional[str] = None
    cipher_suite: Optional[str] = None
    subject_alt_names: List[str] = field(default_factory=list)
    scanned_at: datetime = field(default_factory=datetime.utcnow)
    error: Optional[str] = None


@dataclass
class RedirectHop:
    """重定向跳转节点"""
    from_url: str
    to_url: str
    redirect_type: str = ""
    status_code: int = 0
    headers: Dict[str, str] = field(default_factory=dict)


@dataclass
class HTTPResponse:
    """HTTP响应数据"""
    url: str
    final_url: str
    status_code: int
    headers: Dict[str, str]
    content: bytes
    content_type: Optional[str] = None
    content_length: int = 0
    encoding: Optional[str] = None
    redirect_chain: List[RedirectHop] = field(default_factory=list)
    response_time: float = 0.0
    error: Optional[str] = None


# ============================================================
# DNS探测器
# ============================================================

class DNSProbe:
    """
    DNS探测模块
    执行域名解析并收集基础设施信息
    """

    def __init__(self):
        self.config = get_config()
        dns_config = self.config.dns

        # 配置DNS解析器
        self.nameservers = dns_config.get('nameservers', ['8.8.8.8', '1.1.1.1'])
        self.timeout = dns_config.get('timeout', 10)
        self.retries = dns_config.get('retries', 3)

        self._resolver = self._create_resolver()

    def _create_resolver(self) -> dns.resolver.Resolver:
        """创建配置好的DNS解析器"""
        resolver = dns.resolver.Resolver()
        resolver.nameservers = [socket.gethostbyname(ns) for ns in self.nameservers]
        resolver.timeout = self.timeout
        resolver.lifetime = self.timeout * self.retries
        return resolver

    def resolve(self, domain: str) -> DNSInfo:
        """
        执行完整的DNS解析

        Args:
            domain: 目标域名

        Returns:
            DNS信息对象
        """
        info = DNSInfo(domain=domain)

        try:
            # A记录解析（IPv4）
            try:
                answers = self._resolver.resolve(domain, 'A')
                info.ipv4_addresses = [rdata.address for rdata in answers]
                info.ttl = answers.rrset.ttl
            except dns.resolver.NXDOMAIN:
                info.error = "域名不存在"
                return info
            except dns.resolver.NoAnswer:
                pass

            # AAAA记录解析（IPv6）
            try:
                answers = self._resolver.resolve(domain, 'AAAA')
                info.ipv6_addresses = [rdata.address for rdata in answers]
            except (dns.resolver.NoAnswer, dns.exception.Timeout):
                pass

            # CNAME记录解析
            try:
                answers = self._resolver.resolve(domain, 'CNAME')
                info.cname_record = str(answers[0]).rstrip('.')
            except (dns.resolver.NoAnswer, dns.exception.Timeout):
                pass

            # ASN和地理位置查询
            if info.ipv4_addresses:
                ip = info.ipv4_addresses[0]
                asn_info = self._query_asn(ip)
                info.asn_number = asn_info.get('asn')
                info.asn_name = asn_info.get('name')
                info.asn_country = asn_info.get('country')
                info.country = asn_info.get('country')
                info.country_name = asn_info.get('country_name')
                info.city = asn_info.get('city')
                info.latitude = asn_info.get('latitude')
                info.longitude = asn_info.get('longitude')

        except dns.exception.Timeout:
            info.error = "DNS查询超时"
        except Exception as e:
            info.error = f"DNS查询失败: {str(e)}"

        return info

    def _query_asn(self, ip: str) -> Dict[str, Any]:
        """
        查询IP的ASN信息

        使用Team Cymru的DNS WHOIS服务
        """
        result = {}

        try:
            # 使用DNS查询ASN信息
            asn_query = f"{'.'.join(reversed(ip.split('.')))}.origin.asn.cymru.com"
            answers = self._resolver.resolve(asn_query, 'TXT')

            if answers:
                data = answers[0].strings[0].decode('utf-8')
                parts = data.split('|')
                if len(parts) >= 3:
                    result['asn'] = int(parts[0].strip())
                    result['prefix'] = parts[1].strip()
                    result['cc'] = parts[2].strip()

            # 查询ASN名称（需要额外查询）
            if 'asn' in result:
                # 简单实现，实际应查询IP WHOIS服务
                result['name'] = f"AS{result['asn']}"
                result['country'] = result.get('cc')
                result['country_name'] = result.get('cc')
                result['city'] = None
                result['latitude'] = None
                result['longitude'] = None

        except Exception as e:
            logger.debug(f"ASN查询失败: {e}")

        return result


# ============================================================
# WHOIS查询器
# ============================================================

class WHOISProbe:
    """
    WHOIS查询模块
    获取域名的注册和所有者信息
    """

    def __init__(self):
        self.config = get_config()
        whois_config = self.config.dns.get('whois', {})

        self.timeout = whois_config.get('timeout', 15)
        self.server = whois_config.get('server', 'whois.verisign-grs.com')
        self.cache_ttl = whois_config.get('cache_ttl', 86400)

        # 简单的内存缓存
        self._cache: Dict[str, Tuple[WHOISInfo, float]] = {}

    def query(self, domain: str) -> WHOISInfo:
        """
        查询域名的WHOIS信息

        Args:
            domain: 目标域名

        Returns:
            WHOIS信息对象
        """
        info = WHOISInfo(domain=domain)

        # 检查缓存
        if domain in self._cache:
            cached_info, cached_time = self._cache[domain]
            if time.time() - cached_time < self.cache_ttl:
                logger.debug(f"WHOIS缓存命中: {domain}")
                return cached_info

        try:
            # 执行WHOIS查询
            w = whois.whois(domain)

            if w:
                # 解析注册商信息
                info.registrar = w.get('registrar') or w.get('Registrar')
                info.registrar_url = w.get('registrar_url') or w.get('Registrar URL')

                # 解析注册人信息
                info.registrant_name = w.get('name') or w.get('Registrant Name')
                info.registrant_org = w.get('org') or w.get('Registrant Organization')
                info.registrant_country = w.get('country') or w.get('Registrant Country')
                info.registrant_email = w.get('emails') or w.get('Registrant Email')

                # 解析日期
                def parse_date(d):
                    if isinstance(d, datetime):
                        return d
                    if isinstance(d, str):
                        for fmt in ['%Y-%m-%d', '%d-%b-%Y', '%Y%m%d %H:%M:%S']:
                            try:
                                return datetime.strptime(d, fmt)
                            except ValueError:
                                continue
                    return None

                created = w.get('creation_date')
                updated = w.get('updated_date')
                expires = w.get('expiration_date')

                if isinstance(created, list):
                    created = created[0]
                if isinstance(updated, list):
                    updated = updated[0]
                if isinstance(expires, list):
                    expires = expires[0]

                info.created_date = parse_date(str(created) if created else None)
                info.updated_date = parse_date(str(updated) if updated else None)
                info.expires_date = parse_date(str(expires) if expires else None)

                # 解析名称服务器
                ns = w.get('name_servers') or w.get('Name Servers')
                if ns:
                    if isinstance(ns, list):
                        info.name_servers = [str(n).lower() for n in ns]
                    elif isinstance(ns, str):
                        info.name_servers = [n.strip().lower() for n in ns.split('\n')]

                # DNSSEC状态
                info.dnssec = w.get('dnssec')

                # 原始数据
                if isinstance(w.text, str):
                    info.raw_whois = w.text[:10000]

        except whois.parser.PywhoisError as e:
            info.error = f"WHOIS查询错误: {e}"
        except Exception as e:
            info.error = f"WHOIS查询失败: {e}"

        # 更新缓存
        self._cache[domain] = (info, time.time())

        return info


# ============================================================
# SSL探测器
# ============================================================

class SSLProbe:
    """
    SSL证书探测模块
    执行SSL握手并收集证书信息
    """

    def __init__(self):
        self.config = get_config()
        ssl_config = self.config.ssl

        self.handshake_timeout = ssl_config.get('handshake_timeout', 15)
        self.verify_cert = ssl_config.get('verify_cert', True)

    def probe(self, domain: str, port: int = 443) -> SSLInfo:
        """
        探测SSL证书信息

        Args:
            domain: 目标域名
            port: SSL端口

        Returns:
            SSL信息对象
        """
        info = SSLInfo(domain=domain, port=port)

        try:
            # 创建SSL上下文
            context = ssl.create_default_context()
            context.check_hostname = self.verify_cert
            context.verify_mode = ssl.CERT_REQUIRED if self.verify_cert else ssl.CERT_NONE

            # 获取IP
            try:
                ip = socket.gethostbyname(domain)
                info.ip_address = ip
            except socket.gaierror:
                info.error = "无法解析域名IP"
                return info

            # 建立SSL连接
            with socket.create_connection((domain, port), timeout=self.handshake_timeout) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    # 获取证书
                    cert = ssock.getpeercert(binary_form=True)
                    cipher = ssock.cipher()
                    protocol = ssock.version()

                    # 解析证书
                    cert_dict = ssock.getpeercert()
                    info.protocol_version = protocol

                    if cipher:
                        info.cipher_suite = cipher[0]

                    if cert_dict:
                        # 提取证书信息
                        subject = dict(x[0] for x in cert_dict.get('subject', []))
                        issuer = dict(x[0] for x in cert_dict.get('issuer', []))

                        info.subject_cn = subject.get('commonName')
                        info.issuer_cn = issuer.get('commonName')
                        info.issuer_org = issuer.get('organizationName')
                        info.issuer_country = issuer.get('countryName')

                        # 序列号
                        serial = cert_dict.get('serialNumber')
                        if serial:
                            info.serial_number = format(int(serial), 'x')

                        # 有效期
                        not_before = cert_dict.get('notBefore')
                        not_after = cert_dict.get('notAfter')

                        if not_before:
                            info.valid_from = datetime.strptime(not_before, '%b %d %H:%M:%S %Y %Z')
                        if not_after:
                            info.valid_until = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')

                        if info.valid_until:
                            info.days_until_expiry = (info.valid_until - datetime.utcnow()).days
                            info.is_expired = info.days_until_expiry < 0
                            info.is_valid = not info.is_expired

                        # 自签名检测
                        info.self_signed = (subject.get('commonName') == issuer.get('commonName'))

                        # SAN扩展
                        san = cert_dict.get('subjectAltName', [])
                        info.subject_alt_names = [name for (typ, name) in san if typ == 'DNS']

        except ssl.SSLError as e:
            info.error = f"SSL错误: {e}"
            info.is_valid = False
        except socket.timeout:
            info.error = "连接超时"
        except socket.gaierror as e:
            info.error = f"DNS解析失败: {e}"
        except Exception as e:
            info.error = f"SSL探测失败: {e}"
            info.is_valid = False

        return info


# ============================================================
# HTTP探测器
# ============================================================

class HTTPProbe:
    """
    HTTP/HTTPS探测模块
    执行HTTP请求并追踪重定向链
    """

    def __init__(self):
        self.config = get_config()
        self.ua_rotator = UserAgentRotator()
        self.rate_limiter = get_rate_limiter()

        # 创建session并配置重试
        self.session = self._create_session()

    def _create_session(self) -> requests.Session:
        """创建配置好的requests session"""
        session = requests.Session()

        # 配置重试策略
        crawler_config = self.config.crawler
        retry_times = crawler_config.get('retry_times', 5)
        retry_backoff = crawler_config.get('retry_backoff_base', 2)

        retry_strategy = Retry(
            total=retry_times,
            backoff_factor=retry_backoff,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["HEAD", "GET", "OPTIONS"]
        )

        adapter = HTTPAdapter(max_retries=retry_strategy)
        session.mount("http://", adapter)
        session.mount("https://", adapter)

        return session

    def fetch(
        self,
        url: str,
        method: str = 'GET',
        follow_redirects: bool = True,
        max_redirects: int = 10,
        timeout: Optional[int] = None
    ) -> HTTPResponse:
        """
        执行HTTP请求

        Args:
            url: 目标URL
            method: HTTP方法
            follow_redirects: 是否跟随重定向
            max_redirects: 最大重定向次数
            timeout: 超时时间

        Returns:
            HTTP响应对象
        """
        crawler_config = self.config.crawler
        timeout = timeout or crawler_config.get('download_timeout', 30)

        # 提取域名进行速率限制
        parsed = urlparse(url)
        domain = parsed.netloc

        # 应用速率限制
        if not self.rate_limiter.acquire(domain):
            logger.warning(f"速率限制触发: {domain}")

        response = HTTPResponse(
            url=url,
            final_url=url,
            status_code=0,
            headers={},
            content=b''
        )

        start_time = time.time()

        try:
            # 构建请求头
            headers = {
                'User-Agent': self.ua_rotator.get_random(),
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.5',
                'Accept-Encoding': 'gzip, deflate',
                'Connection': 'keep-alive',
            }

            # 执行请求
            resp = self.session.request(
                method=method,
                url=url,
                headers=headers,
                allow_redirects=follow_redirects,
                max_redirects=max_redirects,
                timeout=timeout,
                stream=False
            )

            # 构建响应对象
            response.status_code = resp.status_code
            response.final_url = resp.url
            response.headers = dict(resp.headers)
            response.content = resp.content
            response.content_length = len(resp.content)
            response.content_type = resp.headers.get('Content-Type', '').split(';')[0].strip()

            # 追踪重定向链
            if len(resp.history) > 0:
                for hist in resp.history:
                    response.redirect_chain.append(RedirectHop(
                        from_url=hist.url,
                        to_url=hist.next.url if hist.next else hist.url,
                        redirect_type=str(hist.status_code),
                        status_code=hist.status_code,
                        headers=dict(hist.headers)
                    ))

        except requests.exceptions.Timeout:
            response.error = "请求超时"
        except requests.exceptions.ConnectionError as e:
            response.error = f"连接错误: {e}"
        except requests.exceptions.TooManyRedirects:
            response.error = "重定向次数过多"
        except Exception as e:
            response.error = f"请求失败: {e}"
        finally:
            response.response_time = time.time() - start_time

        return response


# ============================================================
# 网络探测管理器
# ============================================================

class NetworkProbe:
    """
    网络探测管理器
    整合DNS、WHOIS、SSL和HTTP探测功能
    """

    def __init__(self):
        self.config = get_config()

        # 初始化各个探测模块
        self.dns_probe = DNSProbe()
        self.whois_probe = WHOISProbe()
        self.ssl_probe = SSLProbe()
        self.http_probe = HTTPProbe()

        logger.info("NetworkProbe初始化完成")

    def probe(self, url: str) -> Dict[str, Any]:
        """
        对URL执行完整探测

        Args:
            url: 目标URL

        Returns:
            探测结果字典
        """
        results = {
            'url': url,
            'domain': URLNormalizer.extract_domain(url),
            'dns_info': None,
            'whois_info': None,
            'ssl_info': None,
            'http_response': None,
            'errors': []
        }

        domain = results['domain']
        if not domain:
            results['errors'].append("无法解析域名")
            return results

        # 1. DNS解析
        try:
            dns_info = self.dns_probe.resolve(domain)
            results['dns_info'] = asdict(dns_info)
            if dns_info.error:
                results['errors'].append(f"DNS: {dns_info.error}")
        except Exception as e:
            results['errors'].append(f"DNS探测异常: {e}")

        # 2. WHOIS查询
        try:
            whois_info = self.whois_probe.query(domain)
            results['whois_info'] = asdict(whois_info)
            if whois_info.error:
                results['errors'].append(f"WHOIS: {whois_info.error}")
        except Exception as e:
            results['errors'].append(f"WHOIS探测异常: {e}")

        # 3. SSL探测
        try:
            ssl_info = self.ssl_probe.probe(domain)
            results['ssl_info'] = asdict(ssl_info)
            if ssl_info.error:
                results['errors'].append(f"SSL: {ssl_info.error}")
        except Exception as e:
            results['errors'].append(f"SSL探测异常: {e}")

        # 4. HTTP请求
        try:
            http_response = self.http_probe.fetch(url)
            http_dict = {
                'url': http_response.url,
                'final_url': http_response.final_url,
                'status_code': http_response.status_code,
                'headers': http_response.headers,
                'content_length': http_response.content_length,
                'content_type': http_response.content_type,
                'response_time': http_response.response_time,
                'redirect_chain': [asdict(h) for h in http_response.redirect_chain],
                'error': http_response.error
            }
            results['http_response'] = http_dict
            if http_response.error:
                results['errors'].append(f"HTTP: {http_response.error}")
        except Exception as e:
            results['errors'].append(f"HTTP探测异常: {e}")

        return results


# ============================================================
# 辅助函数
# ============================================================

from urllib.parse import urlparse

def extract_domain(url: str) -> Optional[str]:
    """从URL提取域名"""
    try:
        parsed = urlparse(url)
        netloc = parsed.netloc.lower()
        if ':' in netloc:
            netloc = netloc.split(':')[0]
        return netloc
    except Exception:
        return None


# 全局实例
_network_probe: Optional[NetworkProbe] = None


def get_network_probe() -> NetworkProbe:
    """获取网络探测管理器实例"""
    global _network_probe
    if _network_probe is None:
        _network_probe = NetworkProbe()
    return _network_probe
