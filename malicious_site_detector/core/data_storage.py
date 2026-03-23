# ============================================================
# 数据存储模块 - DataStorage
# 核心功能：
# - 将探测结果存储到MySQL
# - 将页面内容存储到MongoDB
# - 提供统一的存储接口
# ============================================================

import json
import time
import uuid
import hashlib
from typing import Dict, List, Optional, Any
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from ..config_loader import get_config
from ..utils.logging import get_logger
from ..models import (
    get_mysql_manager,
    get_mongo_manager,
    URLInfo, DNSRecord, WHOISRecord, SSLRecord,
    RedirectChain, ScanHistory,
    HTMLContentRepository, DOMTreeRepository,
    ScreenshotRepository, RawResponseRepository
)

logger = get_logger(__name__)


class MySQLStorage:
    """
    MySQL存储管理器
    负责将结构化探测数据存储到MySQL
    """

    def __init__(self):
        self.config = get_config()
        self.mysql_manager = get_mysql_manager()
        self._session = None

    def _get_session(self):
        """获取数据库会话"""
        if self._session is None:
            self._session = self.mysql_manager.get_session()
        return self._session

    def save_url_info(self, url: str, source: str = 'manual',
                      priority: int = 5) -> int:
        """
        保存URL信息

        Args:
            url: URL字符串
            source: 来源
            priority: 优先级

        Returns:
            URL记录的ID
        """
        session = self._get_session()

        try:
            # 检查是否已存在
            existing = session.query(URLInfo).filter_by(url=url).first()
            if existing:
                existing.status = 'pending'
                existing.priority = priority
                existing.updated_at = datetime.utcnow()
                session.commit()
                return existing.id

            # 解析URL
            from urllib.parse import urlparse
            parsed = urlparse(url)

            url_info = URLInfo(
                url=url,
                normalized_url=url.lower().strip(),
                scheme=parsed.scheme,
                domain=parsed.netloc.split(':')[0].lower(),
                path=parsed.path or '/',
                port=parsed.port or (443 if parsed.scheme == 'https' else 80),
                status='pending',
                priority=priority,
                source=source
            )

            session.add(url_info)
            session.commit()
            session.refresh(url_info)

            logger.info(f"URL信息已保存: {url} (ID: {url_info.id})")
            return url_info.id

        except Exception as e:
            session.rollback()
            logger.error(f"保存URL信息失败: {e}")
            raise

    def save_dns_record(self, url_id: int, dns_info: Dict[str, Any]) -> int:
        """
        保存DNS记录

        Args:
            url_id: URL的MySQL ID
            dns_info: DNS信息字典

        Returns:
            DNS记录ID
        """
        session = self._get_session()

        try:
            # 序列化列表字段
            ipv4 = json.dumps(dns_info.get('ipv4_addresses', []))
            ipv6 = json.dumps(dns_info.get('ipv6_addresses', []))

            dns_record = DNSRecord(
                url_id=url_id,
                domain=dns_info.get('domain'),
                ipv4_addresses=ipv4,
                ipv6_addresses=ipv6,
                cname_record=dns_info.get('cname_record'),
                ttl=dns_info.get('ttl', 0),
                nameserver=dns_info.get('nameserver'),
                asn_number=dns_info.get('asn_number'),
                asn_name=dns_info.get('asn_name'),
                asn_country=dns_info.get('asn_country'),
                country=dns_info.get('country'),
                country_name=dns_info.get('country_name'),
                city=dns_info.get('city'),
                latitude=dns_info.get('latitude'),
                longitude=dns_info.get('longitude'),
                dns_status='success' if not dns_info.get('error') else 'failed',
                error_message=dns_info.get('error'),
                resolved_at=datetime.fromisoformat(
                    dns_info.get('resolved_at', datetime.utcnow().isoformat())
                ) if dns_info.get('resolved_at') else datetime.utcnow()
            )

            session.add(dns_record)
            session.commit()
            session.refresh(dns_record)

            logger.info(f"DNS记录已保存: {dns_info.get('domain')} (ID: {dns_record.id})")
            return dns_record.id

        except Exception as e:
            session.rollback()
            logger.error(f"保存DNS记录失败: {e}")
            raise

    def save_whois_record(self, url_id: int, whois_info: Dict[str, Any]) -> int:
        """
        保存WHOIS记录

        Args:
            url_id: URL的MySQL ID
            whois_info: WHOIS信息字典

        Returns:
            WHOIS记录ID
        """
        session = self._get_session()

        try:
            name_servers = json.dumps(whois_info.get('name_servers', []))

            whois_record = WHOISRecord(
                url_id=url_id,
                domain=whois_info.get('domain'),
                registrar=whois_info.get('registrar'),
                registrar_url=whois_info.get('registrar_url'),
                registrant_name=whois_info.get('registrant_name'),
                registrant_organization=whois_info.get('registrant_org'),
                registrant_country=whois_info.get('registrant_country'),
                registrant_email=whois_info.get('registrant_email'),
                created_date=whois_info.get('created_date'),
                updated_date=whois_info.get('updated_date'),
                expires_date=whois_info.get('expires_date'),
                name_servers=name_servers,
                dnssec=whois_info.get('dnssec'),
                raw_whois=whois_info.get('raw_whois', '')[:10000],
                whois_status='success' if not whois_info.get('error') else 'failed',
                error_message=whois_info.get('error'),
                fetched_at=datetime.fromisoformat(
                    whois_info.get('fetched_at', datetime.utcnow().isoformat())
                ) if whois_info.get('fetched_at') else datetime.utcnow()
            )

            session.add(whois_record)
            session.commit()
            session.refresh(whois_record)

            logger.info(f"WHOIS记录已保存: {whois_info.get('domain')} (ID: {whois_record.id})")
            return whois_record.id

        except Exception as e:
            session.rollback()
            logger.error(f"保存WHOIS记录失败: {e}")
            raise

    def save_ssl_record(self, url_id: int, ssl_info: Dict[str, Any]) -> int:
        """
        保存SSL记录

        Args:
            url_id: URL的MySQL ID
            ssl_info: SSL信息字典

        Returns:
            SSL记录ID
        """
        session = self._get_session()

        try:
            cert_chain = json.dumps(ssl_info.get('certificate_chain', []))
            san = json.dumps(ssl_info.get('subject_alt_names', []))

            ssl_record = SSLRecord(
                url_id=url_id,
                domain=ssl_info.get('domain'),
                ip_address=ssl_info.get('ip_address'),
                port=ssl_info.get('port', 443),
                subject_cn=ssl_info.get('subject_cn'),
                issuer_cn=ssl_info.get('issuer_cn'),
                issuer_org=ssl_info.get('issuer_org'),
                issuer_country=ssl_info.get('issuer_country'),
                serial_number=ssl_info.get('serial_number'),
                valid_from=ssl_info.get('valid_from'),
                valid_until=ssl_info.get('valid_until'),
                days_until_expiry=ssl_info.get('days_until_expiry'),
                is_valid=ssl_info.get('is_valid', True),
                is_expired=ssl_info.get('is_expired', False),
                self_signed=ssl_info.get('self_signed', False),
                certificate_chain=cert_chain,
                protocol_version=ssl_info.get('protocol_version'),
                cipher_suite=ssl_info.get('cipher_suite'),
                subject_alt_names=san,
                scanned_at=datetime.fromisoformat(
                    ssl_info.get('scanned_at', datetime.utcnow().isoformat())
                ) if ssl_info.get('scanned_at') else datetime.utcnow()
            )

            session.add(ssl_record)
            session.commit()
            session.refresh(ssl_record)

            logger.info(f"SSL记录已保存: {ssl_info.get('domain')} (ID: {ssl_record.id})")
            return ssl_record.id

        except Exception as e:
            session.rollback()
            logger.error(f"保存SSL记录失败: {e}")
            raise

    def save_redirect_chain(self, url_id: int, redirects: List[Dict[str, Any]]) -> int:
        """
        保存重定向链

        Args:
            url_id: URL的MySQL ID
            redirects: 重定向链列表

        Returns:
            保存的记录数
        """
        session = self._get_session()
        count = 0

        try:
            for i, redirect in enumerate(redirects):
                chain = RedirectChain(
                    url_id=url_id,
                    sequence=i,
                    from_url=redirect.get('from_url'),
                    to_url=redirect.get('to_url'),
                    redirect_type=redirect.get('redirect_type', ''),
                    redirect_reason=redirect.get('headers', {}).get('Location', '')
                )
                session.add(chain)
                count += 1

            session.commit()
            logger.info(f"重定向链已保存: {count} 条")
            return count

        except Exception as e:
            session.rollback()
            logger.error(f"保存重定向链失败: {e}")
            raise

    def save_scan_history(
        self,
        url_id: int,
        scan_results: Dict[str, Any],
        total_duration: float
    ) -> str:
        """
        保存扫描历史

        Args:
            url_id: URL的MySQL ID
            scan_results: 扫描结果
            total_duration: 总耗时

        Returns:
            扫描ID
        """
        session = self._get_session()
        scan_id = str(uuid.uuid4())

        try:
            history = ScanHistory(
                url_id=url_id,
                scan_id=scan_id,
                scanner_version='1.0.0',
                scan_status='completed',
                is_malicious=scan_results.get('is_malicious'),
                threat_type=scan_results.get('threat_type'),
                threat_confidence=scan_results.get('threat_confidence'),
                detection_rules=json.dumps(scan_results.get('detection_rules', [])),
                analysis_notes=scan_results.get('analysis_notes', ''),
                total_duration=total_duration,
                dns_duration=scan_results.get('dns_duration'),
                whois_duration=scan_results.get('whois_duration'),
                ssl_duration=scan_results.get('ssl_duration'),
                page_fetch_duration=scan_results.get('page_fetch_duration'),
                screenshot_duration=scan_results.get('screenshot_duration'),
                errors=json.dumps(scan_results.get('errors', [])),
                started_at=scan_results.get('started_at'),
                completed_at=datetime.utcnow()
            )

            session.add(history)

            # 更新URL状态
            url_info = session.query(URLInfo).filter_by(id=url_id).first()
            if url_info:
                url_info.status = 'completed'
                url_info.last_scan_at = datetime.utcnow()

            session.commit()

            logger.info(f"扫描历史已保存: {scan_id}")
            return scan_id

        except Exception as e:
            session.rollback()
            logger.error(f"保存扫描历史失败: {e}")
            raise

    def update_url_status(self, url_id: int, status: str):
        """更新URL状态"""
        session = self._get_session()
        try:
            url_info = session.query(URLInfo).filter_by(id=url_id).first()
            if url_info:
                url_info.status = status
                url_info.updated_at = datetime.utcnow()
                session.commit()
        except Exception as e:
            session.rollback()
            logger.error(f"更新URL状态失败: {e}")
            raise

    def close(self):
        """关闭会话"""
        if self._session:
            self._session.close()
            self._session = None


class MongoDBStorage:
    """
    MongoDB存储管理器
    负责将非结构化数据存储到MongoDB
    """

    def __init__(self):
        self.config = get_config()
        self.mongo_manager = get_mongo_manager()

        # 初始化仓库
        self.html_repo = HTMLContentRepository(self.mongo_manager)
        self.dom_repo = DOMTreeRepository(self.mongo_manager)
        self.screenshot_repo = ScreenshotRepository(self.mongo_manager)
        self.raw_response_repo = RawResponseRepository(self.mongo_manager)

    def save_html_content(
        self,
        url_id: int,
        domain: str,
        html_content: str,
        http_response: Dict[str, Any]
    ) -> str:
        """
        保存HTML内容

        Args:
            url_id: URL的MySQL ID
            domain: 域名
            html_content: HTML源码
            http_response: HTTP响应数据

        Returns:
            文档ID
        """
        content_hash = hashlib.sha256(html_content.encode('utf-8')).hexdigest()

        return self.html_repo.save(
            url_id=url_id,
            domain=domain,
            html_content=html_content,
            status_code=http_response.get('status_code', 0),
            headers=http_response.get('headers', {}),
            content_type=http_response.get('content_type', ''),
            content_hash=content_hash,
            content_length=len(html_content.encode('utf-8')),
            final_url=http_response.get('final_url'),
            encoding=http_response.get('encoding')
        )

    def save_dom_analysis(
        self,
        url_id: int,
        domain: str,
        page_content: Any
    ) -> str:
        """
        保存DOM分析结果

        Args:
            url_id: URL的MySQL ID
            domain: 域名
            page_content: 页面内容对象

        Returns:
            文档ID
        """
        return self.dom_repo.save(
            url_id=url_id,
            domain=domain,
            dom_structure=page_content.dom_structure or {},
            tag_counts=self._count_tags(page_content.html),
            forms=page_content.forms,
            links=page_content.links,
            scripts=page_content.scripts,
            images=page_content.images,
            meta_tags=page_content.meta_tags,
            suspicious_patterns=page_content.suspicious_keywords,
            risk_score=self._calculate_risk_score(page_content)
        )

    def save_screenshot(
        self,
        url_id: int,
        domain: str,
        screenshot_path: str
    ) -> str:
        """
        保存截图元数据

        Args:
            url_id: URL的MySQL ID
            domain: 域名
            screenshot_path: 截图文件路径

        Returns:
            文档ID
        """
        path = Path(screenshot_path)

        if not path.exists():
            return ""

        file_size = path.stat().st_size
        filename = path.name

        # TODO: 获取图片尺寸
        width, height = 0, 0

        return self.screenshot_repo.save(
            url_id=url_id,
            domain=domain,
            filename=filename,
            filepath=str(path.absolute()),
            file_size=file_size,
            width=width,
            height=height,
            format=path.suffix[1:] or 'png'
        )

    def save_raw_response(
        self,
        url_id: int,
        domain: str,
        request_info: Dict[str, Any],
        response_info: Dict[str, Any]
    ) -> str:
        """
        保存原始响应数据

        Args:
            url_id: URL的MySQL ID
            domain: 域名
            request_info: 请求信息
            response_info: 响应信息

        Returns:
            文档ID
        """
        return self.raw_response_repo.save(
            url_id=url_id,
            domain=domain,
            request_url=request_info.get('url', ''),
            request_method=request_info.get('method', 'GET'),
            request_headers=request_info.get('headers', {}),
            request_body=request_info.get('body'),
            response_status=response_info.get('status_code', 0),
            response_headers=response_info.get('headers', {}),
            response_body=response_info.get('content', b''),
            response_time=response_info.get('response_time', 0),
            final_url=response_info.get('final_url')
        )

    def _count_tags(self, html: str) -> Dict[str, int]:
        """统计HTML标签数量"""
        import re
        tags = re.findall(r'<(\w+)', html.lower())
        return dict((tag, tags.count(tag)) for tag in set(tags))

    def _calculate_risk_score(self, page_content: Any) -> float:
        """计算风险评分"""
        score = 0.0

        # 风险指标
        indicators = page_content.risk_indicators

        # 钓鱼URL
        if indicators.get('phishing_urls'):
            score += 0.3

        # 恶意脚本
        if indicators.get('malicious_scripts'):
            score += 0.4

        # 可疑表单
        if indicators.get('suspicious_forms', 0) > 0:
            score += 0.2

        # 外部链接过多
        if indicators.get('external_links', 0) > 10:
            score += 0.1

        # IFrame存在
        if indicators.get('iframe_count', 0) > 0:
            score += 0.15

        # 密码字段
        if indicators.get('has_password_field'):
            score += 0.2

        return min(score, 1.0)


class DataStorage:
    """
    数据存储管理器
    统一管理MySQL和MongoDB存储
    """

    def __init__(self):
        self.mysql_storage = MySQLStorage()
        self.mongo_storage = MongoDBStorage()
        logger.info("DataStorage初始化完成")

    def save_probe_result(self, url: str, probe_result: Dict[str, Any],
                          page_content: Any = None) -> Dict[str, Any]:
        """
        保存探测结果

        Args:
            url: 目标URL
            probe_result: 网络探测结果
            page_content: 页面内容对象

        Returns:
            存储结果摘要
        """
        result = {
            'url': url,
            'url_id': None,
            'mysql_saved': False,
            'mongo_saved': False,
            'errors': []
        }

        start_time = time.time()

        try:
            # 1. 保存URL基础信息
            url_id = self.mysql_storage.save_url_info(
                url=url,
                source=probe_result.get('source', 'manual'),
                priority=probe_result.get('priority', 5)
            )
            result['url_id'] = url_id

            # 更新URL状态为扫描中
            self.mysql_storage.update_url_status(url_id, 'scanning')

            domain = probe_result.get('domain', '')

            # 2. 保存DNS记录
            dns_info = probe_result.get('dns_info')
            if dns_info:
                self.mysql_storage.save_dns_record(url_id, dns_info)

            # 3. 保存WHOIS记录
            whois_info = probe_result.get('whois_info')
            if whois_info:
                self.mysql_storage.save_whois_record(url_id, whois_info)

            # 4. 保存SSL记录
            ssl_info = probe_result.get('ssl_info')
            if ssl_info:
                self.mysql_storage.save_ssl_record(url_id, ssl_info)

            # 5. 保存重定向链
            http_response = probe_result.get('http_response', {})
            redirects = http_response.get('redirect_chain', [])
            if redirects:
                self.mysql_storage.save_redirect_chain(url_id, redirects)

            result['mysql_saved'] = True

            # 6. 保存到MongoDB
            if page_content and page_content.html:
                # 保存HTML内容
                self.mongo_storage.save_html_content(
                    url_id=url_id,
                    domain=domain,
                    html_content=page_content.html,
                    http_response=http_response
                )

                # 保存DOM分析
                self.mongo_storage.save_dom_analysis(
                    url_id=url_id,
                    domain=domain,
                    page_content=page_content
                )

                # 保存截图
                if page_content.screenshot_path:
                    self.mongo_storage.save_screenshot(
                        url_id=url_id,
                        domain=domain,
                        screenshot_path=page_content.screenshot_path
                    )

            result['mongo_saved'] = True

            # 7. 保存扫描历史
            scan_results = {
                'is_malicious': page_content.risk_indicators.get('has_password_field', False) if page_content else None,
                'threat_type': 'phishing' if page_content and page_content.risk_indicators.get('has_password_field') else None,
                'threat_confidence': page_content.risk_indicators.get('risk_score', 0) if page_content else 0,
                'detection_rules': [],
                'analysis_notes': '',
                'errors': probe_result.get('errors', []),
                'started_at': datetime.utcnow()
            }

            self.mysql_storage.save_scan_history(
                url_id=url_id,
                scan_results=scan_results,
                total_duration=time.time() - start_time
            )

            # 更新URL状态为完成
            self.mysql_storage.update_url_status(url_id, 'completed')

            logger.info(f"探测结果已保存: {url}")

        except Exception as e:
            result['errors'].append(str(e))
            logger.error(f"保存探测结果失败: {e}")

            if result.get('url_id'):
                try:
                    self.mysql_storage.update_url_status(result['url_id'], 'failed')
                except Exception:
                    pass

        return result

    def close(self):
        """关闭存储连接"""
        self.mysql_storage.close()
        self.mongo_storage.mongo_manager.close()


# 全局实例
_data_storage: Optional[DataStorage] = None


def get_data_storage() -> DataStorage:
    """获取数据存储管理器实例"""
    global _data_storage
    if _data_storage is None:
        _data_storage = DataStorage()
    return _data_storage
