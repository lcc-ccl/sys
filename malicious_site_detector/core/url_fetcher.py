# ============================================================
# URL获取器 - 从多个情报源获取可疑URL
# 核心功能：
# - 从PhishTank/OpenPhish等公开情报源同步URL
# - 读取本地黑名单或日志文件
# - URL去重和规范化
# ============================================================

import os
import re
import csv
import time
import asyncio
import hashlib
import logging
from typing import List, Optional, Set, Dict, Any, Generator
from urllib.parse import urlparse, urljoin, urldefrag, quote
from dataclasses import dataclass, field

import requests

from ..config_loader import get_config
from ..utils.logging import get_logger
from ..utils.retry import get_retry_manager

logger = get_logger(__name__)


@dataclass
class CandidateURL:
    """
    候选URL数据类
    封装URL的来源和优先级信息
    """
    url: str
    source: str
    priority: int = 5
    discovered_at: float = field(default_factory=time.time)
    metadata: Dict[str, Any] = field(default_factory=dict)


class URLNormalizer:
    """
    URL规范化器
    提供URL的规范化、验证和去重功能
    """

    # 合法的URL协议
    VALID_SCHEMES = {'http', 'https'}

    # URL正则表达式
    URL_PATTERN = re.compile(
        r'^https?://'
        r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,6}\.?|'
        r'localhost|'
        r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
        r'(?::\d+)?'
        r'(?:/?|[/?]\S+)$',
        re.IGNORECASE
    )

    @staticmethod
    def normalize(url: str) -> str:
        """
        规范化URL

        - 去除fragment
        - 标准化协议
        - 去除末尾斜杠
        """
        url = url.strip()

        # 移除fragment
        if '#' in url:
            url = url.split('#')[0]

        parsed = urlparse(url)
        scheme = parsed.scheme.lower() if parsed.scheme else 'http'
        netloc = parsed.netloc.lower()
        path = parsed.path or '/'

        # 移除末尾斜杠
        if path.endswith('/') and len(path) > 1:
            path = path[:-1]

        return f"{scheme}://{netloc}{path}"

    @staticmethod
    def extract_domain(url: str) -> Optional[str]:
        """
        从URL提取域名
        """
        try:
            parsed = urlparse(url)
            netloc = parsed.netloc.lower()
            # 移除端口
            if ':' in netloc:
                netloc = netloc.split(':')[0]
            return netloc
        except Exception:
            return None

    @staticmethod
    def is_valid(url: str) -> bool:
        """
        验证URL格式是否有效
        """
        if not url or not isinstance(url, str):
            return False

        url = url.strip()

        if not URLNormalizer.URL_PATTERN.match(url):
            return False

        parsed = urlparse(url)
        return parsed.scheme in URLNormalizer.VALID_SCHEMES

    @staticmethod
    def get_hash(url: str) -> str:
        """
        获取URL的哈希值用于去重
        """
        normalized = URLNormalizer.normalize(url)
        return hashlib.sha256(normalized.encode('utf-8')).hexdigest()


class IntelSourceBase:
    """
    情报源基类
    定义获取威胁情报的接口
    """

    source_name: str = "base"

    def __init__(self):
        self.config = get_config()
        self.retry_manager = get_retry_manager()

    async def fetch(self) -> List[CandidateURL]:
        """异步获取URL列表"""
        raise NotImplementedError

    def fetch_sync(self) -> List[CandidateURL]:
        """同步获取URL列表"""
        raise NotImplementedError


class PhishTankSource(IntelSourceBase):
    """
    PhishTank情报源
    官方CSV格式：phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target
    """

    source_name = "phishtank"

    def __init__(self):
        super().__init__()
        scheduler_config = self.config.scheduler
        self.api_url = scheduler_config.get('intel_sources', {}).get(
            'phishtank', {}
        ).get('url', 'https://data.phishtank.com/data/online-valid.csv')
        self.api_key = scheduler_config.get('intel_sources', {}).get(
            'phishtank', {}
        ).get('api_key', '')

    async def fetch(self) -> List[CandidateURL]:
        """异步从PhishTank获取钓鱼URL"""
        def _do_fetch():
            urls = []
            headers = {'User-Agent': 'MaliciousSiteDetector/1.0'}
            if self.api_key:
                headers['Authorization'] = f'Bearer {self.api_key}'

            try:
                response = requests.get(
                    self.api_url,
                    headers=headers,
                    timeout=60
                )
                response.raise_for_status()

                lines = response.text.strip().split('\n')
                csv_reader = csv.reader(lines)
                next(csv_reader)  # 跳过表头

                for row in csv_reader:
                    if len(row) >= 8 and row[6] == 'yes':
                        url = row[1].strip()
                        if URLNormalizer.is_valid(url):
                            urls.append(CandidateURL(
                                url=url,
                                source=self.source_name,
                                priority=8,
                                metadata={
                                    'phish_id': row[0],
                                    'submission_time': row[3],
                                    'target': row[7]
                                }
                            ))

                logger.info(f"从PhishTank获取了 {len(urls)} 个URL")
            except Exception as e:
                logger.error(f"PhishTank获取失败: {e}")

            return urls

        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, _do_fetch)

    def fetch_sync(self) -> List[CandidateURL]:
        """同步从PhishTank获取钓鱼URL"""
        def _do_fetch():
            urls = []
            headers = {'User-Agent': 'MaliciousSiteDetector/1.0'}
            if self.api_key:
                headers['Authorization'] = f'Bearer {self.api_key}'

            try:
                response = requests.get(
                    self.api_url,
                    headers=headers,
                    timeout=60
                )
                response.raise_for_status()

                lines = response.text.strip().split('\n')
                csv_reader = csv.reader(lines)
                next(csv_reader)  # 跳过表头

                for row in csv_reader:
                    if len(row) >= 8 and row[6] == 'yes':
                        url = row[1].strip()
                        if URLNormalizer.is_valid(url):
                            urls.append(CandidateURL(
                                url=url,
                                source=self.source_name,
                                priority=8,
                                metadata={
                                    'phish_id': row[0],
                                    'submission_time': row[3],
                                    'target': row[7]
                                }
                            ))

                logger.info(f"从PhishTank获取了 {len(urls)} 个URL")
            except Exception as e:
                logger.error(f"PhishTank获取失败: {e}")

            return urls

        return self.retry_manager.execute(_do_fetch)


class OpenPhishSource(IntelSourceBase):
    """
    OpenPhish情报源
    提供免费的钓鱼URL feed，每行一个URL
    """

    source_name = "openphish"

    def __init__(self):
        super().__init__()
        scheduler_config = self.config.scheduler
        self.feed_url = scheduler_config.get('intel_sources', {}).get(
            'openphish', {}
        ).get('url', 'https://openphish.com/feed.txt')

    async def fetch(self) -> List[CandidateURL]:
        """异步从OpenPhish获取钓鱼URL"""
        def _do_fetch():
            urls = []
            try:
                response = requests.get(
                    self.feed_url,
                    headers={'User-Agent': 'MaliciousSiteDetector/1.0'},
                    timeout=30
                )
                response.raise_for_status()

                lines = response.text.strip().split('\n')
                for line in lines:
                    url = line.strip()
                    if URLNormalizer.is_valid(url):
                        urls.append(CandidateURL(
                            url=url,
                            source=self.source_name,
                            priority=7
                        ))

                logger.info(f"从OpenPhish获取了 {len(urls)} 个URL")
            except Exception as e:
                logger.error(f"OpenPhish获取失败: {e}")

            return urls

        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, _do_fetch)

    def fetch_sync(self) -> List[CandidateURL]:
        """同步从OpenPhish获取钓鱼URL"""
        def _do_fetch():
            urls = []
            try:
                response = requests.get(
                    self.feed_url,
                    headers={'User-Agent': 'MaliciousSiteDetector/1.0'},
                    timeout=30
                )
                response.raise_for_status()

                lines = response.text.strip().split('\n')
                for line in lines:
                    url = line.strip()
                    if URLNormalizer.is_valid(url):
                        urls.append(CandidateURL(
                            url=url,
                            source=self.source_name,
                            priority=7
                        ))

                logger.info(f"从OpenPhish获取了 {len(urls)} 个URL")
            except Exception as e:
                logger.error(f"OpenPhish获取失败: {e}")

            return urls

        return self.retry_manager.execute(_do_fetch)


class LocalFileSource(IntelSourceBase):
    """
    本地文件情报源
    从本地黑名单或日志文件读取URL
    """

    source_name = "local"

    def __init__(self, file_paths: Optional[List[str]] = None):
        super().__init__()
        self.file_paths = file_paths or []

        # 如果没有指定路径，从配置读取
        if not self.file_paths:
            scheduler_config = self.config.scheduler
            self.file_paths = scheduler_config.get('intel_sources', {}).get(
                'local_files', {}
            ).get('paths', [])

    def add_file(self, path: str, priority: int = 5):
        """
        添加本地文件

        Args:
            path: 文件路径
            priority: 这些URL的优先级
        """
        self.file_paths.append(path)

    async def fetch(self) -> List[CandidateURL]:
        """异步从本地文件获取URL"""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, self._read_files)

    def fetch_sync(self) -> List[CandidateURL]:
        """同步从本地文件获取URL"""
        return self._read_files()

    def _read_files(self) -> List[CandidateURL]:
        """
        读取所有本地文件
        支持每行一个URL的纯文本格式
        """
        urls = []

        for file_path in self.file_paths:
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    for line in f:
                        url = line.strip()
                        # 跳过注释和空行
                        if not url or url.startswith('#'):
                            continue

                        # 支持带优先级的格式: url,priority
                        if ',' in url and url.count(',') == 1:
                            try:
                                url_part, priority_part = url.split(',')
                                url = url_part.strip()
                                priority = int(priority_part.strip())
                            except ValueError:
                                priority = 5
                        else:
                            priority = 5

                        if URLNormalizer.is_valid(url):
                            urls.append(CandidateURL(
                                url=url,
                                source=self.source_name,
                                priority=priority,
                                metadata={'source_file': file_path}
                            ))

                logger.info(f"从本地文件 {file_path} 获取了 URL")

            except FileNotFoundError:
                logger.warning(f"本地文件不存在: {file_path}")
            except Exception as e:
                logger.error(f"读取本地文件失败 {file_path}: {e}")

        logger.info(f"从本地文件共获取了 {len(urls)} 个URL")
        return urls


class URLFetcher:
    """
    URL采集器
    统一管理多个情报源，提供去重和优先级排序功能
    """

    def __init__(self):
        self.config = get_config()
        self.seen_hashes: Set[str] = set()
        self.sources: Dict[str, IntelSourceBase] = {}

        # 初始化情报源
        self._init_sources()

        logger.info(f"URLFetcher初始化完成，已加载 {len(self.sources)} 个情报源")

    def _init_sources(self):
        """初始化所有情报源"""
        # PhishTank
        if self.config.scheduler.get('intel_sources', {}).get('phishtank', {}).get('enabled', True):
            self.sources['phishtank'] = PhishTankSource()

        # OpenPhish
        if self.config.scheduler.get('intel_sources', {}).get('openphish', {}).get('enabled', True):
            self.sources['openphish'] = OpenPhishSource()

        # 本地文件
        if self.config.scheduler.get('intel_sources', {}).get('local_files', {}).get('enabled', True):
            self.sources['local'] = LocalFileSource()

    def fetch_all(self, use_dedup: bool = True) -> List[CandidateURL]:
        """
        从所有情报源获取URL

        Args:
            use_dedup: 是否去重

        Returns:
            候选URL列表
        """
        all_urls: List[CandidateURL] = []

        for name, source in self.sources.items():
            try:
                urls = source.fetch_sync()
                all_urls.extend(urls)
                logger.info(f"情报源 {name} 返回 {len(urls)} 个URL")
            except Exception as e:
                logger.error(f"情报源 {name} 获取失败: {e}")

        # 去重
        if use_dedup:
            all_urls = self._deduplicate(all_urls)

        # 按优先级排序
        all_urls.sort(key=lambda x: x.priority, reverse=True)

        logger.info(f"共获取 {len(all_urls)} 个唯一URL（已去重）")
        return all_urls

    async def async_fetch_all(self, use_dedup: bool = True) -> List[CandidateURL]:
        """
        异步从所有情报源获取URL

        Args:
            use_dedup: 是否去重

        Returns:
            候选URL列表
        """
        tasks = [source.fetch() for source in self.sources.values()]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        all_urls: List[CandidateURL] = []
        for i, result in enumerate(results):
            source_name = list(self.sources.keys())[i]
            if isinstance(result, Exception):
                logger.error(f"情报源 {source_name} 获取失败: {result}")
            else:
                all_urls.extend(result)
                logger.info(f"情报源 {source_name} 返回 {len(result)} 个URL")

        # 去重
        if use_dedup:
            all_urls = self._deduplicate(all_urls)

        # 按优先级排序
        all_urls.sort(key=lambda x: x.priority, reverse=True)

        logger.info(f"异步共获取 {len(all_urls)} 个唯一URL（已去重）")
        return all_urls

    def _deduplicate(self, urls: List[CandidateURL]) -> List[CandidateURL]:
        """
        URL去重

        Args:
            urls: URL列表

        Returns:
            去重后的URL列表
        """
        seen = set()
        unique_urls = []

        for url in urls:
            url_hash = URLNormalizer.get_hash(url.url)
            if url_hash not in seen:
                seen.add(url_hash)
                unique_urls.append(url)

        return unique_urls

    def get_urls_generator(self, batch_size: int = 100) -> Generator[List[CandidateURL], None, None]:
        """
        分批获取URL生成器

        Args:
            batch_size: 每批数量

        Yields:
            URL批次
        """
        all_urls = self.fetch_all()

        for i in range(0, len(all_urls), batch_size):
            yield all_urls[i:i + batch_size]

    def add_known_url(self, url: str):
        """
        添加已知的URL到去重集合

        Args:
            url: URL字符串
        """
        self.seen_hashes.add(URLNormalizer.get_hash(url))

    def get_statistics(self) -> Dict[str, Any]:
        """
        获取采集统计信息
        """
        return {
            'source_count': len(self.sources),
            'source_names': list(self.sources.keys()),
            'seen_url_count': len(self.seen_hashes)
        }
