# ============================================================
# 数据库模型 - MongoDB
# 存储非结构化数据：HTML源码全文、DOM树摘要、截图数据
# ============================================================

import datetime
import json
from typing import Optional, Dict, Any, List
from pymongo import MongoClient, ASCENDING, DESCENDING
from pymongo.collection import Collection
from pymongo.database import Database
from bson import ObjectId
from ..config_loader import get_config
from ..utils.logging import get_logger

logger = get_logger(__name__)


class MongoDBManager:
    """
    MongoDB数据库管理器
    封装MongoDB连接和非结构化数据操作
    """

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self):
        if not hasattr(self, '_initialized'):
            self._initialized = True
            self.config = get_config()
            self._client: Optional[MongoClient] = None
            self._db: Optional[Database] = None
            self.connect()

    def connect(self):
        """建立MongoDB连接"""
        mongo_config = self.config.database.get('mongodb', {})

        host = mongo_config.get('host', 'localhost')
        port = mongo_config.get('port', 27017)
        database = mongo_config.get('database', 'malicious_site_nosql')
        username = mongo_config.get('username', '')
        password = mongo_config.get('password', '')
        auth_source = mongo_config.get('auth_source', 'admin')

        max_pool_size = mongo_config.get('max_pool_size', 50)
        min_pool_size = mongo_config.get('min_pool_size', 5)
        server_selection_timeout = mongo_config.get('server_selection_timeout_ms', 5000)

        # 构建连接URI
        if username and password:
            uri = f"mongodb://{username}:{password}@{host}:{port}/?authSource={auth_source}"
        else:
            uri = f"mongodb://{host}:{port}/"

        try:
            self._client = MongoClient(
                uri,
                maxPoolSize=max_pool_size,
                minPoolSize=min_pool_size,
                serverSelectionTimeoutMS=server_selection_timeout
            )
            self._db = self._client[database]

            # 测试连接
            self._client.server_info()
            logger.info(f"MongoDB连接成功: {host}:{port}/{database}")

        except Exception as e:
            logger.error(f"MongoDB连接失败: {e}")
            raise

    @property
    def db(self) -> Database:
        """获取数据库实例"""
        if self._db is None:
            self.connect()
        return self._db

    def get_collection(self, name: str) -> Collection:
        """
        获取集合

        Args:
            name: 集合名称

        Returns:
            MongoDB集合对象
        """
        return self.db[name]

    def create_indexes(self):
        """创建集合索引"""
        try:
            # HTML内容集合索引
            html_col = self.get_collection('html_content')
            html_col.create_index([('url_id', ASCENDING)], unique=True)
            html_col.create_index([('domain', ASCENDING)])
            html_col.create_index([('crawled_at', DESCENDING)])
            html_col.create_index([('content_hash', ASCENDING)])

            # DOM树集合索引
            dom_col = self.get_collection('dom_tree')
            dom_col.create_index([('url_id', ASCENDING)], unique=True)
            dom_col.create_index([('domain', ASCENDING)])
            dom_col.create_index([('analyzed_at', DESCENDING)])

            # 截图集合索引
            screenshot_col = self.get_collection('screenshots')
            screenshot_col.create_index([('url_id', ASCENDING)], unique=True)
            screenshot_col.create_index([('domain', ASCENDING)])
            screenshot_col.create_index([('captured_at', DESCENDING)])
            screenshot_col.create_index([('filename', ASCENDING)], unique=True)

            # 原始响应集合索引
            raw_col = self.get_collection('raw_responses')
            raw_col.create_index([('url_id', ASCENDING)])
            raw_col.create_index([('domain', ASCENDING)])
            raw_col.create_index([('timestamp', DESCENDING)])

            logger.info("MongoDB索引创建完成")
        except Exception as e:
            logger.error(f"创建索引失败: {e}")

    def close(self):
        """关闭MongoDB连接"""
        if self._client:
            self._client.close()
            logger.info("MongoDB连接已关闭")


class HTMLContentRepository:
    """
    HTML内容仓库
    存储完整的HTML源码和页面元数据
    """

    def __init__(self, mongo_manager: MongoDBManager):
        self.collection = mongo_manager.get_collection('html_content')

    def save(
        self,
        url_id: int,
        domain: str,
        html_content: str,
        status_code: int,
        headers: Dict[str, str],
        content_type: str,
        content_hash: str,
        content_length: int,
        final_url: Optional[str] = None,
        encoding: Optional[str] = None
    ) -> str:
        """
        保存HTML内容

        Args:
            url_id: URL的MySQL ID
            domain: 域名
            html_content: HTML源码
            status_code: HTTP状态码
            headers: 响应头
            content_type: 内容类型
            content_hash: 内容哈希（用于去重）
            content_length: 内容长度
            final_url: 最终URL（跟随重定向后）
            encoding: 编码方式

        Returns:
            文档ID
        """
        document = {
            'url_id': url_id,
            'domain': domain,
            'final_url': final_url,
            'html_content': html_content,
            'status_code': status_code,
            'headers': headers,
            'content_type': content_type,
            'content_hash': content_hash,
            'content_length': content_length,
            'encoding': encoding,
            'crawled_at': datetime.datetime.utcnow(),
            'created_at': datetime.datetime.utcnow()
        }

        result = self.collection.update_one(
            {'url_id': url_id},
            {'$set': document},
            upsert=True
        )

        return str(result.upserted_id or result.modified_count)

    def find_by_url_id(self, url_id: int) -> Optional[Dict[str, Any]]:
        """根据URL ID查找HTML内容"""
        return self.collection.find_one({'url_id': url_id})

    def find_by_domain(self, domain: str, limit: int = 100) -> List[Dict[str, Any]]:
        """根据域名查找HTML内容"""
        cursor = self.collection.find(
            {'domain': domain}
        ).sort('crawled_at', -1).limit(limit)
        return list(cursor)


class DOMTreeRepository:
    """
    DOM树仓库
    存储DOM结构摘要和关键标签信息
    """

    def __init__(self, mongo_manager: MongoDBManager):
        self.collection = mongo_manager.get_collection('dom_tree')

    def save(
        self,
        url_id: int,
        domain: str,
        dom_structure: Dict[str, Any],
        tag_counts: Dict[str, int],
        forms: List[Dict[str, Any]],
        links: List[Dict[str, Any]],
        scripts: List[Dict[str, Any]],
        images: List[Dict[str, Any]],
        meta_tags: Dict[str, str],
        suspicious_patterns: List[str],
        risk_score: float
    ) -> str:
        """
        保存DOM树分析结果

        Args:
            url_id: URL的MySQL ID
            domain: 域名
            dom_structure: DOM结构摘要
            tag_counts: 标签计数
            forms: 表单列表
            links: 链接列表
            scripts: 脚本列表
            images: 图片列表
            meta_tags: Meta标签
            suspicious_patterns: 可疑模式列表
            risk_score: 风险评分

        Returns:
            文档ID
        """
        document = {
            'url_id': url_id,
            'domain': domain,
            'dom_structure': dom_structure,
            'tag_counts': tag_counts,
            'forms': forms,
            'links': links,
            'scripts': scripts,
            'images': images,
            'meta_tags': meta_tags,
            'suspicious_patterns': suspicious_patterns,
            'risk_score': risk_score,
            'analyzed_at': datetime.datetime.utcnow(),
            'created_at': datetime.datetime.utcnow()
        }

        result = self.collection.update_one(
            {'url_id': url_id},
            {'$set': document},
            upsert=True
        )

        return str(result.upserted_id or result.modified_count)

    def find_by_url_id(self, url_id: int) -> Optional[Dict[str, Any]]:
        """根据URL ID查找DOM分析结果"""
        return self.collection.find_one({'url_id': url_id})

    def find_high_risk(self, min_score: float = 0.7, limit: int = 100) -> List[Dict[str, Any]]:
        """查找高风险页面"""
        cursor = self.collection.find(
            {'risk_score': {'$gte': min_score}}
        ).sort('risk_score', -1).limit(limit)
        return list(cursor)


class ScreenshotRepository:
    """
    截图仓库
    存储页面截图的路径和元数据
    """

    def __init__(self, mongo_manager: MongoDBManager):
        self.collection = mongo_manager.get_collection('screenshots')

    def save(
        self,
        url_id: int,
        domain: str,
        filename: str,
        filepath: str,
        file_size: int,
        width: int,
        height: int,
        format: str = 'png',
        thumbnail_filename: Optional[str] = None,
        thumbnail_filepath: Optional[str] = None
    ) -> str:
        """
        保存截图元数据

        Args:
            url_id: URL的MySQL ID
            domain: 域名
            filename: 文件名
            filepath: 文件路径
            file_size: 文件大小（字节）
            width: 图片宽度
            height: 图片高度
            format: 图片格式
            thumbnail_filename: 缩略图文件名
            thumbnail_filepath: 缩略图路径

        Returns:
            文档ID
        """
        document = {
            'url_id': url_id,
            'domain': domain,
            'filename': filename,
            'filepath': filepath,
            'file_size': file_size,
            'width': width,
            'height': height,
            'format': format,
            'thumbnail_filename': thumbnail_filename,
            'thumbnail_filepath': thumbnail_filepath,
            'captured_at': datetime.datetime.utcnow(),
            'created_at': datetime.datetime.utcnow()
        }

        result = self.collection.update_one(
            {'url_id': url_id},
            {'$set': document},
            upsert=True
        )

        return str(result.upserted_id or result.modified_count)

    def find_by_url_id(self, url_id: int) -> Optional[Dict[str, Any]]:
        """根据URL ID查找截图元数据"""
        return self.collection.find_one({'url_id': url_id})

    def find_by_domain(self, domain: str, limit: int = 100) -> List[Dict[str, Any]]:
        """根据域名查找截图"""
        cursor = self.collection.find(
            {'domain': domain}
        ).sort('captured_at', -1).limit(limit)
        return list(cursor)


class RawResponseRepository:
    """
    原始响应仓库
    存储完整的HTTP响应数据，用于深度分析
    """

    def __init__(self, mongo_manager: MongoDBManager):
        self.collection = mongo_manager.get_collection('raw_responses')

    def save(
        self,
        url_id: int,
        domain: str,
        request_url: str,
        request_method: str,
        request_headers: Dict[str, str],
        request_body: Optional[str],
        response_status: int,
        response_headers: Dict[str, str],
        response_body: bytes,
        response_time: float,
        final_url: Optional[str] = None
    ) -> str:
        """
        保存原始响应数据

        Args:
            url_id: URL的MySQL ID
            domain: 域名
            request_url: 请求URL
            request_method: 请求方法
            request_headers: 请求头
            request_body: 请求体
            response_status: 响应状态码
            response_headers: 响应头
            response_body: 响应体（原始字节）
            response_time: 响应时间（秒）
            final_url: 最终URL

        Returns:
            文档ID
        """
        document = {
            'url_id': url_id,
            'domain': domain,
            'request': {
                'url': request_url,
                'method': request_method,
                'headers': request_headers,
                'body': request_body
            },
            'response': {
                'status': response_status,
                'headers': response_headers,
                'body_length': len(response_body),
                'body_preview': response_body[:1000].decode('utf-8', errors='ignore')
            },
            'final_url': final_url,
            'response_time': response_time,
            'timestamp': datetime.datetime.utcnow()
        }

        result = self.collection.insert_one(document)
        return str(result.inserted_id)

    def find_by_url_id(self, url_id: int) -> List[Dict[str, Any]]:
        """根据URL ID查找所有原始响应"""
        cursor = self.collection.find(
            {'url_id': url_id}
        ).sort('timestamp', -1)
        return list(cursor)


# 全局实例
_mongo_manager: Optional[MongoDBManager] = None


def get_mongo_manager() -> MongoDBManager:
    """获取MongoDB管理器实例"""
    global _mongo_manager
    if _mongo_manager is None:
        _mongo_manager = MongoDBManager()
    return _mongo_manager
