# ============================================================
# 模型模块 - 数据存储层
# ============================================================

from .mysql_models import (
    Base,
    URLInfo,
    DNSRecord,
    WHOISRecord,
    SSLRecord,
    RedirectChain,
    ScanHistory,
    MySQLManager,
    get_mysql_manager
)

from .mongodb_models import (
    MongoDBManager,
    HTMLContentRepository,
    DOMTreeRepository,
    ScreenshotRepository,
    RawResponseRepository,
    get_mongo_manager
)

__all__ = [
    # MySQL
    'Base',
    'URLInfo',
    'DNSRecord',
    'WHOISRecord',
    'SSLRecord',
    'RedirectChain',
    'ScanHistory',
    'MySQLManager',
    'get_mysql_manager',
    # MongoDB
    'MongoDBManager',
    'HTMLContentRepository',
    'DOMTreeRepository',
    'ScreenshotRepository',
    'RawResponseRepository',
    'get_mongo_manager',
]
