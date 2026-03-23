# ============================================================
# 数据库模型 - MySQL
# 存储结构化的URL信息、DNS记录、WHOIS数据等
# ============================================================

import datetime
from typing import Optional, List, Dict, Any
from sqlalchemy import (
    create_engine, Column, Integer, BigInteger, String, Text,
    DateTime, Boolean, ForeignKey, Index, UniqueConstraint,
    Enum as SQLEnum, Float, JSON
)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship, Session
from ..config_loader import get_config
from ..utils.logging import get_logger

logger = get_logger(__name__)

Base = declarative_base()


# ============================================================
# 数据表模型定义
# ============================================================

class URLInfo(Base):
    """
    URL基础信息表
    存储待检测URL的核心信息
    """
    __tablename__ = 'url_info'

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    url = Column(String(2048), nullable=False, index=True)
    normalized_url = Column(String(2048), index=True)
    scheme = Column(String(10))
    domain = Column(String(255), index=True)
    path = Column(String(4096))
    port = Column(Integer)
    query_params = Column(Text)
    fragment = Column(String(512))

    # 状态信息
    status = Column(String(20), default='pending', index=True)  # pending, scanning, completed, failed
    priority = Column(Integer, default=5)
    source = Column(String(50))  # phishtank, openphish, local, etc.

    # 时间戳
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)
    last_scan_at = Column(DateTime)

    # 关联关系
    dns_record = relationship("DNSRecord", back_populates="url_info", uselist=False)
    whois_record = relationship("WHOISRecord", back_populates="url_info", uselist=False)
    ssl_record = relationship("SSLRecord", back_populates="url_info", uselist=False)
    redirects = relationship("RedirectChain", back_populates="url_info")
    scan_history = relationship("ScanHistory", back_populates="url_info")

    def __repr__(self):
        return f"<URLInfo(id={self.id}, url='{self.url}', status='{self.status}')>"


class DNSRecord(Base):
    """
    DNS解析记录表
    存储域名解析的详细信息
    """
    __tablename__ = 'dns_records'

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    url_id = Column(BigInteger, ForeignKey('url_info.id'), index=True)
    domain = Column(String(255), nullable=False, index=True)

    # A记录
    ipv4_addresses = Column(Text)  # JSON数组
    ipv6_addresses = Column(Text)  # JSON数组

    # CNAME记录
    cname_record = Column(String(1024))

    # DNS服务器信息
    nameserver = Column(String(255))

    # TTL值
    ttl = Column(Integer)

    # ASN信息
    asn_number = Column(Integer)
    asn_name = Column(String(512))
    asn_country = Column(String(10))

    # 地理位置
    country = Column(String(10))
    country_name = Column(String(100))
    city = Column(String(100))
    latitude = Column(Float)
    longitude = Column(Float)

    # 状态
    dns_status = Column(String(20), default='resolved')
    error_message = Column(Text)

    # 时间戳
    resolved_at = Column(DateTime, default=datetime.datetime.utcnow)

    # 关联
    url_info = relationship("URLInfo", back_populates="dns_record")

    def __repr__(self):
        return f"<DNSRecord(id={self.id}, domain='{self.domain}', ip='{self.ipv4_addresses}')>"


class WHOISRecord(Base):
    """
    WHOIS注册信息表
    存储域名的注册和所有者信息
    """
    __tablename__ = 'whois_records'

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    url_id = Column(BigInteger, ForeignKey('url_info.id'), index=True)

    # 域名信息
    domain = Column(String(255), nullable=False, index=True)
    registrar = Column(String(255))
    registrar_url = Column(String(512))

    # 注册人信息
    registrant_name = Column(String(255))
    registrant_organization = Column(String(255))
    registrant_country = Column(String(10))
    registrant_state = Column(String(100))
    registrant_city = Column(String(100))
    registrant_email = Column(String(255))

    # 重要日期
    created_date = Column(DateTime)
    updated_date = Column(DateTime)
    expires_date = Column(DateTime)

    # 名称服务器
    name_servers = Column(Text)  # JSON数组

    # DNS区域信息
    dnssec = Column(String(20))

    # 原始WHOIS数据
    raw_whois = Column(Text)

    # 状态
    whois_status = Column(String(20), default='success')
    error_message = Column(Text)
    fetched_at = Column(DateTime, default=datetime.datetime.utcnow)

    # 关联
    url_info = relationship("URLInfo", back_populates="whois_record")

    def __repr__(self):
        return f"<WHOISRecord(id={self.id}, domain='{self.domain}', registrar='{self.registrar}')>"


class SSLRecord(Base):
    """
    SSL证书信息表
    存储SSL/TLS证书的详细信息
    """
    __tablename__ = 'ssl_records'

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    url_id = Column(BigInteger, ForeignKey('url_info.id'), index=True)

    # 连接信息
    domain = Column(String(255), nullable=False, index=True)
    ip_address = Column(String(45))
    port = Column(Integer, default=443)

    # 证书基本信息
    subject_cn = Column(String(255))
    issuer_cn = Column(String(255))
    issuer_org = Column(String(255))
    issuer_country = Column(String(10))

    # 证书序列号
    serial_number = Column(String(128))

    # 证书有效期
    valid_from = Column(DateTime)
    valid_until = Column(DateTime)
    days_until_expiry = Column(Integer)

    # 证书状态
    is_valid = Column(Boolean, default=True)
    is_expired = Column(Boolean, default=False)
    self_signed = Column(Boolean, default=False)

    # 证书链
    certificate_chain = Column(Text)  # JSON数组

    # 协议和加密套件
    protocol_version = Column(String(20))
    cipher_suite = Column(String(100))

    # 证书主题alt名
    subject_alt_names = Column(Text)  # JSON数组

    # 原始证书数据
    raw_certificate = Column(Text)

    # 扫描时间
    scanned_at = Column(DateTime, default=datetime.datetime.utcnow)

    # 关联
    url_info = relationship("URLInfo", back_populates="ssl_record")

    def __repr__(self):
        return f"<SSLRecord(id={self.id}, domain='{self.domain}', valid={self.is_valid})>"


class RedirectChain(Base):
    """
    重定向链记录表
    存储URL的重定向路径
    """
    __tablename__ = 'redirect_chain'

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    url_id = Column(BigInteger, ForeignKey('url_info.id'), index=True)

    # 重定向顺序
    sequence = Column(Integer)

    # 当前跳转点信息
    from_url = Column(String(2048))
    to_url = Column(String(2048))
    redirect_type = Column(String(20))  # 301, 302, 303, 307, 308, meta, js
    redirect_reason = Column(String(255))

    # 时间戳
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    # 关联
    url_info = relationship("URLInfo", back_populates="redirects")

    def __repr__(self):
        return f"<RedirectChain(id={self.id}, from='{self.from_url[:50]}...', to='{self.to_url[:50]}...')>"


class ScanHistory(Base):
    """
    扫描历史记录表
    存储每次扫描的详细信息
    """
    __tablename__ = 'scan_history'

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    url_id = Column(BigInteger, ForeignKey('url_info.id'), index=True)

    # 扫描信息
    scan_id = Column(String(64), unique=True, index=True)
    scanner_version = Column(String(50))

    # 扫描状态
    scan_status = Column(String(20))  # started, in_progress, completed, failed
    is_malicious = Column(Boolean, default=None)

    # 扫描结果摘要
    threat_type = Column(String(50))
    threat_confidence = Column(Float)
    detection_rules = Column(Text)  # JSON数组
    analysis_notes = Column(Text)

    # 性能指标
    total_duration = Column(Float)  # 秒
    dns_duration = Column(Float)
    whois_duration = Column(Float)
    ssl_duration = Column(Float)
    page_fetch_duration = Column(Float)
    screenshot_duration = Column(Float)

    # 错误信息
    errors = Column(Text)  # JSON数组

    # 时间戳
    started_at = Column(DateTime)
    completed_at = Column(DateTime)

    # 关联
    url_info = relationship("URLInfo", back_populates="scan_history")

    def __repr__(self):
        return f"<ScanHistory(id={self.id}, url_id={self.url_id}, status='{self.scan_status}')>"


# ============================================================
# 数据库管理器
# ============================================================

class MySQLManager:
    """
    MySQL数据库管理器
    封装数据库连接和操作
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
            self._engine = None
            self._session_factory = None
            self.connect()

    def connect(self):
        """建立数据库连接"""
        mysql_config = self.config.database.get('mysql', {})

        host = mysql_config.get('host', 'localhost')
        port = mysql_config.get('port', 3306)
        user = mysql_config.get('user', 'root')
        password = mysql_config.get('password', '')
        database = mysql_config.get('database', 'malicious_site_db')
        charset = mysql_config.get('charset', 'utf8mb4')

        pool_size = mysql_config.get('pool_size', 10)
        pool_recycle = mysql_config.get('pool_recycle', 3600)

        # 构建连接URL
        connection_url = (
            f"mysql+pymysql://{user}:{password}@{host}:{port}/{database}"
            f"?charset={charset}"
        )

        try:
            self._engine = create_engine(
                connection_url,
                pool_size=pool_size,
                pool_recycle=pool_recycle,
                echo=mysql_config.get('echo', False),
                pool_pre_ping=True
            )
            self._session_factory = sessionmaker(bind=self._engine)
            logger.info(f"MySQL连接成功: {host}:{port}/{database}")
        except Exception as e:
            logger.error(f"MySQL连接失败: {e}")
            raise

    def create_tables(self):
        """创建所有表"""
        try:
            Base.metadata.create_all(self._engine)
            logger.info("数据库表创建成功")
        except Exception as e:
            logger.error(f"创建表失败: {e}")
            raise

    def get_session(self) -> Session:
        """获取数据库会话"""
        if self._session_factory is None:
            self.connect()
        return self._session_factory()

    def close(self):
        """关闭数据库连接"""
        if self._engine:
            self._engine.dispose()
            logger.info("MySQL连接已关闭")


# 全局实例
_mysql_manager: Optional[MySQLManager] = None


def get_mysql_manager() -> MySQLManager:
    """获取MySQL管理器实例"""
    global _mysql_manager
    if _mysql_manager is None:
        _mysql_manager = MySQLManager()
    return _mysql_manager
