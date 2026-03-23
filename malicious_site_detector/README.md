# ============================================================
# 恶意网站发现系统 - 主动探测数据采集模块
# 项目结构说明
# ============================================================

```
malicious_site_detector/
├── __init__.py                 # 模块初始化
├── config.yaml                 # 配置文件
├── config_loader.py            # 配置加载器
├── main.py                     # 主入口文件
├── requirements.txt            # 依赖清单
│
├── core/                      # 核心业务模块
│   ├── __init__.py
│   ├── url_fetcher.py         # URL获取器（情报源集成）
│   ├── network_probe.py       # 网络探测模块
│   ├── page_renderer.py       # 页面渲染模块
│   └── data_storage.py        # 数据存储模块
│
├── utils/                     # 工具模块
│   ├── __init__.py
│   ├── logging.py             # 日志配置
│   ├── user_agent.py          # UA轮换器
│   ├── rate_limiter.py        # 速率限制器
│   ├── retry.py               # 重试策略
│   └── proxy_pool.py          # 代理池
│
├── models/                    # 数据模型
│   ├── __init__.py
│   ├── mysql_models.py        # MySQL表模型
│   └── mongodb_models.py      # MongoDB集合模型
│
├── tests/                     # 测试模块
│   ├── __init__.py
│   └── test_core.py           # 核心功能测试
│
├── screenshots/               # 截图保存目录
├── logs/                      # 日志保存目录
└── input/                     # 输入文件目录
    └── blacklist.txt          # 本地黑名单
```

## 模块说明

### 1. 配置模块 (config_loader.py)
- `ConfigLoader`: 单例模式的配置加载器
- 从YAML文件加载所有配置
- 提供类型安全的配置访问接口

### 2. 工具模块 (utils/)
- `UserAgentRotator`: User-Agent随机/轮询选择
- `RateLimiterManager`: 支持令牌桶和滑动窗口的速率限制
- `RetryManager`: 指数退避重试策略
- `ProxyPool`: 代理IP池管理

### 3. 核心模块 (core/)
- `URLFetcher`: 从PhishTank/OpenPhish等情报源获取URL
- `NetworkProbe`: DNS/WHOIS/SSL/HTTP综合探测
- `PageRenderer`: 无头浏览器页面渲染和特征提取
- `DataStorage`: MySQL/MongoDB双存储

### 4. 数据模型 (models/)
- MySQL: URL基础信息、DNS记录、WHOIS数据、SSL证书、重定向链、扫描历史
- MongoDB: HTML全文、DOM树、截图元数据、原始响应

## 快速开始

### 1. 安装依赖
```bash
pip install -r requirements.txt
```

### 2. 配置数据库
编辑 `config.yaml` 中的数据库连接信息

### 3. 安装浏览器驱动（选择其一）
```bash
# Playwright（推荐）
pip install playwright
playwright install chromium

# Selenium
pip install selenium
# 下载chromedriver.exe并配置路径
```

### 4. 运行演示
```bash
# 交互模式
python main.py

# 单URL模式
python main.py https://example.com
```

### 5. 使用示例
```python
from malicious_site_detector import MaliciousSiteDetector

# 初始化
detector = MaliciousSiteDetector()

# 处理单个URL
result = detector.process_single_url('https://example.com')

# 批量处理
results = detector.process_batch([
    'https://example1.com',
    'https://example2.com',
])

# 清理资源
detector.cleanup()
```
