# ============================================================
# 页面渲染模块 - PageRenderer
# 使用无头浏览器获取页面内容，支持动态渲染
# 核心功能：
# - 使用Playwright/Selenium获取完整HTML
# - DOM结构解析和特征提取
# - 页面截图保存
# ============================================================

import os
import re
import time
import hashlib
import threading
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field, asdict
from pathlib import Path
from urllib.parse import urlparse

from ..config_loader import get_config
from ..utils.logging import get_logger

logger = get_logger(__name__)


@dataclass
class DOMNode:
    """DOM节点"""
    tag: str
    attributes: Dict[str, str] = field(default_factory=dict)
    text: Optional[str] = None
    children: List['DOMNode'] = field(default_factory=list)
    xpath: Optional[str] = None


@dataclass
class PageContent:
    """页面内容"""
    url: str
    html: str
    html_hash: str
    status_code: int
    content_type: str
    encoding: str
    title: str
    meta_tags: Dict[str, str] = field(default_factory=dict)
    forms: List[Dict[str, Any]] = field(default_factory=list)
    links: List[Dict[str, str]] = field(default_factory=list)
    scripts: List[Dict[str, str]] = field(default_factory=list)
    images: List[Dict[str, str]] = field(default_factory=list)
    iframes: List[Dict[str, str]] = field(default_factory=list)
    external_resources: List[str] = field(default_factory=list)
    suspicious_keywords: List[str] = field(default_factory=list)
    risk_indicators: Dict[str, Any] = field(default_factory=dict)
    dom_structure: Optional[Dict] = None
    screenshot_path: Optional[str] = None
    screenshot_thumbnail: Optional[str] = None
    load_time: float = 0.0
    error: Optional[str] = None


class SuspiciousPatternMatcher:
    """
    可疑模式匹配器
    检测页面中的钓鱼和恶意特征
    """

    # 可疑关键词列表
    SUSPICIOUS_KEYWORDS = [
        'login', 'signin', 'verify', 'secure', 'account', 'update',
        'confirm', 'password', 'credential', 'banking', 'paypal',
        'amazon', 'apple', 'microsoft', 'google', 'facebook',
        'suspended', 'locked', 'unusual', 'alert', 'warning'
    ]

    # 钓鱼常见模式
    PHISHING_PATTERNS = [
        r'login\.php',
        r'signin\.php',
        r'verify\.php',
        r'account\.php',
        r'secure\.php',
        r'update\.php',
        r'confirm\.php',
        r'password\.php',
        r'\.tk$',  # 免费域名
        r'\.ml$',
        r'\.ga$',
        r'\.cf$',
        r'\.gq$',
    ]

    # 恶意脚本模式
    MALICIOUS_SCRIPTS = [
        r'onerror\s*=',
        r'onload\s*=',
        r'document\.write\s*\(',
        r'escape\s*\(.*document',
        r'eval\s*\(',
        r'Function\s*\(',
        r'setTimeout\s*\(\s*["\']',
        r'\.crypto',
        r'coinhive',
        r'miner\.js',
    ]

    # 高风险表单属性
    HIGH_RISK_FORM_ATTRS = [
        'action="http://',
        'method="post"',
        'type="password"',
        'autocomplete="off"',
    ]

    def __init__(self):
        self.keyword_pattern = re.compile(
            '|'.join(re.escape(k) for k in self.SUSPICIOUS_KEYWORDS),
            re.IGNORECASE
        )
        self.phishing_patterns = [re.compile(p, re.IGNORECASE) for p in self.PHISHING_PATTERNS]
        self.malicious_patterns = [re.compile(p, re.IGNORECASE) for p in self.MALICIOUS_SCRIPTS]

    def check_keywords(self, text: str) -> List[str]:
        """检测文本中的可疑关键词"""
        found = []
        for match in self.keyword_pattern.finditer(text):
            found.append(match.group())
        return list(set(found))

    def check_patterns(self, html: str) -> Dict[str, List[str]]:
        """检测HTML中的可疑模式"""
        results = {
            'phishing_urls': [],
            'malicious_scripts': [],
            'suspicious_forms': [],
            'external_links': []
        }

        # 检测钓鱼URL
        url_pattern = re.compile(r'href=["\']([^"\']+)["\']')
        for match in url_pattern.finditer(html):
            url = match.group(1)
            for pattern in self.phishing_patterns:
                if pattern.search(url):
                    results['phishing_urls'].append(url)
                    break

        # 检测恶意脚本
        for pattern in self.malicious_patterns:
            matches = pattern.findall(html)
            if matches:
                results['malicious_scripts'].extend(matches)

        # 检测可疑表单
        form_pattern = re.compile(r'<form[^>]*>.*?</form>', re.IGNORECASE | re.DOTALL)
        for match in form_pattern.finditer(html):
            form_html = match.group()
            for attr in self.HIGH_RISK_FORM_ATTRS:
                if attr.lower() in form_html.lower():
                    results['suspicious_forms'].append(form_html[:200])
                    break

        # 检测外部链接
        parsed_base = urlparse('')
        for match in url_pattern.finditer(html):
            url = match.group(1)
            if url.startswith('http') and '://' in url:
                try:
                    parsed = urlparse(url)
                    if parsed.netloc and not parsed.netloc.endswith('.') and \
                       not any(parsed.netloc.endswith(ext) for ext in ['.css', '.js', '.png', '.jpg']):
                        results['external_links'].append(url)
                except Exception:
                    pass

        return results


class BaseBrowserEngine:
    """浏览器引擎基类"""

    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.headless = config.get('headless', True)
        self.window_size = config.get('window_size', [1920, 1080])
        self.page_load_timeout = config.get('page_load_timeout', 30)
        self.implicit_wait = config.get('implicit_wait', 10)

    def launch(self):
        """启动浏览器"""
        raise NotImplementedError

    def close(self):
        """关闭浏览器"""
        raise NotImplementedError

    def navigate(self, url: str) -> Tuple[str, int]:
        """导航到URL，返回(HTML, 状态码)"""
        raise NotImplementedError

    def take_screenshot(self, path: str, full_page: bool = False) -> bool:
        """截图"""
        raise NotImplementedError

    def execute_script(self, script: str) -> Any:
        """执行JavaScript"""
        raise NotImplementedError


class PlaywrightEngine(BaseBrowserEngine):
    """
    Playwright浏览器引擎
    高性能无头浏览器，支持Chromium/Firefox/WebKit
    """

    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        self.playwright_config = config.get('playwright', {})
        self.slow_mo = self.playwright_config.get('slow_mo', 0)
        self.browser_args = self.playwright_config.get('args', [])

        self._playwright = None
        self._browser = None
        self._context = None
        self._page = None
        self._lock = threading.Lock()

    def launch(self):
        """启动Playwright浏览器"""
        try:
            from playwright.sync_api import sync_playwright

            self._playwright = sync_playwright().start()

            # 启动Chromium
            self._browser = self._playwright.chromium.launch(
                headless=self.headless,
                slow_mo=self.slow_mo,
                args=self.browser_args
            )

            # 创建上下文
            self._context = self._browser.new_context(
                viewport={'width': self.window_size[0], 'height': self.window_size[1]},
                ignore_https_errors=True
            )

            # 创建页面
            self._page = self._context.new_page()

            # 设置超时
            self._page.set_default_timeout(self.page_load_timeout * 1000)

            logger.info("Playwright浏览器启动成功")

        except ImportError:
            logger.error("Playwright未安装，请运行: pip install playwright && playwright install chromium")
            raise
        except Exception as e:
            logger.error(f"Playwright启动失败: {e}")
            raise

    def close(self):
        """关闭浏览器"""
        with self._lock:
            try:
                if self._page:
                    self._page.close()
                if self._context:
                    self._context.close()
                if self._browser:
                    self._browser.close()
                if self._playwright:
                    self._playwright.stop()
            except Exception as e:
                logger.error(f"关闭Playwright失败: {e}")

    def navigate(self, url: str) -> Tuple[str, int]:
        """导航到URL"""
        if not self._page:
            self.launch()

        try:
            response = self._page.goto(url, wait_until='domcontentloaded')
            html = self._page.content()
            status = response.status if response else 0
            return html, status
        except Exception as e:
            logger.error(f"Playwright导航失败: {e}")
            return '', 0

    def take_screenshot(self, path: str, full_page: bool = False) -> bool:
        """截图"""
        if not self._page:
            return False

        try:
            self._page.screenshot(path=path, full_page=full_page)
            return True
        except Exception as e:
            logger.error(f"Playwright截图失败: {e}")
            return False

    def execute_script(self, script: str) -> Any:
        """执行JavaScript"""
        if not self._page:
            return None

        try:
            return self._page.evaluate(script)
        except Exception as e:
            logger.error(f"Playwright脚本执行失败: {e}")
            return None


class SeleniumEngine(BaseBrowserEngine):
    """
    Selenium浏览器引擎
    经典WebDriver实现，稳定可靠
    """

    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)
        self.selenium_config = config.get('selenium', {})
        self.driver_path = self.selenium_config.get('driver_path', 'chromedriver.exe')
        self.options_list = self.selenium_config.get('options', [])

        self._driver = None
        self._lock = threading.Lock()

    def launch(self):
        """启动Selenium浏览器"""
        try:
            from selenium import webdriver
            from selenium.webdriver.chrome.options import Options
            from selenium.webdriver.chrome.service import Service

            options = Options()

            # 添加配置选项
            for option in self.options_list:
                options.add_argument(option)

            # 设置窗口大小
            options.add_argument(f"--window-size={self.window_size[0]},{self.window_size[1]}")

            # 反检测
            options.add_experimental_option(
                'excludeSwitches',
                ['enable-automation', 'enable-logging']
            )
            options.add_experimental_option(
                'useAutomationExtension',
                False
            )

            # 创建驱动
            if self.driver_path:
                service = Service(executable_path=self.driver_path)
                self._driver = webdriver.Chrome(service=service, options=options)
            else:
                self._driver = webdriver.Chrome(options=options)

            # 设置超时
            self._driver.set_page_load_timeout(self.page_load_timeout)
            self._driver.implicitly_wait(self.implicit_wait)

            logger.info("Selenium浏览器启动成功")

        except ImportError:
            logger.error("Selenium未安装，请运行: pip install selenium")
            raise
        except Exception as e:
            logger.error(f"Selenium启动失败: {e}")
            raise

    def close(self):
        """关闭浏览器"""
        with self._lock:
            try:
                if self._driver:
                    self._driver.quit()
            except Exception as e:
                logger.error(f"关闭Selenium失败: {e}")

    def navigate(self, url: str) -> Tuple[str, int]:
        """导航到URL"""
        if not self._driver:
            self.launch()

        try:
            self._driver.get(url)
            html = self._driver.page_source
            status = 200  # Selenium不直接提供状态码
            return html, status
        except Exception as e:
            logger.error(f"Selenium导航失败: {e}")
            return '', 0

    def take_screenshot(self, path: str, full_page: bool = False) -> bool:
        """截图"""
        if not self._driver:
            return False

        try:
            self._driver.save_screenshot(path)
            return True
        except Exception as e:
            logger.error(f"Selenium截图失败: {e}")
            return False

    def execute_script(self, script: str) -> Any:
        """执行JavaScript"""
        if not self._driver:
            return None

        try:
            return self._driver.execute_script(script)
        except Exception as e:
            logger.error(f"Selenium脚本执行失败: {e}")
            return None


class PageRenderer:
    """
    页面渲染器
    统一管理无头浏览器，提供页面抓取和特征提取功能
    """

    def __init__(self):
        self.config = get_config()
        browser_config = self.config.browser

        # 创建浏览器引擎
        driver_type = browser_config.get('driver', 'playwright')
        if driver_type == 'playwright':
            self._engine: BaseBrowserEngine = PlaywrightEngine(browser_config)
        else:
            self._engine = SeleniumEngine(browser_config)

        # 截图配置
        screenshot_config = self.config.storage.get('screenshot', {})
        self.screenshot_enabled = screenshot_config.get('enabled', True)
        self.screenshot_format = screenshot_config.get('format', 'png')
        self.screenshot_dir = screenshot_config.get('dir', 'screenshots')

        # 模式匹配器
        self.pattern_matcher = SuspiciousPatternMatcher()

        # 确保截图目录存在
        Path(self.screenshot_dir).mkdir(parents=True, exist_ok=True)

        # 标记浏览器是否已启动
        self._launched = False

        logger.info(f"PageRenderer初始化完成，使用引擎: {driver_type}")

    def _ensure_browser(self):
        """确保浏览器已启动"""
        if not self._launched:
            self._engine.launch()
            self._launched = True

    def render(self, url: str, take_screenshot: bool = True) -> PageContent:
        """
        渲染页面并提取内容

        Args:
            url: 目标URL
            take_screenshot: 是否截图

        Returns:
            页面内容对象
        """
        self._ensure_browser()

        content = PageContent(
            url=url,
            html='',
            html_hash='',
            status_code=0,
            content_type='text/html',
            encoding='utf-8',
            title='',
            meta_tags={},
            forms=[],
            links=[],
            scripts=[],
            images=[],
            iframes=[],
            external_resources=[],
            suspicious_keywords=[],
            risk_indicators={},
            dom_structure=None,
            screenshot_path=None,
            screenshot_thumbnail=None,
            load_time=0.0,
            error=None
        )

        start_time = time.time()

        try:
            # 导航到页面
            html, status = self._engine.navigate(url)
            content.status_code = status
            content.html = html
            content.html_hash = hashlib.sha256(html.encode('utf-8')).hexdigest()

            # 提取页面元素
            self._extract_elements(content)

            # 检测可疑模式
            self._detect_suspicious_patterns(content)

            # 截图
            if take_screenshot and self.screenshot_enabled:
                self._take_screenshot(content, url)

        except Exception as e:
            content.error = str(e)
            logger.error(f"页面渲染失败 {url}: {e}")

        finally:
            content.load_time = time.time() - start_time

        return content

    def _extract_elements(self, content: PageContent):
        """提取页面元素"""
        try:
            from bs4 import BeautifulSoup

            soup = BeautifulSoup(content.html, 'html.parser')

            # 标题
            title_tag = soup.find('title')
            if title_tag:
                content.title = title_tag.get_text().strip()

            # Meta标签
            for meta in soup.find_all('meta'):
                name = meta.get('name') or meta.get('property', '')
                content_value = meta.get('content', '')
                if name and content_value:
                    content.meta_tags[name] = content_value

            # 表单
            for form in soup.find_all('form'):
                form_info = {
                    'action': form.get('action', ''),
                    'method': form.get('method', 'get').upper(),
                    'inputs': []
                }
                for inp in form.find_all('input'):
                    form_info['inputs'].append({
                        'type': inp.get('type', 'text'),
                        'name': inp.get('name', ''),
                        'id': inp.get('id', '')
                    })
                content.forms.append(form_info)

            # 链接
            for link in soup.find_all('a', href=True):
                href = link.get('href', '')
                text = link.get_text().strip()
                content.links.append({'href': href, 'text': text[:100]})

            # 脚本
            for script in soup.find_all('script', src=True):
                content.scripts.append({
                    'src': script.get('src', ''),
                    'type': script.get('type', 'text/javascript')
                })

            # 图片
            for img in soup.find_all('img', src=True):
                content.images.append({
                    'src': img.get('src', ''),
                    'alt': img.get('alt', ''),
                    'width': img.get('width', ''),
                    'height': img.get('height', '')
                })

            # IFrame
            for iframe in soup.find_all('iframe', src=True):
                content.iframes.append({
                    'src': iframe.get('src', ''),
                    'name': iframe.get('name', ''),
                    'width': iframe.get('width', ''),
                    'height': iframe.get('height', '')
                })

            # 外部资源
            for elem in soup.find_all(['link', 'script', 'img'], src=True):
                src = elem.get('src', '') or elem.get('href', '')
                if src.startswith('http') and '://' in src:
                    content.external_resources.append(src)

        except ImportError:
            logger.warning("BeautifulSoup4未安装，无法提取页面元素")
        except Exception as e:
            logger.error(f"元素提取失败: {e}")

    def _detect_suspicious_patterns(self, content: PageContent):
        """检测可疑模式"""
        # 合并所有文本进行关键词检测
        all_text = f"{content.title} {content.url}"
        soup = BeautifulSoup(content.html, 'html.parser')
        all_text += ' ' + soup.get_text()

        # 检测关键词
        content.suspicious_keywords = self.pattern_matcher.check_keywords(all_text)

        # 检测模式
        patterns = self.pattern_matcher.check_patterns(content.html)

        # 构建风险指标
        content.risk_indicators = {
            'phishing_urls': patterns.get('phishing_urls', []),
            'malicious_scripts': patterns.get('malicious_scripts', []),
            'suspicious_forms': len(patterns.get('suspicious_forms', [])),
            'external_links': len(patterns.get('external_links', [])),
            'iframe_count': len(content.iframes),
            'form_count': len(content.forms),
            'script_count': len(content.scripts),
            'external_resource_count': len(content.external_resources),
            'has_password_field': any(
                inp.get('type', '').lower() == 'password'
                for form in content.forms
                for inp in form.get('inputs', [])
            )
        }

    def _take_screenshot(self, content: PageContent, url: str):
        """截图"""
        try:
            from urllib.parse import urlparse

            # 生成文件名
            parsed = urlparse(url)
            domain = parsed.netloc.replace(':', '_')
            path = parsed.path.replace('/', '_')[:50] if parsed.path else 'index'
            timestamp = int(time.time() * 1000)
            filename = f"{domain}_{path}_{timestamp}.{self.screenshot_format}"
            filepath = os.path.join(self.screenshot_dir, filename)

            # 截图
            if self._engine.take_screenshot(filepath, full_page=False):
                content.screenshot_path = filepath
                logger.info(f"截图已保存: {filepath}")

                # 生成缩略图（可选）
                # thumbnail_path = os.path.join(self.screenshot_dir, f"thumb_{filename}")
                # TODO: 实现缩略图生成

        except Exception as e:
            logger.error(f"截图失败: {e}")

    def close(self):
        """关闭浏览器"""
        if self._launched:
            self._engine.close()
            self._launched = False


# 全局实例
_page_renderer: Optional[PageRenderer] = None


def get_page_renderer() -> PageRenderer:
    """获取页面渲染器实例"""
    global _page_renderer
    if _page_renderer is None:
        _page_renderer = PageRenderer()
    return _page_renderer
