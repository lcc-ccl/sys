# ============================================================
# 恶意网站发现系统 - 主入口文件
# 展示如何将URL流转过整个采集和存储流程
# ============================================================

import os
import sys
import time
import asyncio
import logging
from typing import List, Optional
from datetime import datetime
from pathlib import Path

# 添加项目根目录到路径
sys.path.insert(0, str(Path(__file__).parent))

from malicious_site_detector.config_loader import get_config, ConfigLoader
from malicious_site_detector.utils.logging import setup_logging, get_logger
from malicious_site_detector.core import (
    URLFetcher,
    NetworkProbe,
    PageRenderer,
    DataStorage,
    CandidateURL
)


class MaliciousSiteDetector:
    """
    恶意网站检测系统主类
    整合所有模块，实现完整的URL检测流程
    """

    def __init__(self, config_path: Optional[str] = None):
        """
        初始化检测系统

        Args:
            config_path: 配置文件路径
        """
        # 加载配置
        if config_path:
            ConfigLoader().load_config(config_path)

        # 设置日志
        self.logger = setup_logging('malicious_site_detector')
        self.logger.info("=" * 60)
        self.logger.info("恶意网站发现系统 - 主动探测数据采集模块")
        self.logger.info("=" * 60)

        # 初始化组件
        self.url_fetcher = URLFetcher()
        self.network_probe = NetworkProbe()
        self.page_renderer = PageRenderer()
        self.data_storage = DataStorage()

        # 统计信息
        self.stats = {
            'total_processed': 0,
            'successful': 0,
            'failed': 0,
            'start_time': None
        }

        self.logger.info("系统初始化完成")

    def process_single_url(self, url: str, source: str = 'manual',
                           priority: int = 5) -> dict:
        """
        处理单个URL

        Args:
            url: 目标URL
            source: 来源
            priority: 优先级

        Returns:
            处理结果
        """
        self.logger.info(f"开始处理URL: {url}")
        start_time = time.time()

        result = {
            'url': url,
            'source': source,
            'priority': priority,
            'success': False,
            'error': None,
            'duration': 0
        }

        try:
            # 1. 网络探测
            self.logger.info(f"[{url}] 执行网络探测...")
            probe_result = self.network_probe.probe(url)
            probe_result['source'] = source
            probe_result['priority'] = priority

            # 2. 页面渲染（仅对HTTP/HTTPS有效）
            page_content = None
            if probe_result.get('http_response') and \
               probe_result['http_response'].get('status_code') in [200, 201, 301, 302]:
                try:
                    self.logger.info(f"[{url}] 执行页面渲染...")
                    page_content = self.page_renderer.render(url, take_screenshot=True)
                except Exception as e:
                    self.logger.warning(f"页面渲染失败: {e}")

            # 3. 数据存储
            self.logger.info(f"[{url}] 存储数据...")
            storage_result = self.data_storage.save_probe_result(url, probe_result, page_content)

            result['success'] = True
            result['url_id'] = storage_result.get('url_id')
            result['mysql_saved'] = storage_result.get('mysql_saved')
            result['mongo_saved'] = storage_result.get('mongo_saved')

            # 提取关键信息
            dns_info = probe_result.get('dns_info', {})
            ssl_info = probe_result.get('ssl_info', {})
            http_response = probe_result.get('http_response', {})

            self.logger.info(f"[{url}] 处理完成:")
            self.logger.info(f"  - DNS: {dns_info.get('ipv4_addresses', [])}")
            self.logger.info(f"  - SSL有效: {ssl_info.get('is_valid', False)}")
            self.logger.info(f"  - HTTP状态: {http_response.get('status_code')}")
            if page_content:
                self.logger.info(f"  - 页面标题: {page_content.title}")
                self.logger.info(f"  - 风险评分: {page_content.risk_indicators.get('risk_score', 0):.2f}")

        except Exception as e:
            result['error'] = str(e)
            self.logger.error(f"处理URL失败: {url}, 错误: {e}")

        result['duration'] = time.time() - start_time
        self.stats['total_processed'] += 1

        if result['success']:
            self.stats['successful'] += 1
        else:
            self.stats['failed'] += 1

        return result

    def process_batch(self, urls: List[str], source: str = 'batch',
                      delay: float = 0.5) -> List[dict]:
        """
        批量处理URL

        Args:
            urls: URL列表
            source: 来源
            delay: 请求间隔（秒）

        Returns:
            处理结果列表
        """
        self.logger.info(f"开始批量处理: {len(urls)} 个URL")
        self.stats['start_time'] = time.time()

        results = []
        for i, url in enumerate(urls, 1):
            self.logger.info(f"进度: {i}/{len(urls)}")
            result = self.process_single_url(url, source)
            results.append(result)

            # 请求间隔
            if i < len(urls) and delay > 0:
                time.sleep(delay)

        # 打印统计
        self._print_stats()

        return results

    def fetch_and_process(self, use_all_sources: bool = True) -> List[dict]:
        """
        从情报源获取URL并处理

        Args:
            use_all_sources: 是否使用所有情报源

        Returns:
            处理结果列表
        """
        self.logger.info("从情报源获取URL...")
        self.stats['start_time'] = time.time()

        # 获取候选URL
        if use_all_sources:
            candidates = self.url_fetcher.fetch_all()
        else:
            # 仅使用本地文件源
            from malicious_site_detector.core import LocalFileSource
            local_source = LocalFileSource(['input/blacklist.txt'])
            candidates = local_source.fetch_sync()

        self.logger.info(f"获取到 {len(candidates)} 个候选URL")

        # 转换为URL列表
        urls = [c.url for c in candidates]
        sources = {c.url: c.source for c in candidates}
        priorities = {c.url: c.priority for c in candidates}

        # 批量处理
        results = []
        for i, url in enumerate(urls, 1):
            self.logger.info(f"进度: {i}/{len(urls)}")
            result = self.process_single_url(
                url,
                source=sources.get(url, 'unknown'),
                priority=priorities.get(url, 5)
            )
            results.append(result)

        self._print_stats()

        return results

    def _print_stats(self):
        """打印统计信息"""
        if self.stats['start_time']:
            total_time = time.time() - self.stats['start_time']
        else:
            total_time = 0

        self.logger.info("=" * 60)
        self.logger.info("处理统计:")
        self.logger.info(f"  总计处理: {self.stats['total_processed']}")
        self.logger.info(f"  成功: {self.stats['successful']}")
        self.logger.info(f"  失败: {self.stats['failed']}")
        self.logger.info(f"  总耗时: {total_time:.2f}秒")
        if self.stats['total_processed'] > 0:
            avg_time = total_time / self.stats['total_processed']
            self.logger.info(f"  平均耗时: {avg_time:.2f}秒/URL")
        self.logger.info("=" * 60)

    def cleanup(self):
        """清理资源"""
        self.logger.info("清理资源...")

        # 关闭浏览器
        try:
            self.page_renderer.close()
        except Exception as e:
            self.logger.warning(f"关闭浏览器失败: {e}")

        # 关闭数据库连接
        try:
            self.data_storage.close()
        except Exception as e:
            self.logger.warning(f"关闭数据库连接失败: {e}")

        self.logger.info("资源清理完成")


def demo_single_url():
    """演示：处理单个URL"""
    print("\n" + "=" * 60)
    print("演示1: 处理单个URL")
    print("=" * 60 + "\n")

    detector = MaliciousSiteDetector()

    try:
        # 测试URL
        test_url = "https://www.example.com"
        result = detector.process_single_url(test_url, source='demo', priority=10)
        print(f"\n结果: {result}")
    finally:
        detector.cleanup()


def demo_batch_processing():
    """演示：批量处理URL"""
    print("\n" + "=" * 60)
    print("演示2: 批量处理URL")
    print("=" * 60 + "\n")

    detector = MaliciousSiteDetector()

    try:
        # 测试URL列表
        test_urls = [
            "https://www.example.com",
            "https://httpbin.org/html",
            "https://www.google.com",
        ]

        results = detector.process_batch(test_urls, source='demo', delay=1.0)

        print(f"\n批量处理完成，共处理 {len(results)} 个URL")
        for r in results:
            print(f"  - {r['url']}: {'成功' if r['success'] else '失败'}")

    finally:
        detector.cleanup()


def demo_intel_sources():
    """演示：从情报源获取并处理URL"""
    print("\n" + "=" * 60)
    print("演示3: 从情报源获取URL并处理")
    print("=" * 60 + "\n")

    detector = MaliciousSiteDetector()

    try:
        # 创建测试用本地文件
        test_dir = Path(__file__).parent / "input"
        test_dir.mkdir(exist_ok=True)

        test_file = test_dir / "blacklist.txt"
        with open(test_file, 'w') as f:
            f.write("# 测试黑名单URL\n")
            f.write("https://www.example.com\n")
            f.write("https://httpbin.org/html\n")

        # 从本地文件源获取并处理
        results = detector.fetch_and_process(use_all_sources=False)

        print(f"\n情报源处理完成，共处理 {len(results)} 个URL")

    except Exception as e:
        print(f"演示失败: {e}")

    finally:
        detector.cleanup()


def demo_with_custom_config():
    """演示：使用自定义配置"""
    print("\n" + "=" * 60)
    print("演示4: 使用自定义配置")
    print("=" * 60 + "\n")

    # 创建自定义配置
    config = {
        'database': {
            'mysql': {
                'host': 'localhost',
                'port': 3306,
                'user': 'root',
                'password': 'password',
                'database': 'malicious_site_db'
            },
            'mongodb': {
                'host': 'localhost',
                'port': 27017,
                'database': 'malicious_site_nosql'
            }
        },
        'crawler': {
            'concurrent_requests': 8,
            'download_timeout': 20,
            'retry_times': 3
        },
        'proxy': {
            'enabled': False
        },
        'browser': {
            'driver': 'playwright',
            'headless': True
        }
    }

    import yaml
    config_path = Path(__file__).parent / "config_demo.yaml"
    with open(config_path, 'w') as f:
        yaml.dump(config, f)

    detector = MaliciousSiteDetector(str(config_path))

    try:
        test_url = "https://www.example.com"
        result = detector.process_single_url(test_url)
        print(f"\n使用自定义配置处理结果: {result}")

    finally:
        detector.cleanup()
        # 删除临时配置
        if config_path.exists():
            config_path.unlink()


def main():
    """主入口"""
    print("""
    ============================================================
    恶意网站发现系统 - 主动探测数据采集模块
    ============================================================

    1. 演示单个URL处理
    2. 演示批量处理
    3. 演示从情报源获取并处理
    4. 演示使用自定义配置
    0. 退出

    """)

    choice = input("请选择演示模式 (0-4): ").strip()

    if choice == '1':
        demo_single_url()
    elif choice == '2':
        demo_batch_processing()
    elif choice == '3':
        demo_intel_sources()
    elif choice == '4':
        demo_with_custom_config()
    else:
        print("退出程序")


if __name__ == '__main__':
    # 检查命令行参数
    if len(sys.argv) > 1:
        # 命令行模式
        url = sys.argv[1]
        detector = MaliciousSiteDetector()

        try:
            result = detector.process_single_url(url, source='cli')
            print(f"\n处理结果:\n{result}")
        finally:
            detector.cleanup()
    else:
        # 交互模式
        main()
