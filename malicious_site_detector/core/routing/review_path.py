# ============================================================
# 复核通道模块 - Review Path
# 异步耗时任务下发：DOM解析、截图比对、重定向追踪
# 目标：按需深度检查，确保高精度检测
# ============================================================

import time
import asyncio
import logging
import hashlib
from typing import Any, Dict, List, Optional, Callable, Awaitable
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime
import json

logger = logging.getLogger(__name__)


# ============================================================
# 数据结构定义
# ============================================================

class ReviewDecision(Enum):
    """复核决策"""
    CONFIRM_BLOCK = "confirm_block"    # 确认拦截
    CONFIRM_PASS = "confirm_pass"     # 确认放行
    ESCALATE = "escalate"             # 升级处理
    INCONCLUSIVE = "inconclusive"     # 无法确定


@dataclass
class ReviewTask:
    """
    复核任务
    """
    task_id: str
    url: str
    original_data: Dict[str, Any]  # 原始探测数据
    main_path_result: Dict[str, Any]  # 主判通道结果
    priority: int = 5  # 优先级 1-10
    created_at: float = field(default_factory=time.time)
    status: str = "pending"  # pending / processing / completed / failed
    assigned_worker: Optional[str] = None


@dataclass
class ReviewResult:
    """
    复核结果
    """
    task_id: str
    decision: ReviewDecision
    final_risk_level: str  # High Risk / Suspicious / Low Risk
    final_score: float
    final_confidence: float
    ssim_score: Optional[float] = None  # 截图相似度
    dom_similarity: Optional[float] = None  # DOM相似度
    redirect_chain: List[Dict] = field(default_factory=list)
    additional_evidence: Dict = field(default_factory=dict)
    review_duration_ms: float = 0.0
    errors: List[str] = field(default_factory=list)
    completed_at: Optional[str] = None


@dataclass
class ReviewPathConfig:
    """
    复核通道配置
    """
    # 并发控制
    max_concurrent_tasks: int = 10
    task_timeout: float = 30.0  # 任务超时（秒）

    # DOM 分析
    enable_dom_analysis: bool = True
    dom_similarity_threshold: float = 0.85

    # 截图比对
    enable_screenshot_compare: bool = True
    ssim_threshold: float = 0.90
    reference_screenshots_dir: str = "data/reference_screenshots"

    # 重定向追踪
    enable_redirect_tracking: bool = True
    max_redirect_hops: int = 10

    # 结果回调
    result_callback: Optional[Callable[[ReviewResult], Awaitable]] = None

    # 存储
    result_storage: str = "memory"  # memory / redis / database


# ============================================================
# 复核任务队列
# ============================================================

class ReviewTaskQueue:
    """
    复核任务队列
    基于 asyncio 的内存队列，支持优先级排序
    """

    def __init__(self, max_size: int = 10000):
        """
        初始化任务队列

        Args:
            max_size: 队列最大容量
        """
        self._queue: asyncio.PriorityQueue = asyncio.PriorityQueue(maxsize=max_size)
        self._pending_tasks: Dict[str, ReviewTask] = {}
        self._completed_tasks: Dict[str, ReviewResult] = {}
        self._lock = asyncio.Lock()

        # 统计
        self.stats = {
            'submitted': 0,
            'completed': 0,
            'failed': 0,
            'pending': 0
        }

    async def submit(self, task: ReviewTask) -> str:
        """
        提交复核任务

        Args:
            task: 复核任务

        Returns:
            任务ID
        """
        await self._queue.put((10 - task.priority, task.task_id, task))  # 优先级越小越先处理
        self._pending_tasks[task.task_id] = task
        self.stats['submitted'] += 1
        self.stats['pending'] += 1

        logger.info(f"复核任务已提交: {task.task_id}, 优先级: {task.priority}")
        return task.task_id

    async def get(self) -> Optional[ReviewTask]:
        """
        获取下一个待处理任务

        Returns:
            复核任务或None
        """
        try:
            priority, task_id, task = await asyncio.wait_for(
                self._queue.get(),
                timeout=1.0
            )
            self.stats['pending'] -= 1
            return task
        except asyncio.TimeoutError:
            return None

    async def complete(self, task_id: str, result: ReviewResult):
        """
        标记任务完成

        Args:
            task_id: 任务ID
            result: 复核结果
        """
        async with self._lock:
            self._completed_tasks[task_id] = result
            if task_id in self._pending_tasks:
                del self._pending_tasks[task_id]
            self.stats['completed'] += 1

    async def fail(self, task_id: str, error: str):
        """
        标记任务失败

        Args:
            task_id: 任务ID
            error: 错误信息
        """
        async with self._lock:
            if task_id in self._pending_tasks:
                del self._pending_tasks[task_id]
            self.stats['failed'] += 1
            self.stats['pending'] -= 1

        logger.error(f"复核任务失败: {task_id}, 错误: {error}")

    def get_result(self, task_id: str) -> Optional[ReviewResult]:
        """获取任务结果"""
        return self._completed_tasks.get(task_id)

    def get_pending_count(self) -> int:
        """获取待处理任务数"""
        return self._queue.qsize()

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息"""
        return {
            **self.stats,
            'queue_size': self._queue.qsize(),
            'pending_tasks': len(self._pending_tasks),
            'completed_tasks': len(self._completed_tasks)
        }


# ============================================================
# DOM 分析器
# ============================================================

class DOMAnalyzer:
    """
    DOM 结构分析器
    用于检测页面结构相似度
    """

    def __init__(self, similarity_threshold: float = 0.85):
        """
        初始化 DOM 分析器

        Args:
            similarity_threshold: 相似度阈值
        """
        self.similarity_threshold = similarity_threshold

    async def analyze(self, html_content: str, reference_dom: Optional[str] = None) -> Dict[str, Any]:
        """
        分析 DOM 结构

        Args:
            html_content: HTML 内容
            reference_dom: 参考 DOM 结构（用于比对）

        Returns:
            分析结果
        """
        try:
            # 解析 HTML
            from bs4 import BeautifulSoup

            soup = BeautifulSoup(html_content, 'html.parser')

            # 提取 DOM 特征
            features = self._extract_features(soup)

            # 如果有参考 DOM，计算相似度
            similarity = None
            if reference_dom:
                ref_soup = BeautifulSoup(reference_dom, 'html.parser')
                ref_features = self._extract_features(ref_soup)
                similarity = self._calculate_similarity(features, ref_features)

            return {
                'features': features,
                'tag_distribution': self._count_tags(soup),
                'form_count': len(soup.find_all('form')),
                'input_count': len(soup.find_all('input')),
                'script_count': len(soup.find_all('script')),
                'link_count': len(soup.find_all('a')),
                'img_count': len(soup.find_all('img')),
                'iframe_count': len(soup.find_all('iframe')),
                'similarity': similarity,
                'is_suspicious': similarity is not None and similarity > self.similarity_threshold
            }

        except ImportError:
            logger.warning("BeautifulSoup4 未安装，无法进行 DOM 分析")
            return {'error': 'BeautifulSoup4 not installed'}
        except Exception as e:
            logger.error(f"DOM 分析失败: {e}")
            return {'error': str(e)}

    def _extract_features(self, soup: BeautifulSoup) -> Dict[str, Any]:
        """提取 DOM 特征"""
        features = {
            'title': soup.find('title').get_text() if soup.find('title') else '',
            'meta_description': '',
            'forms': [],
            'inputs': [],
            'scripts': [],
            'domains': set()
        }

        # Meta 标签
        meta = soup.find('meta', attrs={'name': 'description'})
        if meta:
            features['meta_description'] = meta.get('content', '')

        # 表单
        for form in soup.find_all('form'):
            form_info = {
                'action': form.get('action', ''),
                'method': form.get('method', 'get').upper(),
                'input_count': len(form.find_all('input'))
            }
            features['forms'].append(form_info)

            # 提取表单目标域名
            action = form.get('action', '')
            if action:
                from urllib.parse import urlparse
                try:
                    parsed = urlparse(action)
                    if parsed.netloc:
                        features['domains'].add(parsed.netloc)
                except Exception:
                    pass

        # 输入字段
        for inp in soup.find_all('input'):
            features['inputs'].append({
                'type': inp.get('type', 'text').lower(),
                'name': inp.get('name', ''),
                'id': inp.get('id', '')
            })

        # 脚本
        for script in soup.find_all('script', src=True):
            src = script.get('src', '')
            if src:
                from urllib.parse import urlparse
                try:
                    parsed = urlparse(src)
                    if parsed.netloc:
                        features['domains'].add(parsed.netloc)
                except Exception:
                    pass

        features['domains'] = list(features['domains'])
        return features

    def _count_tags(self, soup: BeautifulSoup) -> Dict[str, int]:
        """统计标签分布"""
        counts = {}
        for tag in soup.find_all(True):
            tag_name = tag.name
            counts[tag_name] = counts.get(tag_name, 0) + 1
        return counts

    def _calculate_similarity(
        self,
        features1: Dict[str, Any],
        features2: Dict[str, Any]
    ) -> float:
        """
        计算两个 DOM 特征的相似度

        使用 Jaccard 相似度和结构比较
        """
        similarity_scores = []

        # 1. 表单结构相似度
        forms1 = features1.get('forms', [])
        forms2 = features2.get('forms', [])

        if forms1 and forms2:
            form_actions1 = {f.get('action', '') for f in forms1}
            form_actions2 = {f.get('action', '') for f in forms2}
            form_jaccard = len(form_actions1 & form_actions2) / max(len(form_actions1 | form_actions2), 1)
            similarity_scores.append(form_jaccard)

        # 2. 外部域名相似度
        domains1 = set(features1.get('domains', []))
        domains2 = set(features2.get('domains', []))

        if domains1 and domains2:
            domain_jaccard = len(domains1 & domains2) / max(len(domains1 | domains2), 1)
            similarity_scores.append(domain_jaccard)

        # 3. 标签分布相似度
        tags1 = features1.get('tag_distribution', {})
        tags2 = features2.get('tag_distribution', {})
        all_tags = set(tags1.keys()) | set(tags2.keys())

        if all_tags:
            tag_values1 = [tags1.get(t, 0) for t in all_tags]
            tag_values2 = [tags2.get(t, 0) for t in all_tags]

            # 余弦相似度
            dot_product = sum(a * b for a, b in zip(tag_values1, tag_values2))
            norm1 = sum(a * a for a in tag_values1) ** 0.5
            norm2 = sum(b * b for b in tag_values2) ** 0.5

            if norm1 > 0 and norm2 > 0:
                cosine_sim = dot_product / (norm1 * norm2)
                similarity_scores.append(cosine_sim)

        return sum(similarity_scores) / max(len(similarity_scores), 1)


# ============================================================
# 截图比对器
# ============================================================

class ScreenshotComparator:
    """
    截图比对器
    使用 SSIM 算法比较页面截图相似度
    """

    def __init__(
        self,
        reference_dir: str = "data/reference_screenshots",
        threshold: float = 0.90
    ):
        """
        初始化截图比对器

        Args:
            reference_dir: 参考截图目录
            threshold: SSIM 阈值
        """
        self.reference_dir = reference_dir
        self.threshold = threshold
        self._reference_hashes: Dict[str, str] = {}

    async def load_reference_screenshots(self):
        """加载参考截图"""
        import os
        from pathlib import Path

        ref_path = Path(self.reference_dir)
        if not ref_path.exists():
            logger.warning(f"参考截图目录不存在: {self.reference_dir}")
            return

        for file in ref_path.glob("*.png"):
            domain = file.stem
            with open(file, 'rb') as f:
                self._reference_hashes[domain] = hashlib.md5(f.read()).hexdigest()

        logger.info(f"加载了 {len(self._reference_hashes)} 个参考截图")

    async def compare(
        self,
        screenshot_path: str,
        target_domain: str
    ) -> Optional[float]:
        """
        比较截图与参考

        Args:
            screenshot_path: 目标截图路径
            target_domain: 目标域名

        Returns:
            SSIM 相似度或 None
        """
        try:
            # 简单实现：使用感知哈希（pHash）代替 SSIM
            # 完整 SSIM 需要安装 scikit-image
            import numpy as np
            try:
                from skimage.metrics import structural_similarity as ssim
                from skimage import io, color
            except ImportError:
                logger.warning("scikit-image 未安装，使用简化的哈希比对")
                return await self._simple_compare(screenshot_path, target_domain)

            # 加载截图
            img = io.imread(screenshot_path)
            if len(img.shape) == 3:
                img = color.rgb2gray(img)

            # 查找参考截图
            from urllib.parse import urlparse
            domain = urlparse(target_domain).netloc

            ref_path = Path(self.reference_dir) / f"{domain}.png"
            if not ref_path.exists():
                # 尝试查找相似的域名
                for ref_domain, _ in self._reference_hashes.items():
                    if domain.endswith(ref_domain) or ref_domain.endswith(domain):
                        ref_path = Path(self.reference_dir) / f"{ref_domain}.png"
                        break

            if not ref_path.exists():
                return None

            # 计算 SSIM
            ref_img = io.imread(str(ref_path))
            if len(ref_img.shape) == 3:
                ref_img = color.rgb2gray(ref_img)

            # 调整大小以匹配
            if ref_img.shape != img.shape:
                from skimage.transform import resize
                img = resize(img, ref_img.shape, anti_aliasing=True)

            score = ssim(img, ref_img)

            return float(score)

        except Exception as e:
            logger.error(f"截图比对失败: {e}")
            return None

    async def _simple_compare(
        self,
        screenshot_path: str,
        target_domain: str
    ) -> Optional[float]:
        """简化比对（使用哈希距离）"""
        try:
            with open(screenshot_path, 'rb') as f:
                screenshot_hash = hashlib.md5(f.read()).hexdigest()

            # 查找参考哈希
            from urllib.parse import urlparse
            domain = urlparse(target_domain).netloc

            if domain in self._reference_hashes:
                ref_hash = self._reference_hashes[domain]

                # 计算相似度（基于哈希距离）
                Hamming_distance = sum(
                    c1 != c2 for c1, c2 in zip(screenshot_hash, ref_hash)
                )
                max_distance = len(screenshot_hash) * 4  # 4 bits per hex char

                similarity = 1.0 - (Hamming_distance / max_distance)
                return float(similarity)

            return None

        except Exception as e:
            logger.error(f"简化截图比对失败: {e}")
            return None


# ============================================================
# 重定向追踪器
# ============================================================

class RedirectTracker:
    """
    重定向追踪器
    追踪完整的 URL 重定向链
    """

    def __init__(self, max_hops: int = 10):
        """
        初始化追踪器

        Args:
            max_hops: 最大追踪跳数
        """
        self.max_hops = max_hops

    async def track(self, url: str) -> Dict[str, Any]:
        """
        追踪重定向链

        Args:
            url: 起始 URL

        Returns:
            重定向追踪结果
        """
        import requests

        hops = []
        current_url = url
        visited = {url}
        hop_count = 0

        try:
            while hop_count < self.max_hops:
                try:
                    response = requests.head(
                        current_url,
                        allow_redirects=False,
                        timeout=10
                    )

                    hop_info = {
                        'url': current_url,
                        'status_code': response.status_code,
                        'redirect_to': None
                    }

                    # 检查是否重定向
                    if response.status_code in (301, 302, 303, 307, 308):
                        redirect_to = response.headers.get('Location')

                        if redirect_to:
                            # 处理相对 URL
                            from urllib.parse import urljoin
                            redirect_to = urljoin(current_url, redirect_to)

                            hop_info['redirect_to'] = redirect_to
                            hops.append(hop_info)

                            # 检查循环
                            if redirect_to in visited:
                                hop_info['loop_detected'] = True
                                break

                            visited.add(redirect_to)
                            current_url = redirect_to
                            hop_count += 1
                        else:
                            break
                    else:
                        hops.append(hop_info)
                        break

                except requests.RequestException as e:
                    hops.append({
                        'url': current_url,
                        'error': str(e)
                    })
                    break

            # 分析重定向链
            analysis = self._analyze_chain(hops)

            return {
                'url': url,
                'final_url': hops[-1]['url'] if hops else url,
                'hop_count': len(hops),
                'hops': hops,
                'analysis': analysis
            }

        except Exception as e:
            logger.error(f"重定向追踪失败: {e}")
            return {
                'url': url,
                'error': str(e),
                'hops': [],
                'analysis': {}
            }

    def _analyze_chain(self, hops: List[Dict]) -> Dict[str, Any]:
        """分析重定向链"""
        analysis = {
            'has_redirect': len(hops) > 1,
            'redirect_count': len(hops) - 1 if len(hops) > 1 else 0,
            'final_domain_changed': False,
            'to_https': False,
            'to_ip': False,
            'external_redirects': 0,
            'domains': set()
        }

        from urllib.parse import urlparse

        for hop in hops:
            url = hop.get('url', '')
            try:
                parsed = urlparse(url)
                analysis['domains'].add(parsed.netloc)

                if hop.get('redirect_to'):
                    redirect_to = hop.get('redirect_to')
                    redirect_parsed = urlparse(redirect_to)

                    # 检查是否跳转到 HTTPS
                    if redirect_parsed.scheme == 'https':
                        analysis['to_https'] = True

                    # 检查是否跳转到 IP
                    try:
                        import ipaddress
                        ipaddress.ip_address(redirect_parsed.netloc.split(':')[0])
                        analysis['to_ip'] = True
                    except ValueError:
                        pass

                    # 检查是否跨域
                    if parsed.netloc != redirect_parsed.netloc:
                        analysis['external_redirects'] += 1

            except Exception:
                pass

        analysis['domains'] = list(analysis['domains'])
        analysis['final_domain_changed'] = len(analysis['domains']) > 1

        return analysis


# ============================================================
# 复核通道处理器
# ============================================================

class ReviewPathProcessor:
    """
    复核通道处理器
    协调执行 DOM 分析、截图比对、重定向追踪等深度检查
    """

    def __init__(self, config: Optional[ReviewPathConfig] = None):
        """
        初始化复核通道

        Args:
            config: 通道配置
        """
        self.config = config or ReviewPathConfig()

        # 初始化子处理器
        self.dom_analyzer = DOMAnalyzer(
            similarity_threshold=self.config.dom_similarity_threshold
        )
        self.screenshot_comparator = ScreenshotComparator(
            reference_dir=self.config.reference_screenshots_dir,
            threshold=self.config.ssim_threshold
        )
        self.redirect_tracker = RedirectTracker(
            max_hops=self.config.max_redirect_hops
        )

        # 任务队列
        self.task_queue = ReviewTaskQueue()

    async def submit_task(
        self,
        url: str,
        original_data: Dict[str, Any],
        main_path_result: Dict[str, Any],
        priority: int = 5
    ) -> str:
        """
        提交复核任务

        Args:
            url: 目标 URL
            original_data: 原始探测数据
            main_path_result: 主判通道结果
            priority: 优先级

        Returns:
            任务ID
        """
        task = ReviewTask(
            task_id=f"review_{int(time.time() * 1000)}_{hash(url) % 10000}",
            url=url,
            original_data=original_data,
            main_path_result=main_path_result,
            priority=priority
        )

        await self.task_queue.submit(task)
        return task.task_id

    async def process_task(self, task: ReviewTask) -> ReviewResult:
        """
        处理复核任务

        Args:
            task: 复核任务

        Returns:
            复核结果
        """
        start_time = time.time()
        result = ReviewResult(
            task_id=task.task_id,
            decision=ReviewDecision.INCONCLUSIVE,
            final_risk_level="Unknown",
            final_score=task.main_path_result.get('total_score', 0),
            final_confidence=task.main_path_result.get('confidence', 0)
        )

        try:
            # 标记为处理中
            task.status = "processing"

            # 并行执行深度检查
            checks = []

            # 1. DOM 分析
            if self.config.enable_dom_analysis:
                html_content = task.original_data.get('html_content', '')
                if html_content:
                    checks.append(self._check_dom(html_content, task.url))

            # 2. 截图比对
            if self.config.enable_screenshot_compare:
                screenshot_path = task.original_data.get('screenshot_path')
                if screenshot_path:
                    checks.append(self._check_screenshot(screenshot_path, task.url))

            # 3. 重定向追踪
            if self.config.enable_redirect_tracking:
                checks.append(self._check_redirects(task.url))

            # 并行执行所有检查
            if checks:
                check_results = await asyncio.gather(*checks, return_exceptions=True)

                for check_result in check_results:
                    if isinstance(check_result, Exception):
                        result.errors.append(str(check_result))
                        continue

                    # 合并结果
                    if 'dom_similarity' in check_result:
                        result.dom_similarity = check_result['dom_similarity']
                    if 'ssim_score' in check_result:
                        result.ssim_score = check_result['ssim_score']
                    if 'redirect_chain' in check_result:
                        result.redirect_chain = check_result['redirect_chain']
                    if 'additional_evidence' in check_result:
                        result.additional_evidence.update(check_result['additional_evidence'])

            # 根据检查结果做出决策
            result.decision = self._make_decision(result, task.main_path_result)

            # 计算最终评分
            result.final_score = self._calculate_final_score(
                result,
                task.main_path_result.get('total_score', 0)
            )

            # 确定最终风险等级
            result.final_risk_level = self._determine_risk_level(result.final_score)

            result.completed_at = datetime.utcnow().isoformat()

        except Exception as e:
            result.decision = ReviewDecision.INCONCLUSIVE
            result.errors.append(str(e))
            logger.error(f"复核任务处理异常: {task.task_id}, {e}")

        finally:
            result.review_duration_ms = (time.time() - start_time) * 1000
            task.status = "completed"

            # 保存结果
            await self.task_queue.complete(task.task_id, result)

            # 调用回调
            if self.config.result_callback:
                try:
                    await self.config.result_callback(result)
                except Exception as e:
                    logger.error(f"结果回调失败: {e}")

        return result

    async def _check_dom(self, html_content: str, url: str) -> Dict[str, Any]:
        """执行 DOM 检查"""
        result = await self.dom_analyzer.analyze(html_content)
        return result

    async def _check_screenshot(self, screenshot_path: str, url: str) -> Dict[str, Any]:
        """执行截图比对"""
        score = await self.screenshot_comparator.compare(screenshot_path, url)
        return {
            'ssim_score': score,
            'additional_evidence': {
                'screenshot_match': score is not None and score > self.config.ssim_threshold
            }
        }

    async def _check_redirects(self, url: str) -> Dict[str, Any]:
        """执行重定向追踪"""
        result = await self.redirect_tracker.track(url)
        return {
            'redirect_chain': result.get('hops', []),
            'additional_evidence': {
                'redirect_analysis': result.get('analysis', {})
            }
        }

    def _make_decision(
        self,
        result: ReviewResult,
        main_path_result: Dict[str, Any]
    ) -> ReviewDecision:
        """根据复核结果做出决策"""
        evidence = result.additional_evidence.get('redirect_analysis', {})

        # 1. 如果发现可疑重定向
        if evidence.get('to_ip') or evidence.get('external_redirects', 0) > 2:
            return ReviewDecision.CONFIRM_BLOCK

        # 2. 如果截图与已知钓鱼网站高度相似
        if result.ssim_score and result.ssim_score > self.config.ssim_threshold:
            return ReviewDecision.CONFIRM_BLOCK

        # 3. 如果 DOM 结构与钓鱼模板高度相似
        if result.dom_similarity and result.dom_similarity > self.config.dom_similarity_threshold:
            return ReviewDecision.CONFIRM_BLOCK

        # 4. 维持主判通道决策
        main_decision = main_path_result.get('decision', 'review')
        if main_decision == 'block':
            return ReviewDecision.CONFIRM_BLOCK
        elif main_decision == 'pass':
            return ReviewDecision.CONFIRM_PASS

        # 5. 无法确定
        return ReviewDecision.INCONCLUSIVE

    def _calculate_final_score(
        self,
        result: ReviewResult,
        original_score: float
    ) -> float:
        """计算最终评分"""
        adjustments = []

        # 截图相似度调整
        if result.ssim_score:
            if result.ssim_score > 0.95:
                adjustments.append(30)
            elif result.ssim_score > 0.90:
                adjustments.append(20)

        # DOM 相似度调整
        if result.dom_similarity:
            if result.dom_similarity > 0.90:
                adjustments.append(25)
            elif result.dom_similarity > 0.85:
                adjustments.append(15)

        # 应用调整
        if adjustments:
            adjustment = max(adjustments)
            return min(original_score + adjustment, 100)
        else:
            return original_score

    def _determine_risk_level(self, score: float) -> str:
        """确定风险等级"""
        if score > 80:
            return "High Risk"
        elif score >= 50:
            return "Suspicious"
        else:
            return "Low Risk"


# ============================================================
# 工作器
# ============================================================

class ReviewWorker:
    """
    复核任务工作器
    从队列获取任务并处理
    """

    def __init__(
        self,
        worker_id: str,
        processor: ReviewPathProcessor,
        max_tasks: int = 100
    ):
        """
        初始化工作器

        Args:
            worker_id: 工作器 ID
            processor: 复核处理器
            max_tasks: 最大处理任务数
        """
        self.worker_id = worker_id
        self.processor = processor
        self.max_tasks = max_tasks
        self._running = False
        self._processed_count = 0

    async def start(self):
        """启动工作器"""
        self._running = True
        logger.info(f"复核工作器 {self.worker_id} 已启动")

        while self._running and self._processed_count < self.max_tasks:
            # 从队列获取任务
            task = await self.processor.task_queue.get()

            if task:
                logger.info(f"工作器 {self.worker_id} 开始处理: {task.task_id}")
                task.assigned_worker = self.worker_id

                try:
                    result = await self.processor.process_task(task)
                    self._processed_count += 1

                    logger.info(
                        f"工作器 {self.worker_id} 完成: {task.task_id}, "
                        f"决策: {result.decision.value}, 耗时: {result.review_duration_ms:.0f}ms"
                    )

                except Exception as e:
                    logger.error(f"工作器 {self.worker_id} 处理失败: {task.task_id}, {e}")
                    await self.processor.task_queue.fail(task.task_id, str(e))

            # 短暂休眠避免忙等待
            await asyncio.sleep(0.1)

        logger.info(f"复核工作器 {self.worker_id} 已停止，处理了 {self._processed_count} 个任务")

    def stop(self):
        """停止工作器"""
        self._running = False


# ============================================================
# 便捷函数
# ============================================================

async def create_review_processor(
    result_callback: Optional[Callable[[ReviewResult], Awaitable]] = None
) -> ReviewPathProcessor:
    """
    创建复核处理器

    Args:
        result_callback: 结果回调函数

    Returns:
        配置好的复核处理器
    """
    config = ReviewPathConfig(
        enable_dom_analysis=True,
        enable_screenshot_compare=True,
        enable_redirect_tracking=True,
        result_callback=result_callback
    )

    processor = ReviewPathProcessor(config)

    # 加载参考截图
    await processor.screenshot_comparator.load_reference_screenshots()

    return processor
