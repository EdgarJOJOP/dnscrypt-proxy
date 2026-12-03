#!/usr/bin/env python3
"""
SecureDNS Proxy - 安全 DNS 加密代理
====================================
功能:
  - 本地 DoH 服务（HTTPS 加密 DNS）
  - 上游 DoH/DoT/DoQ 加密 DNS 支持
  - 并行查询 + 最快响应选择
  - DNS 缓存（LRU + TTL）
  - AdGuard Home 规则过滤
  - 异步请求日志（内存缓冲 → 文件）
  - 运行时控制 API
  - 资源优化（内存/CPU 监控）

架构:
  客户端 → [本地 DoH (HTTPS)] → [并行解析管理器] → [上游 DoH/DoT/DoQ]
                              → [DNS 缓存]
                              → [域名过滤引擎]
                              → [异步日志记录]
"""

import os
import sys
import gc
import asyncio
import signal
import logging
import time
from pathlib import Path
from typing import Optional, List
import subprocess

import dns.message
import dns.rdatatype
import dns.rdataclass
import dns.rdtypes.IN.A
import dns.rdtypes.IN.AAAA
import dns.rrset
import dns.rcode
import dns.flags

# 确保项目根目录在 sys.path 中
PROJECT_ROOT = Path(__file__).parent.absolute()
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# ----- DNS 响应排序工具（放在 import 之前，供各 server 模块循环导入使用）-----

from dns_utils import (
    reorder_answer_aaaa_first,
    sort_dns_response_wire,
    make_block_response,
)

from config import Config, ConfigError
from cache import DNSCache
from logger import RequestLogger, TrimFileHandler
from filter_engine import FilterEngine
from resolver_manager import ResolverManager
from doh_server import DoHServer
from local_dot_server import LocalDoTServer
from local_doq_server import LocalDoQServer
from plain_dns_server import PlainDNSServer
from optimizer import ResourceOptimizer
from network_monitor import NetworkMonitor
from dnssec import DNSSECValidator, DNSSECQueryWrapper
from consistency_verifier import ResponseConsistencyVerifier
from anomaly_detector import AnomalyDetector
from ntp_sync import (check_system_time_vs_ntp_async,
                       DEVIATION_THRESHOLD, DRIFT_SAMPLE_INTERVAL, RLS_LAMBDA,
                       RLS_MIN_SAMPLES, MAX_JUMP, DriftEstimator, apply_drift_compensation)

# ======================== 日志配置 ========================
LOG_FORMAT = "[%(asctime)s] %(levelname)s [%(name)s] %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


def apply_dnssec_config(config, validators) -> None:
    """把 upstream.dnssec.* 同步到已在运行的 validator 实例。

    配置热加载只重建 `_data`，validator 的 enabled/mode/require_rrsig 是
    启动时快照；不显式同步的话，运行中把 dnssec.mode 改成 ad_check（或
    关掉/打开 require_rrsig）不会生效，与 config.yaml 的“支持热加载”矛盾。
    只同步这三个语义开关，不清缓存、不中断在途验证。
    """
    for v in validators:
        if v is None:
            continue
        try:
            v.enabled = bool(config.dnssec_enabled)
            v.mode = str(config.dnssec_mode)
            v.require_rrsig = bool(config.dnssec_require_rrsig)
        except Exception:
            continue


class _SanitizeLogFilter(logging.Filter):
    """日志注入防护：清洗日志格式化参数中的不可见/控制字符。

    客户端可控数据（DNS QNAME、上游响应名称等）虽已由 dnspython/struct
    规范化而不含裸控制字符，这里仍作为纵深防御统一转义 CR/LF/TAB/ESC 等，
    杜绝伪造日志行或用终端转义序列污染 proxy.log / 控制台。只处理
    record.args（格式化参数），不改动格式串本身，不影响日志模板语义。
    """

    # 0x00-0x1F 控制字符 + DEL(0x7F) → 可见的 \xNN 文本
    _CTRL = {i: "\\x%02x" % i for i in list(range(0x20)) + [0x7F]}

    @classmethod
    def _clean(cls, value):
        if isinstance(value, str):
            return value.translate(cls._CTRL)
        return value

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, dict):
            record.args = {k: self._clean(v) for k, v in args.items()}
        elif isinstance(args, tuple):
            record.args = tuple(self._clean(v) for v in args)
        return True


_SANITIZE_LOG_FILTER = _SanitizeLogFilter()


class _QuietThirdPartyFilter(logging.Filter):
    """第三方协议栈日志降噪（handler 级双保险）。

    `setup_logging` 已把 hpack/h2/h11/quic/aioquic 这些 logger 的级别提到
    WARNING，但第三方库可能在运行期把自己或子 logger 的级别重置为 DEBUG
    （实测 proxy.log 出现过 ``DEBUG [hpack.hpack] Encoding 8 with 6 bits`` /
    ``Decoded 7, consumed 1 bytes`` 这类逐字节 HPACK 日志）。一旦被重置，
    这些日志会经 root handler 直接写进 proxy.log，把文件刷满且毫无排障价值。

    这里在 handler 层再拦一道：只丢弃这些第三方 logger 的 DEBUG/INFO，
    WARNING 及以上照常记录（真正的告警仍然可见）。
    """

    # 需要静默的第三方 logger 前缀（含其子 logger，如 hpack.hpack / h2.events）
    _PREFIXES = ("hpack", "h2", "h11", "hyperframe", "quic", "aioquic",
                 "httpcore", "httpx")

    def filter(self, record: logging.LogRecord) -> bool:
        if record.levelno >= logging.WARNING:
            return True
        name = record.name or ""
        for prefix in self._PREFIXES:
            if name == prefix or name.startswith(prefix + "."):
                return False
        return True


_QUIET_THIRD_PARTY_FILTER = _QuietThirdPartyFilter()


def setup_logging(log_dir: str = "logs", max_log_size_mb: int = 100,
                  level: int = logging.INFO):
    """配置日志系统（所有文件日志均带自动裁剪功能）。

    level: root logger 与文件 handler 的级别，默认 INFO。
           历史默认是 DEBUG —— 每条 DNS 查询的迭代/缓存/上游细节都会写进
           proxy.log（实测 1.5 小时 16MB），既是磁盘 I/O 尖峰也是无谓开销。
           配置项 ``logging.level`` 会在配置加载后覆盖这里的默认值。
    """
    log_path = Path(PROJECT_ROOT) / log_dir
    log_path.mkdir(parents=True, exist_ok=True)

    # 文件日志（自动裁剪）
    file_handler = TrimFileHandler(
        log_path / "proxy.log", max_log_size_mb=max_log_size_mb,
        encoding="utf-8", mode="a",
    )
    file_handler.setLevel(level)
    file_handler.setFormatter(logging.Formatter(LOG_FORMAT, DATE_FORMAT))
    file_handler.addFilter(_SANITIZE_LOG_FILTER)
    file_handler.addFilter(_QUIET_THIRD_PARTY_FILTER)

    # 控制台日志
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(logging.Formatter(LOG_FORMAT, DATE_FORMAT))
    console_handler.addFilter(_SANITIZE_LOG_FILTER)
    console_handler.addFilter(_QUIET_THIRD_PARTY_FILTER)

    root_logger = logging.getLogger()
    root_logger.setLevel(level)
    root_logger.addHandler(file_handler)
    root_logger.addHandler(console_handler)

    # 降低第三方库的日志级别
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("aiohttp").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    # aioquic 在 QUIC 证书/握手失败时会由其内部 "quic" logger 直接打 WARNING
    #（例如 "Error: 298, reason: hostname ... doesn't match ..." —— 298 即 TLS
    # alert bad_certificate）。该记录先于异常抛出，无法在上层拦截，会随被污染
    # 的上游反复刷屏。提到 ERROR：保留致命错误，正常运行不再刷屏（上游失败
    # 由 DoQ 层单独提示一次）。
    logging.getLogger("quic").setLevel(logging.ERROR)
    logging.getLogger("aioquic").setLevel(logging.ERROR)
    logging.getLogger("scapy").setLevel(logging.ERROR)  # yi zhi scapy L2 socket guan bi jing gao
    # hpack / h2 / h11：HTTP/2 头部压缩与协议栈。hpack 在 DEBUG 下会逐字节
    # 打印 "Decoded 7, consumed 1 bytes"、"Decoded (b':scheme', b'https')"、
    # "Encoding 8 with 6 bits" 之类的 HPACK 编解码细节——本地 DoH 前端和
    # httpx 上游都用 HTTP/2，这类日志对排障没有价值，只会把 proxy.log 刷满。
    # 父 logger 与已知子 logger 都显式设置：只设父级时，若子 logger 曾被
    # 显式 setLevel(DEBUG) 就会绕过父级（子 logger 的 level 优先）。
    for _name in ("hpack", "hpack.hpack", "hpack.table",
                  "h2", "h2.connection", "h2.events",
                  "h11", "hyperframe"):
        logging.getLogger(_name).setLevel(logging.WARNING)

    return root_logger


# ======================== CPU 亲和性 ========================


def _available_cpu_ids() -> List[int]:
    """当前进程可用的逻辑 CPU 编号（升序）。

    优先 psutil（Windows / Linux 都支持，且能反映任务管理器、容器、cgroup
    对可用核的限制）；回退 Linux sched_getaffinity；最后才用 cpu_count。
    """
    try:
        import psutil
        ids = psutil.Process().cpu_affinity()
        if ids:
            return sorted(int(x) for x in ids)
    except Exception:
        pass
    try:
        if hasattr(os, "sched_getaffinity"):
            ids = os.sched_getaffinity(0)
            if ids:
                return sorted(int(x) for x in ids)
    except Exception:
        pass
    return list(range(os.cpu_count() or 1))


def _select_last_cpu_ids(cpu_ids: List[int], count: int) -> List[int]:
    """从可用 CPU 编号中取**编号最大**的 count 个（末尾优先）。

    例：0-15 共 16 核、count=4 → [12, 13, 14, 15]。
    count<=0 按 1 处理；count >= 可用数时返回全部（升序）。
    只按编号取末尾，不假设编号连续（Windows 处理器组 / Linux isolcpus
    都可能出现 0,1,2,8,9,10 这类不连续编号）。
    """
    ids = sorted({int(x) for x in cpu_ids})
    if not ids:
        return []
    n = max(1, int(count))
    if n >= len(ids):
        return ids
    return ids[-n:]


def _set_process_cpu_affinity(cpu_ids: List[int]) -> bool:
    """把当前进程绑定到指定 CPU 集合（进程内所有线程继承）。

    返回是否成功；失败只返回 False、不抛异常——亲和性是性能优化，不应
    阻止 DNS 服务启动。Windows 上优先 psutil（能正确处理处理器组），
    Linux 上 psutil 失败时回退 sched_setaffinity。
    """
    if not cpu_ids:
        return False
    last_error = None
    try:
        import psutil
        psutil.Process().cpu_affinity([int(x) for x in cpu_ids])
        return True
    except Exception as e:
        last_error = e
    if sys.platform.startswith("linux") and hasattr(os, "sched_setaffinity"):
        try:
            os.sched_setaffinity(0, {int(x) for x in cpu_ids})
            return True
        except Exception as e:
            last_error = e
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes
            mask = 0
            for cpu in cpu_ids:
                mask |= 1 << int(cpu)
            kernel32 = ctypes.windll.kernel32
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.OpenProcess.argtypes = [
                wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.SetProcessAffinityMask.argtypes = [
                wintypes.HANDLE, ctypes.c_size_t]
            # 用最小权限打开自身进程：psutil 走 PROCESS_ALL_ACCESS，在部分
            # 受限令牌/作业对象下会 AccessDenied；PROCESS_SET_INFORMATION
            # 只申请设置亲和性所需的那一个权限。
            handle = kernel32.OpenProcess(0x0200, False, os.getpid())
            if handle:
                try:
                    if kernel32.SetProcessAffinityMask(
                            handle, ctypes.c_size_t(mask)):
                        return True
                finally:
                    kernel32.CloseHandle(handle)
        except Exception as e:
            last_error = e
    logging.getLogger("dns-proxy.app").debug(
        "CPU 亲和性设置失败（目标=%s）: %s", cpu_ids, last_error)
    return False


def apply_cpu_affinity(config, *, cpu_ids=None, setter=None) -> Optional[List[int]]:
    """按 performance.cpu_core_limit 绑定到编号最末尾的 N 个 CPU 核。

    0-15 共 16 核、cpu_core_limit=4 → 绑定 {12,13,14,15}，线程池也只用
    4 个线程；这样本进程只抢编号最大的核，把前面的核留给游戏/其它软件。
    Linux 与 Windows 同语义。设置失败只告警并继续用全部核启动。

    Args:
        config: Config 对象，读取 effective_cpu_cores / cpu_core_limit。
        cpu_ids: 测试注入的可用 CPU 列表；None 时自动探测。
        setter: 测试注入的绑定函数；None 时用 _set_process_cpu_affinity。

    Returns:
        实际绑定的 CPU 列表；失败/无需绑定时 None。
    """
    log = logging.getLogger("dns-proxy.app")
    try:
        count = int(getattr(config, "effective_cpu_cores", 1) or 1)
    except (TypeError, ValueError):
        count = 1
    available = list(cpu_ids) if cpu_ids is not None else _available_cpu_ids()
    target = _select_last_cpu_ids(available, count)
    if not target:
        log.warning("CPU 亲和性: 无法确定可用 CPU，跳过绑定")
        return None
    ok = (setter or _set_process_cpu_affinity)(target)
    if not ok:
        log.warning(
            "CPU 亲和性: 绑定 %s 失败，继续使用全部可用核"
            "（Linux 检查 sched_setaffinity 权限 / Windows 安装 psutil）",
            target,
        )
        return None
    log.info(
        "CPU 亲和性: 已绑定到核 %s（共 %d 个，cpu_core_limit=%s，"
        "按编号取末尾；可用编号 %s-%s 共 %d 个）",
        target, len(target), getattr(config, "cpu_core_limit", 0),
        min(available), max(available), len(available),
    )
    return target


# Windows SetPriorityClass 的类常量（winbase.h）
_WIN_PRIORITY_CLASS = {
    "idle": 0x00000040,          # IDLE_PRIORITY_CLASS
    "below_normal": 0x00004000,  # BELOW_NORMAL_PRIORITY_CLASS
    "normal": 0x00000020,        # NORMAL_PRIORITY_CLASS
    "above_normal": 0x00008000,  # ABOVE_NORMAL_PRIORITY_CLASS
    "high": 0x00000080,          # HIGH_PRIORITY_CLASS
}

# POSIX nice 值（越大越不优先；nice 19 = 最低，负数需要 root）
_POSIX_NICE = {
    "idle": 19,
    "below_normal": 10,
    "normal": 0,
    "above_normal": -5,
    "high": -10,
}


def apply_process_priority(config, *, setter=None) -> Optional[str]:
    """按 performance.priority 调整本进程优先级。

    必须在创建线程池/开始服务之前调用：Windows 的优先级类对整个进程生效，
    之后新建的线程（包括 asyncio 与线程池）都会继承。

    Args:
        config: Config 对象，读取 process_priority。
        setter: 测试注入的 setter(level)；None 时走平台实现。

    Returns:
        实际设置的级别名；performance.priority=none 或设置失败时返回 None。
    """
    log = logging.getLogger("dns-proxy.app")
    try:
        level = str(getattr(config, "process_priority", "below_normal") or "below_normal")
    except Exception:
        level = "below_normal"

    if level == "none":
        log.info("进程优先级: 保持启动时的优先级（performance.priority=none）")
        return None

    if setter is not None:
        setter(level)
        return level

    if sys.platform == "win32":
        cls = _WIN_PRIORITY_CLASS.get(level)
        if cls is None:
            log.warning("未知的进程优先级 %r（可选 idle/below_normal/normal/"
                        "above_normal/high/none），改用 below_normal", level)
            level, cls = "below_normal", _WIN_PRIORITY_CLASS["below_normal"]
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            kernel32.SetPriorityClass.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            kernel32.SetPriorityClass.restype = ctypes.c_int
            handle = kernel32.GetCurrentProcess()
            if kernel32.SetPriorityClass(handle, cls):
                log.info("进程优先级: 已设为 %s（SetPriorityClass=0x%X）", level, cls)
                return level
            log.warning("进程优先级: SetPriorityClass(%s) 失败，错误码 %d",
                        level, ctypes.get_last_error())
            return None
        except Exception as e:
            log.warning("进程优先级: 设置失败（%s），保持默认", e)
            return None

    # Linux / macOS
    try:
        target = _POSIX_NICE.get(level, 10)
        current = os.nice(0)
        delta = target - current
        if delta:
            os.nice(delta)
        log.info("进程优先级: 已设为 %s（nice %d → %d）",
                 level, current, os.nice(0))
        return level
    except Exception as e:
        log.warning("进程优先级: 设置失败（%s），保持默认", e)
        return None


# ======================== 子进程窗口抑制 ========================


def _install_no_window_subprocess_patch() -> bool:
    """Windows: 让本进程创建的所有子进程都不弹控制台窗口。

    主进程如果没有控制台（pythonw / PyInstaller --noconsole / 计划任务隐藏
    启动），CreateProcess 会给每个控制台子进程（netsh / ipconfig / arp / ping
    …）新建一个控制台窗口并抢前台，全屏游戏会被踢出独占模式。

    这里统一包一层 ``asyncio.create_subprocess_exec``，默认带上
    ``CREATE_NO_WINDOW``；调用方自己显式传了 ``creationflags`` 的不会被覆盖
    （例如 ntp_sync.py 已经自己加了）。

    Returns:
        True 表示补丁已生效（或本来就生效）。
    """
    if sys.platform != "win32":
        return False
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if not flags:
        return False

    original = asyncio.create_subprocess_exec
    if getattr(original, "_dns_no_window", False):
        return True

    def wrapper(*args, **kwargs):
        kwargs.setdefault("creationflags", flags)
        return original(*args, **kwargs)

    wrapper._dns_no_window = True
    asyncio.create_subprocess_exec = wrapper
    return True


# ======================== 主应用 ========================


class DNSProxyApp:
    """DNS 代理应用"""

    def __init__(self, config_path: Optional[str] = None):
        self.config = Config(config_path)
        self.cache: Optional[DNSCache] = None
        self.request_logger: Optional[RequestLogger] = None
        self.filter_engine: Optional[FilterEngine] = None
        self.resolver_manager: Optional[ResolverManager] = None
        self.resource_optimizer: Optional[ResourceOptimizer] = None
        self.doh_server: Optional[DoHServer] = None
        self.local_dot_server: Optional[LocalDoTServer] = None
        self.local_doq_server: Optional[LocalDoQServer] = None
        self.plain_dns_server: Optional[PlainDNSServer] = None
        # DNSSEC
        self._dnssec_validator: Optional[DNSSECValidator] = None
        self._dnssec_wrapper: Optional[DNSSECQueryWrapper] = None
        # DNS 响应验证
        self._consistency_verifier: Optional[ResponseConsistencyVerifier] = None
        self._anomaly_detector: Optional[AnomalyDetector] = None

        self._config_reload_task: Optional[asyncio.Task] = None
        self._cache_cleanup_task: Optional[asyncio.Task] = None
        self._cache_prefetch_task: Optional[asyncio.Task] = None  # 缓存主动预刷新
        self._filter_reload_task: Optional[asyncio.Task] = None  # 跟踪后台过滤规则重载
        self._filter_reload_gen = 0  # 递增 generation，防止过期重载覆盖
        self._ntp_freeze_event: asyncio.Event = asyncio.Event()  # NTP 冻结事件，set=暂停
        self._ntp_calibrate_task: Optional[asyncio.Task] = None  # NTP 定时校准
        self._ntp_init_task: Optional[asyncio.Task] = None  # 启动时的异步 NTP 校时任务
        self._bootstrap_init_task: Optional[asyncio.Task] = None  # 启动时的异步 bootstrap DNS 任务
        self._running = False
        self.network_monitor: Optional[NetworkMonitor] = None  # 网络连通性监控

    async def initialize(self):
        """初始化所有组件"""
        logger = logging.getLogger("dns-proxy.app")
        logger.info("=" * 60)
        logger.info("SecureDNS Proxy 正在初始化...")
        logger.info("=" * 60)

        # 设置自定义事件循环异常处理器，抑制 aioquic 内部 Future 异常日志
        loop = asyncio.get_running_loop()
        original_exc_handler = loop.get_exception_handler()

        def _exc_handler(loop, context):
            exc = context.get("exception")
            msg = context.get("message", "")
            if isinstance(exc, ConnectionError) and "Future exception" in msg:
                return  # 忽略 aioquic 内部 Future 的 ConnectionError
            if isinstance(exc, ConnectionResetError) and "_ProactorBasePipeTransport" in msg:
                return  # 忽略 Windows asyncio proactor 连接重置错误
            if isinstance(exc, OSError) and ("Accept failed" in msg or "accept" in str(context.get("socket", "")).lower()):
                return  # 忽略 Windows accept 客户端提前断开错误
            if original_exc_handler:
                original_exc_handler(loop, context)
            else:
                loop.default_exception_handler(context)

        loop.set_exception_handler(_exc_handler)

        # 0. 阻塞任务线程池（必须在任何阻塞调用之前配置）
        #    线程数 = 可用核数（performance.cpu_core_limit，0 = 总核数-1）；
        #    进程亲和性已在 main_async 里按「编号最末尾的 N 核」绑定，
        #    这里线程数与之保持一致，不再 ×2 超额占用。
        from task_pool import configure_shared_pool, get_shared_pool
        _cores = self.config.effective_cpu_cores
        configure_shared_pool(_cores)
        _pool, _gate = get_shared_pool()
        logger.info(
            "阻塞任务线程池: 共享 %d 线程（CPU 预算 %d 核；DNS>NDP>ARP 按优先级）"
            " + NTP 专属 2 + 日志专属 1",
            _gate._limit, _cores,
        )

        # 1. 缓存
        logger.info("[1/11] 初始化 DNS 缓存...")
        self.cache = DNSCache(
            max_size=self.config.cache_max_size,
            default_ttl=self.config.cache_default_ttl,
            min_ttl=self.config.cache_min_ttl,
            max_ttl=self.config.cache_max_ttl,
            negative_ttl=self.config.cache_negative_ttl,
            cleanup_interval=self.config.cache_cleanup_interval,
            prefetch_enabled=self.config.cache_prefetch_enabled,
            prefetch_advance_ratio=self.config.cache_prefetch_advance_ratio,
            # 非标准扩展（违反 RFC 2181 §5.1）：只对极短 TTL 抬升到 min_ttl，
            # 0 = 关闭并回到纯 RFC 行为。详见 DNSCache._calculate_ttl。
            ttl_floor_threshold=self.config.cache_ttl_floor_threshold,
        )

        # 2. DNSSEC 验证器
        logger.info("[2/11] 初始化 DNSSEC 验证器...")
        self._dnssec_validator = DNSSECValidator(
            enabled=self.config.dnssec_enabled,
            mode=self.config.dnssec_mode,
            require_rrsig=self.config.dnssec_require_rrsig,
        )
        self._dnssec_wrapper = DNSSECQueryWrapper(
            self._dnssec_validator, enabled=self.config.dnssec_enabled
        )
        logger.info("  DNSSEC: %s, mode=%s",
                     "启用" if self.config.dnssec_enabled else "禁用",
                     self.config.dnssec_mode)

        # 2.5. NTP 校时（异步，不阻塞事件循环）
        logger.info("[2.5/11] 校验系统时间（NTP）...")
        self._ntp_init_task = asyncio.create_task(self._ntp_initialize_async())

        # 3. 过滤器
        logger.info("[3/11] 初始化域名过滤引擎...")
        self.filter_engine = FilterEngine(
            cache_ttl_blocked=self.config.cache_default_ttl,
            cache_ttl_allowed=self.config.cache_negative_ttl,
            cache_maxsize=self.config.cache_max_size,
        )
        # 加载自定义 hosts 映射
        self.filter_engine.load_custom_hosts(self.config.hosts_config)
        if self.config.filter_enabled:
            rule_files = self.config.filter_rules_files
            full_paths = [str(PROJECT_ROOT / f) for f in rule_files]
            rule_urls = self.config.filter_rules_urls
            # 先加载本地规则（与远程 URL 同一套字节直通解析：按 2MB 分块、
            # 让出事件循环，不再整份 read_text + parse_to_text 二次复制）
            for fp in full_paths:
                await self.filter_engine.load_rules_from_file_async(fp)
            # 保存规则路径，待加密上游就绪后再下载（步骤 5c）
            self._filter_full_paths = full_paths
            self._filter_rule_urls = rule_urls
        else:
            # 即使过滤规则关闭，也需要标记远程加载已完成（避免阻塞后续逻辑）
            self._filter_full_paths = []
            self._filter_rule_urls = []
            logger.info("  过滤规则已禁用")

        # 3b. 提前创建 ResolverManager 并启动 bootstrap DNS 解析（与 NTP、过滤规则并行）
        #     先不传 consistency_verifier/anomaly_detector（步骤 4.5 创建后再设）
        #     迭代解析器（根→TLD→权威）作为独立上游注入 ResolverManager，
        #     与 DoH/DoT/DoQ 一起参与并行优选，供全部本地加密 DNS 服务使用
        self.iterative_resolver = None
        if self.config.plain_dns_iterative_enabled:
            from plain_dns_server import IterativeResolver
            self.iterative_resolver = IterativeResolver(self.config)
            logger.info("  迭代解析器已创建（根→TLD→权威 + DNSSEC 严格验证，作为上游参与优选）")
            # 主根/镜像根鉴别：随机不存在 TLD 的 NXDOMAIN + NSEC 必须能被
            # 根 DNSKEY 验签并覆盖该名字。只有通过者用于链验证。
            try:
                await self.iterative_resolver.probe_root_authenticity()
                # 启动时同时筛掉“不能提供 NSEC3/RRSIG/DS 证明”的 bootstrap，
                # 避免运行期每次缺证明都把全部递归上游重试一遍。
                await self.iterative_resolver.probe_bootstrap_capabilities()
            except Exception as e:
                logger.debug("根/bootstrap 能力探测失败（不影响启动）: %s", e)
            if not self.config.upstream_enabled:
                logger.info("  加密上游总开关 upstream.enabled=false → 不创建 DoH/DoT/DoQ，"
                            "全部查询只走迭代解析上游（DNSSEC 验证链仍按 upstream.dnssec 完整生效）")
        elif not self.config.upstream_enabled:
            logger.warning("  upstream.enabled=false 且 iterative.enabled=false："
                           "没有任何可用上游，所有查询将返回 SERVFAIL")
        self.resolver_manager = ResolverManager(
            self.config, dnssec_wrapper=self._dnssec_wrapper,
            consistency_verifier=None, anomaly_detector=None,
            iterative_resolver=self.iterative_resolver,
        )
        self._bootstrap_init_task = asyncio.create_task(
            self.resolver_manager._init_bootstrap()
        )

        # 将 resolver_manager 注入 FilterEngine（过滤规则下载使用加密 DNS 解析域名）
        self.filter_engine._resolver_manager = self.resolver_manager

        # 4. 日志记录器
        logger.info("[4/11] 初始化异步日志记录器...")
        self.request_logger = RequestLogger(
            log_dir=str(self.config.logging_dir),
            log_file=self.config.logging_file,
            buffer_size=self.config.logging_buffer_size,
            flush_interval=self.config.logging_flush_interval,
            enabled=self.config.logging_enabled,
            detailed=self.config.logging_detailed,
            max_log_size_mb=self.config.logging_max_log_size_mb,
        )
        await self.request_logger.start()
        # 4.5. DNS 响应验证器（多上游一致性 + 统计异常检测）
        logger.info("[4.5/11] 初始化 DNS 响应验证器...")
        if self.config.response_consistency_enabled:
            self._consistency_verifier = ResponseConsistencyVerifier(
                enabled=self.config.response_consistency_enabled,
                min_responses=self.config.response_consistency_min_responses,
                consistency_window_ms=self.config.response_consistency_window_ms,
                max_background_servers=self.config.response_verification_max_background_servers,
            )
            logger.info("  多上游一致性验证: 启用 (min_responses=%d, window=%dms, max_bg=%d)",
                         self.config.response_consistency_min_responses,
                         self.config.response_consistency_window_ms,
                         self.config.response_verification_max_background_servers)
        else:
            logger.info("  多上游一致性验证: 禁用")
        if self.config.anomaly_detection_enabled:
            self._anomaly_detector = AnomalyDetector(
                enabled=self.config.anomaly_detection_enabled,
                learning_samples=self.config.anomaly_detection_learning_samples,
                z_score_threshold=self.config.anomaly_detection_z_score_threshold,
                # 「准恒定基线」判据阈值由配置的 TTL 粒度实时推导
                # （cache.min_ttl / cache.default_ttl），不写死常量
                ttl_min_ref=self.config.cache_min_ttl,
                ttl_default_ref=self.config.cache_default_ttl,
            )
            logger.info("  统计异常检测: 启用 (learning_samples=%d, z_score_threshold=%.1f)",
                         self.config.anomaly_detection_learning_samples,
                         self.config.anomaly_detection_z_score_threshold)
        else:
            logger.info("  统计异常检测: 禁用")

        # 将步骤 4.5 创建的验证器注入 ResolverManager
        self.resolver_manager._consistency_verifier = self._consistency_verifier
        self.resolver_manager._anomaly_detector = self._anomaly_detector

        # 5. 等待并行任务完成：NTP 校时 + bootstrap DNS 解析
        logger.info("[5/11] 等待并行初始化任务完成...")
        parallel_tasks = []
        if self._ntp_init_task is not None:
            parallel_tasks.append(self._ntp_init_task)
        if self._bootstrap_init_task is not None:
            parallel_tasks.append(self._bootstrap_init_task)

        if parallel_tasks:
            results = await asyncio.gather(*parallel_tasks, return_exceptions=True)
            # 记录每个任务的结果（仅异常时警告）
            task_map = {
                id(self._ntp_init_task): "NTP 校时",
                id(self._bootstrap_init_task): "bootstrap DNS",
            }
            for task, result in zip(
                [self._ntp_init_task, self._bootstrap_init_task],
                results
            ):
                if task is None:
                    continue
                if isinstance(result, Exception):
                    logger.warning("  并行任务 [%s] 异常: %s",
                                   task_map.get(id(task), "未知"), result)

        self._ntp_init_task = None
        self._bootstrap_init_task = None

        # 5b. 完成 ResolverManager 剩余初始化（依赖 bootstrap 解析结果）
        #     此时加密上游 DNS（DoH/DoT/DoQ）就绪
        await self.resolver_manager._init_remaining()

        # 5b2. 注入 DNSSEC 链验证回调（使用已就绪的上游解析器查询 DNSKEY）
        if self._dnssec_validator is not None and hasattr(self._dnssec_validator, 'set_dns_query_callback'):
            self._dnssec_validator.set_dns_query_callback(
                self.resolver_manager.resolve_dnskey
            )
            logger.debug("  DNSSEC 链验证回调已注入")

        # 5c. 启动过滤规则下载（使用加密 DNS 解析规则 URL 域名）
        if hasattr(self, '_filter_rule_urls') and self._filter_rule_urls:
            logger.info("[5c/11] 后台加载过滤规则（通过加密 DNS 解析域名）...")
            self._filter_reload_task = asyncio.create_task(
                self._filter_reload_safe(self._filter_full_paths, self._filter_rule_urls)
            )
            try:
                await self._filter_reload_task
            except Exception as e:
                logger.debug("等待过滤规则加载异常: %s", e)
            self._filter_reload_task = None

        # 6. 资源优化器
        logger.info("[6/11] 初始化资源优化器...")
        self.resource_optimizer = ResourceOptimizer(
            self.config, self.cache, self.resolver_manager, self.request_logger,
            filter_engine=self.filter_engine
        )
        await self.resource_optimizer.start()

        # 7. 网络连通性监控
        logger.info("[7/11] 初始化网络连通性监控器...")
        self.network_monitor = NetworkMonitor(self.config, self.resolver_manager,
                                                 filter_engine=self.filter_engine)
        # 连接 ResolverManager → NetworkMonitor 回调（全部上游失败时深度诊断）
        self.resolver_manager._on_all_upstreams_failed = self.network_monitor.on_all_upstreams_failed
        # 连接 NetworkMonitor → App 回调（断网时停止本地服务，恢复时重启）
        self.network_monitor._on_network_down = self.stop_local_servers
        self.network_monitor._on_network_up = self.start_local_servers
        await self.network_monitor.start()

        # 8. 本地 DoH 服务器（带 IPv6 + DNSSEC）
        logger.info("[8/11] 初始化本地 DoH 服务器...")
        self.doh_server = DoHServer(
            self.config,
            self.resolver_manager,
            self.cache,
            self.filter_engine,
            self.request_logger,
            dnssec_wrapper=self._dnssec_wrapper,
        )
        if self.config.doh_enabled:
            logger.info("  本地 DoH 服务器已启用（https://%s:%s%s）",
                        self.config.doh_host, self.config.doh_port, self.config.doh_path)
        else:
            logger.info("  本地 DoH 服务器已禁用（可在配置中启用）")

        # 9. 本地 DoT 服务器
        logger.info("[9/11] 初始化本地 DoT 服务器...")
        self.local_dot_server = LocalDoTServer(
            self.config,
            self.resolver_manager,
            self.cache,
            self.filter_engine,
            self.request_logger,
            dnssec_wrapper=self._dnssec_wrapper,
        )
        if self.config.local_dot_enabled:
            logger.info("  本地 DoT 服务器已启用（tls://%s:%d）",
                        self.config.local_dot_host, self.config.local_dot_port)
        else:
            logger.info("  本地 DoT 服务器已禁用（可在配置中启用）")

        # 10. 本地 DoQ 服务器
        logger.info("[10/11] 初始化本地 DoQ 服务器...")
        self.local_doq_server = LocalDoQServer(
            self.config,
            self.resolver_manager,
            self.cache,
            self.filter_engine,
            self.request_logger,
            dnssec_wrapper=self._dnssec_wrapper,
        )
        if self.config.local_doq_enabled:
            logger.info("  本地 DoQ 服务器已启用（quic://%s:%d）",
                        self.config.local_doq_host, self.config.local_doq_port)
        else:
            logger.info("  本地 DoQ 服务器已禁用（可在配置中启用）")

        # 11. 普通 DNS 服务器（UDP 53，默认关闭）
        logger.info("[11/11] 初始化普通 DNS 服务器...")
        self.plain_dns_server = PlainDNSServer(
            self.config,
            self.resolver_manager,
            self.cache,
            self.filter_engine,
            self.request_logger,
            dnssec_wrapper=self._dnssec_wrapper,
            iterative_resolver=self.iterative_resolver,
        )
        if self.config.plain_dns_enabled:
            logger.info("  普通 DNS 服务器已启用（UDP 53）")
        else:
            logger.info("  普通 DNS 服务器已禁用（可在配置中启用）")

        # 注册配置热加载回调
        self.config.on_reload(self._on_config_reload)

        # 启动共享 PerIPRateLimiter（单例，所有服务器共用）
        from rate_limiter import get_per_ip_limiter
        limiter = get_per_ip_limiter()
        limiter.start()

        # ========== 内存优化：启动后立即 GC ==========
        # 1. 手动 GC 回收导入模块和初始化过程中产生的临时对象
        gc.collect()
        # 2. freeze() 告知 GC 启动后所有存活对象都是永久性的，
        #    不再扫描它们，显著降低后续 GC 的 CPU 和内存开销
        gc.freeze()
        logger.info("  内存优化: gc.freeze() 已执行, 当前内存 %.0f MB",
                     self._get_memory_mb())

        logger.debug("初始化阶段完成，开始启动本地服务...")

        # 迭代解析预热（后台任务，不阻塞启动）：预取根 DNSKEY 与常用 TLD 的
        # DS/DNSKEY。首次解析任何域名都要现查这几项，其中 TLD 权威多在境外
        # （RTT 200-300ms）；预热后用户第一次访问时这些已在缓存里。
        if self.iterative_resolver is not None:
            asyncio.create_task(self.iterative_resolver.warmup())

    async def _ntp_initialize_async(self):
        """异步 NTP 校时（启动时使用，不阻塞事件循环）"""
        logger = logging.getLogger("dns-proxy.app")
        try:
            ntp_ok, ntp_offset = await check_system_time_vs_ntp_async(min_delay=True)
            if ntp_ok:
                logger.info("  NTP 校时完成，偏差=%.2f 秒", ntp_offset)
            else:
                logger.warning("  NTP 校时失败，将使用当前系统时间")
        except Exception as e:
            logger.error("  NTP 校时异常: %s", e)

    async def _filter_reload_safe(self, files: List[str], urls: List[str]):
        """
        安全地原子重载全部过滤规则（本地+远程）。
        - 先清空旧规则再加载新规则，不会重复叠加
        - 适用于启动后台加载和热加载
        - 使用 generation 计数器防止过期加载覆盖
        - 加载完毕后自动扫描 DNS 缓存，覆写已缓存拦截域名的 IP
        """
        gen = self._filter_reload_gen + 1
        self._filter_reload_gen = gen
        logger = logging.getLogger("dns-proxy.app")
        logger.info("后台加载过滤规则 #%d (本地:%d 远程:%d)...",
                     gen, len(files), len(urls))
        try:
            await self.filter_engine.async_reload(files, urls=urls if urls else None)
            # generation 不匹配说明有更新的重载任务已开始，丢弃本次结果
            if self._filter_reload_gen != gen:
                logger.info("过滤规则 #%d 已过期（新重载 #%d 已开始），丢弃", gen, self._filter_reload_gen)
                return
            logger.info("过滤规则加载完成 #%d，共 %d 条规则",
                         gen, self.filter_engine.stats["total_rules"])
            logger.info("  拦截索引域名: %d, 白名单域名: %d",
                         self.filter_engine.stats["block_index_domains"],
                         self.filter_engine.stats["allow_index_domains"])
            # 规则已完整替换：先清掉匹配结果缓存，再做 DNS 缓存对账。
            # 否则更新前缓存的“allow”结果会让 _sweep_cache_after_filter_load
            # 仍把新规则命中的域名判为放行（实测 mcdn.bilivideo.cn 规则
            # 已在列表里，但缓存里旧的 allow 结果导致继续返回 IP）。
            self.filter_engine.clear_filter_cache()
            # 规则加载完毕后扫描 DNS 缓存，覆写已缓存拦截域名的 IP
            await self._sweep_cache_after_filter_load()

        except asyncio.CancelledError:
            logger.info("过滤规则加载 #%d 被取消", gen)
            self.filter_engine._filter_cache.clear()
            raise
        except Exception as e:
            logger.error("过滤规则加载 #%d 失败: %s", gen, e)

    async def _sweep_cache_after_filter_load(self):
        """
        过滤规则加载完毕后，**双向**对账 DNS 缓存。

        1. 正向（规则收紧）：缓存里是真实应答、但当前规则已拦截 →
           覆写为拦截占位（A→0.0.0.0 / AAAA→:: / 其它类型→NXDOMAIN）。
        2. 反向（规则放宽）：缓存里仍是拦截占位、但当前规则已放行
           （删除规则 / 新增 @@ 例外 / hosts 白名单）→ 删除该条目，
           让下一次查询重新走上游。旧实现只做正向覆写，规则一放宽，
           客户端会被旧拦截缓存挡到 TTL 到期（最长 max_ttl，默认 3600s），
           表现为"规则已经删了/加白名单了，域名还是 0.0.0.0"。

        使用 asyncio.gather + Semaphore 并行处理，避免阻塞事件循环。
        """
        if not self.cache or not self.config.cache_enabled:
            return

        logger = logging.getLogger("dns-proxy.app")
        # 过滤被运行期关闭：旧的拦截占位必须全部删除，否则即使规则已停用，
        # 客户端仍会继续拿到 NXDOMAIN 直到缓存 TTL 到期（最长 max_ttl）。
        if not self.config.filter_enabled:
            cache_keys = await self.cache.get_all_keys()
            removed = 0
            for key in cache_keys:
                if await self.cache.is_blocked_entry(key):
                    if await self.cache.discard(key):
                        removed += 1
            if removed:
                logger.info("过滤已禁用：清理旧拦截缓存 %d 条", removed)
            return

        # 规则已变更：先丢弃过滤结果缓存，确保下面逐条对账使用的是新规则；
        # 否则更新前的 allow 结果会让新规则命中的域名继续被判定为放行。
        if self.filter_engine is not None:
            self.filter_engine.clear_filter_cache()
        cache_keys = await self.cache.get_all_keys()
        if not cache_keys:
            return

        logger.info("开始并行扫描 DNS 缓存 (%d 条)...", len(cache_keys))

        sem = asyncio.Semaphore(200)  # 最多 200 个并发任务

        async def _sweep_one(cache_key) -> int:
            """处理单条缓存条目：0=未动，1=覆写为拦截，2=清理旧拦截条目"""
            async with sem:
                # 缓存键为 (name, rdtype, rdclass, DO, CD)[, source]，取前 3 项
                qname, qtype, qclass = cache_key[:3]
                domain = str(qname).rstrip(".")
                blocked, _ = self.filter_engine.check_domain(domain)
                cached_response = await self.cache.peek(cache_key)
                if cached_response is None:
                    return 0
                if not blocked:
                    # 反向对账：当前已放行，但缓存仍是拦截占位 → 删掉重查。
                    # 判定用写入时的 blocked 标记（拦截统一返回 NXDOMAIN 后，
                    # 应答里不再有 0.0.0.0/:: 占位可识别；cache 无磁盘持久化，
                    # 重启即空，不存在"升级前旧条目"需要兜底）。
                    is_placeholder = await self.cache.is_blocked_entry(cache_key)
                    if not is_placeholder:
                        return 0
                    removed = await self.cache.discard(cache_key)
                    return 2 if removed else 0
                # 命中拦截规则：缓存里若是规则更新前的**正向应答**，必须立即
                # 覆写成拦截应答，否则客户端会继续拿到真实 IP 直到 TTL 到期
                #（最长 max_ttl=3600 秒；min_ttl 只兜底无 TTL 的场景，不再抬升）。
                # 覆写目标键与前端拦截分支一致：(name, type, class)（不含 DO/CD），
                # 同时删掉旧的含 DO 条目，避免两套键并存。
                already_blocked = await self.cache.is_blocked_entry(cache_key)
                if already_blocked:
                    return 0
                q_msg = dns.message.make_query(qname, qtype, qclass)
                # 与四个前端共用同一构造函数，保证清扫写回的拦截应答
                # 与线上实时拦截的报文完全一致（NXDOMAIN + SOA）。
                new_resp = make_block_response(q_msg, self.config)
                await self.cache.discard(cache_key)
                await self.cache.set(
                    (qname, qtype, qclass), new_resp,
                    is_negative=True, blocked=True,
                )
                return 1

        results = await asyncio.gather(
            *[_sweep_one(k) for k in cache_keys], return_exceptions=True)
        # 单条缓存损坏/被并发删除不应让整轮清扫中断（旧实现会丢掉异常后的
        # 所有条目，规则放宽后仍残留旧拦截）。
        errors = [r for r in results if isinstance(r, BaseException)]
        if errors:
            logger.warning("缓存扫描有 %d 条失败（其余继续）: %s",
                           len(errors), errors[0])
        purged = sum(1 for r in results if r == 2)
        logger.info("缓存并行扫描完成: %d 条, 清理旧拦截 %d 条",
                    len(cache_keys), purged)

    @staticmethod
    def _get_memory_mb() -> float:
        """获取当前进程内存占用（MB）"""
        try:
            import psutil
            proc = psutil.Process()
            return proc.memory_info().rss / (1024 * 1024)
        except Exception:
            return 0.0

    async def _on_config_reload(self, new_config: dict, changed_sections: set = None):
        """
        配置热加载回调 — 只当 DNS 缓存配置或域名过滤规则（AdGuard Home 语法）
        变更时才重新加载拦截规则和替换缓存中匹配的拦截域名。
        其他配置段（upstream/performance/logging/network_monitor等）变更不会触发任何过滤相关操作。

        Args:
            new_config: 新的完整配置字典
            changed_sections: 发生变更的配置段名称集合
        """
        logger = logging.getLogger("dns-proxy.app")
        if changed_sections is None:
            changed_sections = set()

        # upstream.dnssec.* 运行期同步（其余 upstream 配置如服务器列表
        # 仍需重启，但安全开关不应悄悄失效）。
        if "upstream" in changed_sections or "iterative" in changed_sections:
            apply_dnssec_config(self.config, (
                self._dnssec_validator,
                getattr(self.iterative_resolver, "_dnssec", None),
            ))
            logger.info("DNSSEC 运行期配置已同步: enabled=%s mode=%s require_rrsig=%s",
                        self.config.dnssec_enabled, self.config.dnssec_mode,
                        self.config.dnssec_require_rrsig)

        if not self.filter_engine:
            return

        # ===== 检测是否涉及过滤相关的配置段 =====
        filter_cache_changed = "cache" in changed_sections or "filter" in changed_sections or "hosts" in changed_sections

        # 0. 始终重新加载自定义 hosts 映射（但只在 hosts 段变化时）
        #    注意：hosts 段被整体删除时 new_config 里没有该 key，也必须用
        #    空配置重建（清空旧映射），否则旧白名单会永久绕过过滤。
        if "hosts" in changed_sections:
            self.filter_engine.load_custom_hosts(
                new_config.get("hosts", {}) or {})
            logger.info("自定义 hosts 映射已重新加载")
            # 清除 DNS 响应缓存，防止旧 0.0.0.0 拦截结果残留
            if self.cache:
                await self.cache.clear()

        # 如果完全不涉及 filter/cache/hosts 的变化，直接跳过所有过滤相关操作
        if not filter_cache_changed:
            logger.debug("配置变更段 %s 与过滤/缓存无关，跳过过滤规则重载", changed_sections)
            return

        # 只有 cache/filter/hosts 段变更时才清除过滤结果缓存
        self.filter_engine.clear_filter_cache()
        logger.debug("过滤结果缓存已清除（由 %s 变更触发）", ",".join(sorted(changed_sections & {"cache", "filter", "hosts"})))

        if not self.config.filter_enabled:
            logger.info("过滤规则已禁用，跳过规则重载")
            # 过滤关闭后必须清掉旧拦截占位，否则域名仍会被缓存里的 NXDOMAIN
            # 挡到 TTL 到期（_sweep 内部会识别 filter_enabled=False 并只清拦截项）。
            try:
                await self._sweep_cache_after_filter_load()
            except Exception as e:
                logger.debug("过滤禁用后的缓存清理失败: %s", e)
            return

        # ===== 检测 filter 段是否有实质性的规则变更 =====
        if "filter" not in changed_sections:
            logger.debug("域名过滤规则配置未变更，跳过规则重载")
            return

        # 判断 rules_files 或 rules_urls 是否真正变更
        new_urls = new_config.get("filter", {}).get("rules_urls", [])
        if not isinstance(new_urls, list):
            new_urls = []

        # 比较新旧 URL 列表（转为规范化集合比较）
        old_urls = set(self.filter_engine._loaded_urls)
        new_urls_set = set(new_urls)

        # 比较 rules_files
        new_files = new_config.get("filter", {}).get("rules_files", [])
        if not isinstance(new_files, list):
            new_files = []
        old_files = set(self.filter_engine._loaded_files)
        new_files_full = {str(PROJECT_ROOT / f) for f in new_files}

        # 如果 rules_files 和 rules_urls 都没变，跳过重载
        if old_files == new_files_full and old_urls == new_urls_set:
            logger.debug("过滤规则文件/URL 均未变更，跳过规则重载")
            return

        logger.info("过滤规则配置已变更（文件: %s, URL: %s），开始重载...",
                     "变更" if old_files != new_files_full else "未变",
                     "变更" if old_urls != new_urls_set else "未变")

        full_paths = list(new_files_full) if new_files_full else [str(PROJECT_ROOT / f) for f in self.config.filter_rules_files]
        # 取消旧的过滤规则重载任务，防止泄漏
        if self._filter_reload_task is not None and not self._filter_reload_task.done():
            self._filter_reload_task.cancel()
        # generation 机制确保先完成的重载不会覆盖后完成的
        self._filter_reload_task = asyncio.create_task(
            self._filter_reload_safe(full_paths, list(new_urls_set))
        )

    async def _config_reload_loop(self):
        """定期检查配置文件变更"""
        while self._running:
            try:
                await asyncio.sleep(5)
                changed = await self.config.check_reload()
                if changed:
                    logging.getLogger("dns-proxy.app").info(
                        "配置文件已变更（变更段: %s），已热加载", ",".join(sorted(changed))
                    )
            except asyncio.CancelledError:
                break
            except Exception as e:
                logging.getLogger("dns-proxy.app").debug("配置监控循环异常: %s", e)

    async def _cache_cleanup_loop(self):
        """定期清理过期缓存"""
        while self._running:
            try:
                await asyncio.sleep(self.config.cache_cleanup_interval)
                if self.cache:
                    await self.cache.cleanup_expired()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logging.getLogger("dns-proxy.app").debug("缓存清理循环异常: %s", e)

    # ===== 缓存主动预刷新（最小堆动态调度，无固定扫描周期）=====
    async def _cache_prefetch_loop(self):
        """后台主动预刷新即将过期的正应答缓存条目。

        调度由缓存内部的最小堆驱动（见 DNSCache._schedule_prefetch）：
        每条正应答条目按「最终 TTL（权威 TTL 经 max_ttl 向下钳制；min_ttl
        只在无 TTL 信息时兜底）推导出的刷新时刻」入堆；本循环每次休眠到堆顶
        时刻（而非固定周期），到点后成批取走已到期条目执行——上一批执行完再
        取下一批（批间串行），批内按 cache_prefetch_concurrency 限流并发。
        堆空时以 cache_cleanup_interval 作兜底休眠（避免空转）。
        """
        log = logging.getLogger("dns-proxy.app")
        while self._running:
            try:
                if (not self.cache or not self.config.cache_enabled
                        or not self.config.cache_prefetch_enabled):
                    await asyncio.sleep(self.config.cache_cleanup_interval)
                    continue
                batch = await self.cache.pop_due_prefetch(
                    limit=self.config.cache_prefetch_batch_size)
                if batch:
                    await self._prefetch_batch(batch)
                    continue          # 立即取下一批（可能仍有到期待刷条目）
                nxt = await self.cache.peek_next_prefetch_at()
                if nxt is None:
                    delay = float(self.config.cache_cleanup_interval)
                else:
                    # 动态休眠到下一个刷新点；上限 cleanup_interval 只为兜底
                    delay = max(0.05, min(nxt - time.time(),
                                          float(self.config.cache_cleanup_interval)))
                await asyncio.sleep(delay)
            except asyncio.CancelledError:
                break
            except Exception as e:
                log.debug("缓存预刷新循环异常: %s", e)
                await asyncio.sleep(1.0)

    async def _prefetch_batch(self, keys):
        """并发预刷新一批条目（批内并发上限 = cache_prefetch_concurrency）。"""
        log = logging.getLogger("dns-proxy.app")
        sem = asyncio.Semaphore(max(1, self.config.cache_prefetch_concurrency))

        async def _refresh_one(cache_key) -> bool:
            async with sem:
                try:
                    # 还原原始查询：name/type/class + DO 位（第 4 项）+ CD 位
                    # （第 5 项），否则响应形态与源请求不一致；且 set 必须用
                    # 原 key 才能覆写同一条目（否则会新增键、原键照旧过期）。
                    qname, qtype, qclass = cache_key[:3]
                    # 预刷新绕过前端过滤：规则收紧后，缓存里的旧正向条目
                    # 仍可能被重新解析出 IP。这里先按当前规则检查，命中则
                    # 删除缓存条目，绝不再向上游查询。
                    if (self.filter_engine is not None
                            and self.config.filter_enabled):
                        _blocked, _reason = self.filter_engine.check_domain(
                            str(qname).rstrip("."))
                        if _blocked:
                            await self.cache.discard(cache_key)
                            log.debug("缓存预刷新跳过已拦截域名: %s (%s)",
                                      qname, _reason[:60])
                            return False
                    want_dnssec = bool(cache_key[3]) if len(cache_key) > 4 else False
                    cd_bit = bool(cache_key[4]) if len(cache_key) > 4 else False
                    q = dns.message.make_query(qname, qtype, qclass,
                                               want_dnssec=want_dnssec)
                    if cd_bit:
                        q.flags |= dns.flags.CD
                    if self.resolver_manager is None:
                        return False
                    result = await self.resolver_manager.resolve(q.to_wire(), query=q)
                    if result is None:
                        return False
                    resp = dns.message.from_wire(result)
                    rcode = resp.rcode()
                    is_neg = (rcode in (dns.rcode.NXDOMAIN, dns.rcode.REFUSED)
                              or (rcode == dns.rcode.NOERROR and not resp.answer))
                    if is_neg:
                        # 负应答不预刷新：避免上游风暴，其 TTL 由上游自然控制
                        return False
                    # 与各 server 写入缓存时的处理保持一致（AAAA 优先排序）
                    reorder_answer_aaaa_first(resp)
                    # set() 会重算 TTL、重置 created_at 并重新排入堆
                    await self.cache.set(cache_key, resp, is_negative=False)
                    return True
                except Exception:
                    return False

        results = await asyncio.gather(*[_refresh_one(k) for k in keys],
                                       return_exceptions=True)
        refreshed = sum(1 for r in results if r is True)
        if refreshed:
            log.debug("缓存预刷新: 本批 %d 条，刷新 %d 条，队列剩余 %d",
                      len(keys), refreshed, self.cache.prefetch_backlog)

    async def _ntp_calibrate_loop(self):
        """定期 NTP 校时循环（异步并行 + 可冻结）
        每周期: 最小延迟筛选 + RLS 在线更新 (lambda=0.98) + 跳变保护 (MAX_JUMP=1.0)
        冻结: _ntp_freeze_event.set() 时暂停，clear() 时恢复（由 optimizer 触发）"""
        logger = logging.getLogger("dns-proxy.app")
        estimator = DriftEstimator(lam=RLS_LAMBDA)
        applied = False
        while self._running:
            try:
                await asyncio.sleep(DRIFT_SAMPLE_INTERVAL)
                # 异步 NTP 校时（线程池+并行查询），支持冻结
                ntp_ok, ntp_offset = await check_system_time_vs_ntp_async(
                    freeze_event=self._ntp_freeze_event, min_delay=True)
                if not ntp_ok:
                    continue
                drift_ppm, offset_smoothed = estimator.update(time.time(), ntp_offset)
                if estimator.sample_count < RLS_MIN_SAMPLES:
                    logger.info("  NTP 漂移估算: 采样 %d/%d, 当前偏差=%.2f 秒",
                                estimator.sample_count, RLS_MIN_SAMPLES, ntp_offset)
                    continue
                if not applied:
                    applied = True
                    logger.info("  NTP 频率漂移: %.2f PPM, 平滑偏差=%.2f 秒 (RLS lam=%.2f)",
                                drift_ppm, offset_smoothed, RLS_LAMBDA)
                    apply_drift_compensation(drift_ppm)
                else:
                    logger.debug("  NTP 漂移: %.2f PPM, 原始=%.2f 秒, 平滑=%.2f 秒",
                                 drift_ppm, ntp_offset, offset_smoothed)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.debug("NTP 定时校准异常: %s", e)

    async def start(self):
        """启动所有服务"""
        logger = logging.getLogger("dns-proxy.app")
        self._running = True

        # 等待远程规则加载完成后再启动服务器，防止查询涌入时规则还未就绪
        if self._filter_reload_task is not None:
            await self._filter_reload_task

        # 启动 DoH 服务器（IPv4 + IPv6）
        if self.config.doh_enabled:
            await self.doh_server.start()

        # 启动本地 DoT 服务器
        if self.config.local_dot_enabled:
            await self.local_dot_server.start()

        # 启动本地 DoQ 服务器
        if self.config.local_doq_enabled:
            await self.local_doq_server.start()

        # 启动普通 DNS 服务器（UDP 53，默认关闭）
        if self.config.plain_dns_enabled:
            await self.plain_dns_server.start()

        # 注册 ARP IP 切换后的 TCP 监听器重启钩子
        # netsh 切换 IP 后 Windows IOCP 会取消所有排队的 AcceptEx 操作，
        # 导致 TCP 监听 socket 失效（WinError 64），需要显式重启服务器。
        if self.network_monitor and hasattr(self.network_monitor, '_arp_protection'):
            ap = self.network_monitor._arp_protection
            if ap.enabled:
                if self.config.doh_enabled:
                    ap.register_restart_hook(self.doh_server.restart)
                if self.config.local_dot_enabled:
                    ap.register_restart_hook(self.local_dot_server.restart)
                if self.config.local_doq_enabled:
                    ap.register_restart_hook(self.local_doq_server.restart)
                logger.info("  - ARP 防护: 已注册 %d 个 TCP 监听器重启钩子",
                             len(ap._restart_hooks))

        # 启动后台任务
        self._config_reload_task = asyncio.create_task(self._config_reload_loop())
        self._cache_cleanup_task = asyncio.create_task(self._cache_cleanup_loop())
        # 预刷新循环常驻启动：循环内部每轮检查 cache.prefetch.enabled。
        # 旧实现只在启动时该值为 true 才创建任务，运行中把
        # cache.prefetch.enabled 从 false 改 true（配置声明支持热加载）
        # 不会生效——任务根本不存在。
        self._cache_prefetch_task = asyncio.create_task(self._cache_prefetch_loop())
        self._ntp_calibrate_task = asyncio.create_task(self._ntp_calibrate_loop())
        logger.info("  - NTP 定时校准: 每 %d 秒", DRIFT_SAMPLE_INTERVAL)

        # 启动过滤规则定时更新（如果配置了远程 URL）
        # filter.enabled=false 时不能启动：否则会继续按 update_interval 下载
        # 远程规则，并在到点后触发 _schedule_restart（无谓重启服务）。
        if (self.config.filter_enabled
                and self.config.filter_update_interval > 0
                and self.config.filter_rules_urls):
            rule_files = self.config.filter_rules_files
            full_paths = [str(PROJECT_ROOT / f) for f in rule_files]
            # 注册更新回调：定时更新规则后自动扫描 DNS 缓存
            async def _on_filter_update(rules_count):
                await self._sweep_cache_after_filter_load()
            self.filter_engine.on_update(lambda count: asyncio.ensure_future(_on_filter_update(count)))
            self.filter_engine.on_restart(self._trigger_restart)

            await self.filter_engine.start_auto_update(
                interval_hours=self.config.filter_update_interval,
                urls=self.config.filter_rules_urls,
                files=full_paths,
            )
            logger.info("  - 规则自动更新: 每 %d 小时（完整替换模式）", self.config.filter_update_interval)

        # 规则加载完毕后：扫描 DNS 缓存，覆写已缓存拦截域名的 IP
        # 此时服务器已启动、DNS 缓存已有条目、规则也已就绪，扫描能真正生效
        await self._sweep_cache_after_filter_load()

        logger.info("所有服务已启动！")
        # 启动后再次 GC
        gc.collect()
        logger.info("  - 启动后内存: %.0f MB", self._get_memory_mb())
        # 监听地址按协议族合并成一行，避免 IPv4/IPv6 各打一条（日志更紧凑）
        _doh_host = self.config.doh_host if self.config.doh_host != "0.0.0.0" else "127.0.0.1"  # nosec B104
        _doh_urls = [f"https://{_doh_host}:{self.config.doh_port}{self.config.doh_path}"]
        if self.config.doh_ipv6_enabled:
            _doh_urls.append(
                f"https://[{self.config.doh_ipv6_host}]:{self.config.doh_ipv6_port}{self.config.doh_path}"
            )
        logger.info("  - DoH 服务器: %s", " | ".join(_doh_urls))
        if self.config.local_dot_enabled:
            logger.info("  - DoT 服务器: tls://%s:%d (域名=%s)",
                        self.config.local_dot_host if self.config.local_dot_host != "0.0.0.0" else "127.0.0.1",  # nosec B104 - display formatting
                        self.config.local_dot_port,
                        self.config.local_dot_domain or "未设置")
        if self.config.local_doq_enabled:
            logger.info("  - DoQ 服务器: quic://%s:%d (域名=%s)",
                        self.config.local_doq_host if self.config.local_doq_host != "0.0.0.0" else "127.0.0.1",  # nosec B104 - display formatting
                        self.config.local_doq_port,
                        self.config.local_doq_domain or "未设置")
        _iter_state = ("启用（%d 台根）" % len(self.config.plain_dns_iterative_root_servers)
                       if self.config.plain_dns_iterative_enabled else "禁用")
        _n_encrypted = (len(self.config.doh_servers) + len(self.config.dot_servers)
                        + len(self.config.doq_servers))
        if _n_encrypted == 0:
            logger.info("  - 上游服务器: 纯迭代模式（无 DoH/DoT/DoQ，upstream.enabled=%s）| 迭代解析: %s",
                        self.config.upstream_enabled, _iter_state)
        else:
            logger.info("  - 上游服务器: DoH x%d + DoT x%d + DoQ x%d | 迭代解析: %s",
                        len(self.config.doh_servers),
                        len(self.config.dot_servers),
                        len(self.config.doq_servers),
                        _iter_state)
            _doh_proto = self.config.upstream_doh_protocols
            _proto_state = " → ".join(
                name for name, on in (
                    ("HTTP/3", _doh_proto.get("http3")),
                    ("HTTP/2", _doh_proto.get("http2")),
                ) if on
            ) or "HTTP/2"
            logger.info("  - 上游 DoH 协议: %s（HTTP/1.1 已禁用，ALPN 未协商到 h2/h3 即按失败处理）",
                        _proto_state)
        if self.config.plain_dns_iterative_enabled:
            logger.info("  - 迭代每跳并行: %d 个协程（同一跳两路竞速、先回者胜；失败过半放弃本跳）",
                        self.config.plain_dns_iterative_hop_parallel)
        logger.info("  - DNSSEC:     %s (mode=%s)",
                     "启用" if self.config.dnssec_enabled else "禁用",
                     self.config.dnssec_mode)
        nm_cfg = self.config.get_raw().get("network_monitor", {})
        logger.info("  - 网络监控:   %s (网关检测=%gs, 外网检测=%ds)",
                     "启用" if self.config.network_monitor_enabled else "禁用",
                     nm_cfg.get("ping_interval", 0.01),
                     nm_cfg.get("external_interval", 15))
        logger.info("  - 过滤规则:   %d 条", self.filter_engine.stats["total_rules"] if self.config.filter_enabled else 0)
        logger.info("=" * 60)

    async def _trigger_restart(self, best_hour):
        logger = logging.getLogger("dns-proxy.app")
        logger.info("Triggering restart at hour %d", best_hour)
        if os.name == 'posix':
            # Linux: os.execv 替换当前进程，PID 不变，systemd 继续跟踪
            # 内核丢弃旧地址空间，加载全新程序镜像，内存完全重新分配
            try:
                os.execv(sys.executable, [sys.executable] + sys.argv)
            except Exception as e:
                logger.error("execv restart failed: %s", e)
                # fallback: 传统方式
                subprocess.Popen([sys.executable] + sys.argv, close_fds=True)
                await self.stop()
                os._exit(0)
        else:
            # Windows: 没有真正的 exec，保持原有方式
            try:
                # CREATE_NO_WINDOW：主进程若是 pythonw / PyInstaller
                # --noconsole 打包（没有控制台），直接 Popen python.exe/main.exe
                # 会新建一个控制台窗口并抢前台——全屏游戏会被踢出独占模式。
                subprocess.Popen(
                    [sys.executable] + sys.argv,
                    close_fds=True,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except Exception as e:
                logger.error("Restart failed: %s", e)
                return
            await self.stop()
            os._exit(0)
    async def stop(self):
        """优雅关闭所有服务"""
        logger = logging.getLogger("dns-proxy.app")
        logger.info("正在关闭服务...")

        self._running = False

        # 取消后台任务
        for task in [self._config_reload_task, self._cache_cleanup_task,
                     self._cache_prefetch_task, self._ntp_calibrate_task,
                     self._filter_reload_task]:
            if task:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        # 停止过滤规则自动更新
        if self.filter_engine:
            await self.filter_engine.stop_auto_update()

        # 停止服务器
        if self.doh_server:
            await self.doh_server.stop()
        if self.local_dot_server:
            await self.local_dot_server.stop()
        if self.local_doq_server:
            await self.local_doq_server.stop()
        if self.plain_dns_server:
            await self.plain_dns_server.stop()

        # 关闭解析器
        if self.resolver_manager:
            await self.resolver_manager.close_all()

        # 停止资源优化器
        if self.resource_optimizer:
            await self.resource_optimizer.stop()

        # 停止网络监控
        if self.network_monitor:
            await self.network_monitor.stop()

        # 停止单 IP 限速器
        from rate_limiter import get_per_ip_limiter
        try:
            await get_per_ip_limiter().stop()
        except Exception:
            pass

        # 刷新日志
        if self.request_logger:
            await self.request_logger.stop()

        logger.info("所有服务已停止")

    async def stop_local_servers(self):
        """断网时停止所有本地加密 DNS 服务"""
        logger = logging.getLogger("dns-proxy.app")
        if self.doh_server and self.config.doh_enabled:
            try:
                await self.doh_server.stop()
                logger.warning("  DoH 服务器已暂停 (断网)")
            except Exception:
                pass
        if self.local_dot_server and self.config.local_dot_enabled:
            try:
                await self.local_dot_server.stop()
                logger.warning("  DoT 服务器已暂停 (断网)")
            except Exception:
                pass
        if self.local_doq_server and self.config.local_doq_enabled:
            try:
                await self.local_doq_server.stop()
                logger.warning("  DoQ 服务器已暂停 (断网)")
            except Exception:
                pass
        if self.plain_dns_server and self.config.plain_dns_enabled:
            try:
                await self.plain_dns_server.stop()
                logger.warning("  Plain DNS 服务器已暂停 (断网)")
            except Exception:
                pass

        logger.warning("所有加密 DNS 服务已暂停 (断网)")

    async def start_local_servers(self):
        """网络恢复时重新启动所有本地加密 DNS 服务"""
        logger = logging.getLogger("dns-proxy.app")
        if self.doh_server and self.config.doh_enabled:
            try:
                await self.doh_server.start()
                logger.info("  DoH 服务器已启动 (网络恢复)")
            except Exception:
                pass
        if self.local_dot_server and self.config.local_dot_enabled:
            try:
                await self.local_dot_server.start()
                logger.info("  DoT 服务器已启动 (网络恢复)")
            except Exception:
                pass
        if self.local_doq_server and self.config.local_doq_enabled:
            try:
                await self.local_doq_server.start()
                logger.info("  DoQ 服务器已启动 (网络恢复)")
            except Exception:
                pass
        if self.plain_dns_server and self.config.plain_dns_enabled:
            try:
                await self.plain_dns_server.start()
                logger.info("  Plain DNS 服务器已启动 (网络恢复)")
            except Exception:
                pass

        logger.info("所有加密 DNS 服务已恢复 (网络恢复)")


# ======================== 入口 ========================


async def main_async(config_path: Optional[str] = None):
    """异步主入口"""
    # 设置日志（在应用初始化前，使用默认值；随后更新为配置值）
    logger_root = setup_logging(max_log_size_mb=100)
    logger = logger_root  # 给异常处理器等使用

    # Windows: 所有子进程统一加 CREATE_NO_WINDOW，避免主进程无控制台时
    # 每次 netsh/ipconfig/arp 都弹一个黑窗抢前台（必须在任何子进程之前装）。
    try:
        if _install_no_window_subprocess_patch():
            logger.info("子进程窗口: 已启用 CREATE_NO_WINDOW（不会抢前台焦点）")
    except Exception as e:
        logger.debug("子进程窗口补丁安装失败: %s", e)

    # 记录 PYTHONMALLOC 分配器状态（用户设置 PYTHONMALLOC=mimalloc 时验证生效）
    _pymalloc = os.environ.get("PYTHONMALLOC", "")
    if _pymalloc:
        logger.info("PYTHONMALLOC=%s — 内存分配器: %s", _pymalloc,
                     "mimalloc" if "mimalloc" in _pymalloc.lower() else _pymalloc)
    else:
        logger.info("PYTHONMALLOC 未设置 (使用默认 pymalloc)")

    app = DNSProxyApp(config_path)

    # CPU 亲和性：必须在 initialize() 创建线程池之前设置；只使用编号最
    # 末尾的 effective_cpu_cores 个核（Linux/Windows 同语义），避免与
    # 其它软件争抢编号最大的核。
    apply_cpu_affinity(app.config)

    # 进程优先级：要在 initialize() 创建线程池之前设置。默认 below_normal，
    # 避免后台 DNS 与前台全屏游戏抢时间片（配置项 performance.priority）。
    apply_process_priority(app.config)

    # 原生 ICMP 开关：关闭后所有探测回退到 ping.exe（配置项
    # network_monitor.native_ping，默认 true = 不起子进程）。
    try:
        from net_probe import set_enabled as _set_native_ping
        _set_native_ping(app.config.native_ping)
        logger.info("ICMP 探测: %s",
                    "进程内原生（无子进程）" if app.config.native_ping
                    else "系统 ping 命令")
    except Exception as e:
        logger.debug("ICMP 探测: 原生模块加载失败，回退系统 ping（%s）", e)

    # 用配置文件中的日志级别更新 root logger 与文件 handler
    try:
        _lvl = app.config.logging_level
        logger_root.setLevel(_lvl)
        for _h in logger_root.handlers:
            if isinstance(_h, TrimFileHandler):
                _h.setLevel(_lvl)
        logger_root.info("日志级别: %s（logging.level）",
                         logging.getLevelName(_lvl))
    except Exception as e:
        logging.getLogger("dns-proxy.app").debug("应用日志级别失败: %s", e)

    # 用配置文件中的 max_log_size 更新文件日志处理器
    try:
        max_size = app.config.logging_max_log_size_mb
        log_dir = app.config.logging_dir
        log_path = Path(PROJECT_ROOT) / log_dir
        for h in logger_root.handlers:
            if isinstance(h, TrimFileHandler):
                h._max_bytes = max_size * 1024 * 1024
                logger_root.info("日志文件最大大小已设置为 %dMB", max_size)
                break
    except Exception as e:
        logging.getLogger("dns-proxy.app").debug("设置日志文件大小异常: %s", e)

    try:
        await app.initialize()
        await app.start()

        # 保持运行直到收到停止信号
        stop_event = asyncio.Event()

        def signal_handler():
            logger.info("收到停止信号，正在退出...")
            stop_event.set()

        # 注册信号处理（Windows 上有限支持）
        # 注意: 分别 try/except 防止 SIGTERM 失败导致 SIGINT 也失效
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, signal_handler)
            except NotImplementedError:
                logger.debug("信号 %s 在当前平台不支持，跳过注册", sig)

        await stop_event.wait()

    except KeyboardInterrupt:
        logger.info("收到中断信号")
    except Exception as e:
        logger.exception("启动失败: %s", e)
    finally:
        await app.stop()


def _is_admin() -> bool:
    """检查当前进程是否具有管理员/root 权限"""
    if sys.platform == "win32":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False  # 无法判断时保守返回无权限
    else:
        return os.geteuid() == 0


def _elevate():
    """
    自动提权：非管理员时重新以管理员/root 身份启动。
    - Windows: UAC 弹窗
    - Linux/macOS: sudo 提权
    """
    if _is_admin():
        return

    if sys.platform == "win32":
        try:
            import ctypes, subprocess
            cmdline = subprocess.list2cmdline(sys.argv)
            rc = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, cmdline, None, 1
            )
            # ShellExecuteW 的返回值 <= 32 表示失败：
            #   5    = 拒绝访问（UAC 被组策略/安全软件拦下）
            #   1223 = 用户点了「否」
            # 此时必须继续以当前权限运行，不能直接 sys.exit()——否则程序
            # 会静默退出，用户以为服务在跑，实际一条 DNS 都没转发。
            if rc <= 32:
                print(f"UAC 提权被取消或失败（ShellExecuteW={rc}），"
                      "继续以当前权限运行（ARP 修复功能可能不可用）")
                return
        except Exception as e:
            print(f"UAC 提权失败: {e}，继续以当前权限运行")
            return
    else:
        try:
            os.execv("/usr/bin/sudo", ["sudo", sys.executable] + sys.argv)
        except Exception as e:
            print(f"sudo 提权失败: {e}，继续以当前权限运行")

    sys.exit()


def main():
    """主入口"""
    config_path = os.environ.get("DNS_PROXY_CONFIG")
    if not config_path:
        config_path = str(PROJECT_ROOT / "config.yaml")

    # 配置文件必须预先存在：不再自动生成默认配置。
    # 在提权之前检查，避免配置路径写错时先弹一次 UAC/sudo。
    if not Path(config_path).is_file():
        print(f"错误：配置文件不存在: {config_path}", file=sys.stderr)
        print("本程序不会自动生成配置，请先创建 config.yaml 再启动。",
              file=sys.stderr)
        sys.exit(2)

    # 自动提权：ARP 防护模块需要管理员/root 权限执行 netsh/iptables 等命令
    _elevate()

    try:
        asyncio.run(main_async(config_path))
    except KeyboardInterrupt:
        pass
    except (ConfigError, FileNotFoundError) as e:
        print(f"错误：配置文件无效: {e}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
