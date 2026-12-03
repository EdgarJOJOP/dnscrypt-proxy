"""进程内网络探测（ICMP + ARP 表）—— 不启动任何子进程。

本文件合并了原 ``icmp_ping.py`` 与 ``arp_table.py``，两部分共用同一个
``iphlpapi`` 句柄域：

  * ICMP   ：Windows = ``iphlpapi!IcmpSendEcho`` / ``Icmp6SendEcho2``
             Linux   = ``SOCK_RAW``（需要 root 或 CAP_NET_RAW）
  * ARP 表 ：Windows = ``iphlpapi!GetIpNetTable``
             Linux   = ``/proc/net/arp``

为什么要进程内实现
------------------
旧实现在每次探测/每次轮询时 fork 子进程：

  * ``network_monitor.ping_interval``（默认 0.5s）的网关心跳，每秒起 2~4 个
    ``ping.exe``；
  * ARP 防护的兜底轮询每轮起一个 ``arp -a``；
  * 主进程如果**没有控制台**（pythonw.exe / PyInstaller --noconsole /
    计划任务隐藏启动），每个控制台子进程都会新建一个窗口并抢前台，全屏
    游戏会直接被踢出独占模式；子进程还是 NORMAL 优先级，父进程降级无效。

对外 API
--------
ICMP : ``ping()`` ``ping_async()`` ``set_enabled()`` ``is_enabled()``
       ``native_ping_disabled()`` ``supports_native_ping()``
ARP  : ``get_arp_table()`` ``get_mac()`` ``supports_arp_table()``

约定
----
* ``ping()`` 是**同步阻塞**函数，必须在线程池里执行；``ping_async()`` 已封装。
* ``ping()`` / ``get_arp_table()`` 返回 ``None`` 表示「本环境无法原生探测」
  （权限不足、被安全软件拦截、平台不支持）。调用方**必须**回退到旧的子进程
  实现 —— 断网判定是这套系统的核心，不能赌。
* ICMP 返回字典字段与 arp_protection / NDP_protection 内部的既有结构一致::

    {"reachable": bool,          # 是否收到来自目标的有效 Echo Reply
     "icmp_type": int | None,    # 0=EchoReply 3=DestUnreachable 11=TTL超时
     "icmp_code": int | None,    # type=3 时 0=网络不可达 1=主机不可达
     "from_ip": str | None,      # 回复来源（Dest Unreachable 时通常是网关）
     "saw_reply": bool,          # 是否收到任何 ICMP 响应（区别于纯超时）
     "rtt_ms": float | None,
     "native": True}
"""

from __future__ import annotations

import asyncio
import atexit
import ctypes
import ipaddress
import os
import socket
import struct
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Optional

__all__ = [
    # ICMP
    "ping", "ping_async", "set_enabled", "is_enabled",
    "native_ping_disabled", "supports_native_ping",
    # ARP 表
    "get_arp_table", "get_mac", "supports_arp_table",
]

_WIN = os.name == "nt"


# ============================================================
# 通用工具
# ============================================================

#: ``ping()`` 的返回里 "native" 恒为 True；调用方只需判断整体是否为 None。
ICMP_OK = True


def _looks_v6(ip: str) -> bool:
    """判断目标是不是 IPv6 字面量（兼容带 %scope 的链路本地地址）。"""
    bare = ip.split("%", 1)[0]
    try:
        return ipaddress.ip_address(bare).version == 6
    except ValueError:
        return ":" in ip


def _unreachable(reason: str = "") -> dict:
    return {
        "reachable": False,
        "icmp_type": None,
        "icmp_code": None,
        "from_ip": None,
        "saw_reply": False,
        "rtt_ms": None,
        "native": True,
        "reason": reason,
    }


# ============================================================
# Windows: iphlpapi（ICMP + ARP 表）
# ============================================================

if _WIN:  # pragma: no cover - 平台相关，只在 Windows 生效
    from ctypes import wintypes

    _IPHLPAPI = ctypes.WinDLL("iphlpapi", use_last_error=True)

    # ---------------- ICMP 常量 ----------------
    # IP_STATUS 错误码（winerror.h 的 IP_* 系列）
    _IP_SUCCESS = 0
    _IP_DEST_NET_UNREACHABLE = 11002
    _IP_DEST_HOST_UNREACHABLE = 11003
    _IP_TTL_EXPIRED_TRANSIT = 11013
    _IP_REQ_TIMED_OUT = 11010

    _AF_INET6 = 23

    # ---------------- ARP 表常量 ----------------
    _ERROR_INSUFFICIENT_BUFFER = 122
    _ERROR_NO_DATA = 232
    _MIB_IPNET_TYPE_INVALID = 2

    # ---------------- ICMP 结构体 ----------------

    class _IP_OPTION_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("Ttl", ctypes.c_ubyte),
            ("Tos", ctypes.c_ubyte),
            ("Flags", ctypes.c_ubyte),
            ("OptionsSize", ctypes.c_ubyte),
            ("OptionsData", ctypes.c_void_p),
        ]

    class _ICMP_ECHO_REPLY(ctypes.Structure):
        _fields_ = [
            ("Address", ctypes.c_ulong),
            ("Status", ctypes.c_ulong),
            ("RoundTripTime", ctypes.c_ulong),
            ("DataSize", ctypes.c_ushort),
            ("Reserved", ctypes.c_ushort),
            ("Data", ctypes.c_void_p),
            ("Options", _IP_OPTION_INFORMATION),
        ]

    class _IPV6_ADDRESS_EX(ctypes.Structure):
        # Windows 的 IPV6_ADDRESS_EX 是 1 字节对齐（pshpack1）：
        #   USHORT sin6_port(2) + ULONG sin6_flowinfo(4) + USHORT sin6_addr[8](16)
        #   + ULONG sin6_scope_id(4) = 26 字节
        # 不写 _pack_ = 1 的话 ctypes 会按 4 字节对齐排成 28 字节，
        # 读回来的 IPv6 地址会整体偏移 2 字节（实测 ::1 变成 ::0.1.0.0）。
        _pack_ = 1
        _fields_ = [
            ("sin6_port", ctypes.c_ushort),
            ("sin6_flowinfo", ctypes.c_ulong),
            ("sin6_addr", ctypes.c_ubyte * 16),
            ("sin6_scope_id", ctypes.c_ulong),
        ]

    class _ICMPV6_ECHO_REPLY(ctypes.Structure):
        _fields_ = [
            ("Address", _IPV6_ADDRESS_EX),
            ("Status", ctypes.c_ulong),
            ("RoundTripTime", ctypes.c_ulong),
            ("DataSize", ctypes.c_ushort),
            ("Reserved", ctypes.c_ushort),
            ("Data", ctypes.c_void_p),
            ("Options", _IP_OPTION_INFORMATION),
        ]

    class _SOCKADDR_IN6(ctypes.Structure):
        _fields_ = [
            ("sin6_family", ctypes.c_ushort),
            ("sin6_port", ctypes.c_ushort),
            ("sin6_flowinfo", ctypes.c_ulong),
            ("sin6_addr", ctypes.c_ubyte * 16),
            ("sin6_scope_id", ctypes.c_ulong),
        ]

    # ---------------- ARP 表结构体 ----------------

    class _MIB_IPNETROW(ctypes.Structure):
        """MIB_IPNETROW（x64 下 24 字节：4+4+8+4+4）。"""

        _fields_ = [
            ("dwIndex", wintypes.DWORD),
            ("dwPhysAddrLen", wintypes.DWORD),
            ("bPhysAddr", ctypes.c_ubyte * 8),
            ("dwAddr", wintypes.DWORD),
            ("dwType", wintypes.DWORD),
        ]

    # ---------------- ICMP 函数原型 ----------------

    _IPHLPAPI.IcmpCreateFile.restype = wintypes.HANDLE
    _IPHLPAPI.IcmpCreateFile.argtypes = []

    _IPHLPAPI.Icmp6CreateFile.restype = wintypes.HANDLE
    _IPHLPAPI.Icmp6CreateFile.argtypes = []

    _IPHLPAPI.IcmpCloseHandle.restype = wintypes.BOOL
    _IPHLPAPI.IcmpCloseHandle.argtypes = [wintypes.HANDLE]

    _IPHLPAPI.IcmpSendEcho.restype = wintypes.DWORD
    _IPHLPAPI.IcmpSendEcho.argtypes = [
        wintypes.HANDLE,          # IcmpHandle
        wintypes.ULONG,           # DestinationAddress (IPAddr, 网络序)
        ctypes.c_void_p,          # RequestData
        wintypes.WORD,            # RequestSize
        ctypes.POINTER(_IP_OPTION_INFORMATION),  # RequestOptions
        ctypes.c_void_p,          # ReplyBuffer
        wintypes.DWORD,           # ReplySize
        wintypes.DWORD,           # Timeout
    ]

    # Icmp6SendEcho2 只要 Event 非 NULL 就是异步语义：先返回
    # ERROR_IO_PENDING(997)，等事件置位后再用 Icmp6ParseReplies 解析
    # ReplyBuffer。Event/ApcRoutine 同时为 NULL 的「同步模式」实测会
    # 触发访问冲突（ctypes 传入后 iphlpapi 内部解引用空指针），所以
    # IPv6 一律走事件模式。
    _IPHLPAPI.Icmp6SendEcho2.restype = wintypes.DWORD
    _IPHLPAPI.Icmp6SendEcho2.argtypes = [
        wintypes.HANDLE,          # IcmpHandle
        wintypes.HANDLE,          # Event（NULL = 同步阻塞）
        ctypes.c_void_p,          # ApcRoutine
        ctypes.c_void_p,          # ApcContext
        ctypes.POINTER(_SOCKADDR_IN6),  # SourceAddress（NULL = 由协议栈选）
        ctypes.POINTER(_SOCKADDR_IN6),  # DestinationAddress
        ctypes.c_void_p,          # RequestData
        wintypes.WORD,            # RequestSize
        ctypes.POINTER(_IP_OPTION_INFORMATION),  # RequestOptions
        ctypes.c_void_p,          # ReplyBuffer
        wintypes.DWORD,           # ReplySize
        wintypes.DWORD,           # Timeout
    ]

    _IPHLPAPI.Icmp6ParseReplies.restype = wintypes.DWORD
    _IPHLPAPI.Icmp6ParseReplies.argtypes = [ctypes.c_void_p, wintypes.DWORD]

    _KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _KERNEL32.CreateEventW.restype = wintypes.HANDLE
    _KERNEL32.CreateEventW.argtypes = [
        ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    _KERNEL32.WaitForSingleObject.restype = wintypes.DWORD
    _KERNEL32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _KERNEL32.CloseHandle.restype = wintypes.BOOL
    _KERNEL32.CloseHandle.argtypes = [wintypes.HANDLE]

    _ERROR_IO_PENDING = 997
    _WAIT_OBJECT_0 = 0
    _WAIT_TIMEOUT = 258

    _INVALID_HANDLE = (1 << (ctypes.sizeof(ctypes.c_void_p) * 8)) - 1

    # ---------------- ARP 表函数原型 ----------------

    _IPHLPAPI.GetIpNetTable.restype = wintypes.DWORD
    _IPHLPAPI.GetIpNetTable.argtypes = [
        ctypes.c_void_p,                  # PMIB_IPNETTABLE (NULL 用于探大小)
        ctypes.POINTER(wintypes.DWORD),   # pdwSize
        wintypes.BOOL,                    # bOrder
    ]

    # ---------------- ICMP 实现 ----------------

    _tls = threading.local()

    def _handle_v4():
        """每个线程一个 ICMP 句柄（IcmpCreateFile 句柄不能跨线程并发用）。"""
        h = getattr(_tls, "h4", None)
        if h is None:
            h = _IPHLPAPI.IcmpCreateFile()
            if not h or h == _INVALID_HANDLE:
                raise OSError("IcmpCreateFile failed")
            _tls.h4 = h
        return h

    def _handle_v6():
        h = getattr(_tls, "h6", None)
        if h is None:
            h = _IPHLPAPI.Icmp6CreateFile()
            if not h or h == _INVALID_HANDLE:
                raise OSError("Icmp6CreateFile failed")
            _tls.h6 = h
        return h

    _PAYLOAD = b"dnsproxy-icmp-01"

    def _status_to_fields(status: int) -> dict:
        """把 IP_STATUS 映射回 ICMP type/code（上层靠这两个值判定断网）。"""
        if status == _IP_SUCCESS:
            return {"reachable": True, "icmp_type": 0, "icmp_code": 0,
                    "saw_reply": True}
        if status == _IP_DEST_NET_UNREACHABLE:
            return {"reachable": False, "icmp_type": 3, "icmp_code": 0,
                    "saw_reply": True}
        if status == _IP_DEST_HOST_UNREACHABLE:
            return {"reachable": False, "icmp_type": 3, "icmp_code": 1,
                    "saw_reply": True}
        if status == _IP_TTL_EXPIRED_TRANSIT:
            return {"reachable": False, "icmp_type": 11, "icmp_code": 0,
                    "saw_reply": True}
        return {"reachable": False, "icmp_type": None, "icmp_code": None,
                "saw_reply": False}

    def _ping_v4_windows(ip: str, timeout_ms: int) -> Optional[dict]:
        try:
            dest = struct.unpack("<I", socket.inet_aton(ip))[0]
        except OSError:
            return None

        payload_buf = ctypes.create_string_buffer(_PAYLOAD, len(_PAYLOAD))
        reply_size = ctypes.sizeof(_ICMP_ECHO_REPLY) + len(_PAYLOAD) + 8
        reply_buf = ctypes.create_string_buffer(reply_size)

        try:
            handle = _handle_v4()
            ctypes.set_last_error(0)
            n = _IPHLPAPI.IcmpSendEcho(
                handle,
                wintypes.ULONG(dest),
                ctypes.cast(payload_buf, ctypes.c_void_p),
                len(_PAYLOAD),
                None,
                ctypes.cast(reply_buf, ctypes.c_void_p),
                reply_size,
                int(timeout_ms),
            )
        except OSError:
            return None

        if not n:
            err = ctypes.get_last_error()
            # 11010 = IP_REQ_TIMED_OUT，0 = 未设置（同样是没收到回复）。
            # 其余错误码（5=拒绝访问、6=句柄无效、87=参数错误、
            # 1784=用户缓冲区无效）说明**探测能力本身不可用**，不是
            # 「目标不通」。必须返回 None 让上层回退旧实现，否则会把
            # 「环境不支持」误判成「网络断开」。
            if err in (0, _IP_REQ_TIMED_OUT):
                return _unreachable("timeout")
            return None

        reply = _ICMP_ECHO_REPLY.from_buffer(reply_buf)
        src = socket.inet_ntoa(struct.pack("<I", reply.Address & 0xFFFFFFFF))
        out = {
            "reachable": False,
            "icmp_type": None,
            "icmp_code": None,
            "from_ip": src,
            "saw_reply": True,
            "rtt_ms": float(reply.RoundTripTime),
            "native": True,
        }
        if reply.Status == _IP_SUCCESS:
            out["from_ip"] = src or ip
            out["rtt_ms"] = float(reply.RoundTripTime)
        out.update(_status_to_fields(int(reply.Status)))
        return out

    def _parse_ipv6_target(ip: str):
        """拆出 (16 字节地址, scope_id)；scope 来自 fe80::1%12 这种写法。"""
        body, _, scope = ip.partition("%")
        addr = socket.inet_pton(socket.AF_INET6, body)
        try:
            scope_id = int(scope, 10) if scope else 0
        except ValueError:
            scope_id = 0
        return addr, scope_id

    def _ping_v6_windows(ip: str, timeout_ms: int) -> Optional[dict]:
        try:
            addr_bytes, scope_id = _parse_ipv6_target(ip)
        except (OSError, ValueError):
            return None

        dest = _SOCKADDR_IN6()
        dest.sin6_family = _AF_INET6
        dest.sin6_port = 0
        dest.sin6_flowinfo = 0
        ctypes.memmove(dest.sin6_addr, addr_bytes, 16)
        dest.sin6_scope_id = scope_id

        # 源地址全零（::），由协议栈按目标地址选路
        src = _SOCKADDR_IN6()
        src.sin6_family = _AF_INET6

        payload_buf = ctypes.create_string_buffer(_PAYLOAD, len(_PAYLOAD))
        reply_size = ctypes.sizeof(_ICMPV6_ECHO_REPLY) + len(_PAYLOAD) + 8
        reply_buf = ctypes.create_string_buffer(reply_size)

        event = _KERNEL32.CreateEventW(None, False, False, None)
        if not event:
            return None

        try:
            handle = _handle_v6()
            ctypes.set_last_error(0)
            n = _IPHLPAPI.Icmp6SendEcho2(
                handle,
                event,                      # 非 NULL → 异步语义（同步模式会 AV）
                None,                       # ApcRoutine
                None,                       # ApcContext
                ctypes.byref(src),
                ctypes.byref(dest),
                ctypes.cast(payload_buf, ctypes.c_void_p),
                len(_PAYLOAD),
                None,
                ctypes.cast(reply_buf, ctypes.c_void_p),
                reply_size,
                int(timeout_ms),
            )
            err = ctypes.get_last_error()

            if n == 0:
                if err != _ERROR_IO_PENDING:
                    # 参数/句柄/权限问题 → 本环境不支持，交给上层回退
                    return None
                wait = _KERNEL32.WaitForSingleObject(event, int(timeout_ms) + 50)
                if wait == _WAIT_TIMEOUT:
                    return _unreachable("timeout")
                if wait != _WAIT_OBJECT_0:
                    return None
                ctypes.set_last_error(0)
                parsed = _IPHLPAPI.Icmp6ParseReplies(
                    ctypes.cast(reply_buf, ctypes.c_void_p), reply_size)
                if not parsed:
                    return _unreachable("no_reply")

            reply = _ICMPV6_ECHO_REPLY.from_buffer(reply_buf)
            try:
                src_ip = socket.inet_ntop(
                    socket.AF_INET6, bytes(reply.Address.sin6_addr))
            except (ValueError, OSError):
                src_ip = None

            out = {
                "reachable": False,
                "icmp_type": None,
                "icmp_code": None,
                "from_ip": src_ip,
                "saw_reply": True,
                "rtt_ms": float(reply.RoundTripTime),
                "native": True,
            }
            out.update(_status_to_fields(int(reply.Status)))
            return out
        except OSError:
            return None
        finally:
            _KERNEL32.CloseHandle(event)

    # ---------------- ARP 表实现 ----------------

    def _get_table_windows() -> Optional[Dict[str, str]]:
        try:
            # 两次机会：第一次探大小、第二次取数据。ARP 表会在两次调用之间
            # 变化（正在解析的邻居突然出现），此时第二次会返回
            # ERROR_INSUFFICIENT_BUFFER，重试一次即可，避免无谓地回退子进程。
            for _attempt in range(2):
                size = wintypes.DWORD(0)
                rc = _IPHLPAPI.GetIpNetTable(
                    None, ctypes.byref(size), wintypes.BOOL(False))
                if rc == _ERROR_NO_DATA:
                    return {}
                if rc != _ERROR_INSUFFICIENT_BUFFER and rc != 0:
                    return None
                if size.value < ctypes.sizeof(wintypes.DWORD):
                    return None

                buf = ctypes.create_string_buffer(size.value)
                rc = _IPHLPAPI.GetIpNetTable(
                    buf, ctypes.byref(size), wintypes.BOOL(False))
                if rc == _ERROR_NO_DATA:
                    return {}
                if rc == _ERROR_INSUFFICIENT_BUFFER:
                    continue
                if rc != 0:
                    return None

                count = ctypes.cast(
                    buf, ctypes.POINTER(wintypes.DWORD)).contents.value
                if not count:
                    return {}

                # 防御：返回的条目数必须能放进我们分配的缓冲区，
                # 否则宁可不解析（绝不允许越界读）。
                need = (ctypes.sizeof(wintypes.DWORD)
                        + count * ctypes.sizeof(_MIB_IPNETROW))
                if need > size.value:
                    return None

                base = ctypes.addressof(buf) + ctypes.sizeof(wintypes.DWORD)
                rows = ctypes.cast(
                    base, ctypes.POINTER(_MIB_IPNETROW * count)).contents

                table: Dict[str, str] = {}
                for row in rows:
                    if row.dwPhysAddrLen != 6:
                        continue
                    if row.dwType == _MIB_IPNET_TYPE_INVALID:
                        continue
                    try:
                        ip = socket.inet_ntoa(struct.pack("<I", row.dwAddr))
                    except OSError:
                        continue
                    mac = "-".join("%02X" % b for b in bytes(row.bPhysAddr[:6]))
                    table[ip] = mac
                return table
            return None
        except (OSError, ValueError, struct.error):
            return None

else:  # pragma: no cover - 非 Windows
    _ping_v4_windows = None
    _ping_v6_windows = None
    _get_table_windows = None


# ============================================================
# Linux / 其它 POSIX: raw socket ICMP
# ============================================================

def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _ping_v4_posix(ip: str, timeout_ms: int) -> Optional[dict]:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except (PermissionError, OSError):
        return None

    try:
        ident = os.getpid() & 0xFFFF
        seq = 1
        body = b"dnsproxy-icmp-01"
        header = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
        chk = _checksum(header + body)
        packet = struct.pack("!BBHHH", 8, 0, chk, ident, seq) + body

        import time as _time
        sock.settimeout(max(0.05, timeout_ms / 1000.0))
        started = _time.monotonic()
        try:
            sock.sendto(packet, (ip, 0))
        except OSError:
            return None

        deadline = timeout_ms / 1000.0
        while True:
            remaining = deadline - (_time.monotonic() - started)
            if remaining <= 0:
                return _unreachable("timeout")
            sock.settimeout(remaining)
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                return _unreachable("timeout")
            except OSError:
                return None

            if len(data) < 28:
                continue
            ihl = (data[0] & 0x0F) * 4
            if len(data) < ihl + 8:
                continue
            icmp_type = data[ihl]
            icmp_code = data[ihl + 1]
            r_ident, r_seq = struct.unpack("!HH", data[ihl + 4:ihl + 8])

            if icmp_type == 0 and r_ident == ident and r_seq == seq:
                return {"reachable": True, "icmp_type": 0, "icmp_code": 0,
                        "from_ip": socket.inet_ntoa(data[12:16]),
                        "saw_reply": True,
                        "rtt_ms": round((_time.monotonic() - started) * 1000.0, 3),
                        "native": True}
            if icmp_type == 3:
                return {"reachable": False, "icmp_type": 3, "icmp_code": icmp_code,
                        "from_ip": socket.inet_ntoa(data[12:16]),
                        "saw_reply": True, "rtt_ms": None, "native": True}
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _ping_v6_posix(ip: str, timeout_ms: int) -> Optional[dict]:
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    except (PermissionError, OSError):
        return None

    try:
        import time as _time
        body = b"dnsproxy-icmp-01"
        # ICMPv6 校验和由内核（IPV6_CHECKSUM）计算，这里填 0
        packet = struct.pack("!BBHHH", 128, 0, 0, os.getpid() & 0xFFFF, 1) + body
        sock.settimeout(max(0.05, timeout_ms / 1000.0))
        try:
            sock.sendto(packet, (ip, 0, 0, 0))
        except OSError:
            return None

        started = _time.monotonic()
        while True:
            remaining = timeout_ms / 1000.0 - (_time.monotonic() - started)
            if remaining <= 0:
                return _unreachable("timeout")
            sock.settimeout(remaining)
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                return _unreachable("timeout")
            except OSError:
                return None
            if len(data) < 8:
                continue
            icmp_type = data[0]
            if icmp_type == 129:
                return {"reachable": True, "icmp_type": 129, "icmp_code": 0,
                        "from_ip": addr[0], "saw_reply": True,
                        "rtt_ms": None, "native": True}
            if icmp_type == 1:
                return {"reachable": False, "icmp_type": 1, "icmp_code": data[1],
                        "from_ip": addr[0], "saw_reply": True,
                        "rtt_ms": None, "native": True}
    finally:
        try:
            sock.close()
        except OSError:
            pass


# ============================================================
# Linux: /proc/net/arp
# ============================================================

#: ATF_COM（条目已完整解析，含有效 MAC）
_ATF_COM = 0x02


def _get_table_linux() -> Optional[Dict[str, str]]:
    try:
        with open("/proc/net/arp", "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return None

    table: Dict[str, str] = {}
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip, _hwtype, flags, mac = parts[0], parts[1], parts[2], parts[3]
        try:
            if int(flags, 16) & _ATF_COM == 0:
                continue
        except ValueError:
            continue
        if mac.upper() == "00:00:00:00:00:00":
            continue
        table[ip] = mac.upper()
    return table


# ============================================================
# ARP 表对外接口
# ============================================================

def get_arp_table() -> Optional[Dict[str, str]]:
    """读取整张 ARP 表；不支持/失败返回 None（调用方回退系统命令）。"""
    if _WIN:
        return _get_table_windows() if _get_table_windows is not None else None
    return _get_table_linux()


def get_mac(ip: str) -> Optional[str]:
    """查单个 IP 的 MAC；查不到返回 None。"""
    if not ip:
        return None
    table = get_arp_table()
    if not table:
        return None
    return table.get(ip)


def supports_arp_table() -> bool:
    """本平台是否支持进程内读取 ARP 表。"""
    if _WIN:
        return True
    return os.path.exists("/proc/net/arp")


# ============================================================
# ICMP 对外接口
# ============================================================

def supports_native_ping() -> bool:
    """本平台是否提供原生 ICMP（Windows 恒为 True；POSIX 需 raw socket 权限）。"""
    if _WIN:
        return True
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        s.close()
        return True
    except (PermissionError, OSError):
        return False


# 连续失败计数：受限令牌 / 安全软件（360、火绒等）HIPS 会让 ICMP 直接返回
# ACCESS_DENIED。连续 3 次「探测能力不可用」后，本进程内彻底停用原生路径，
# 免得每 0.5s 白跑一次 ctypes 调用；返回 None 让调用方走旧实现。
_FAIL_LOCK = threading.Lock()
_FAIL_COUNT = 0
_MAX_FAILS = 3
_DISABLED = threading.Event()

#: 配置开关（network_monitor.native_ping）。False 时 ping() 恒返回 None，
#: 所有调用方都会走回旧的系统 ping 命令。
_ENABLED = True


def set_enabled(flag: bool) -> None:
    """由 main 在启动时根据配置调用。"""
    global _ENABLED
    _ENABLED = bool(flag)


def is_enabled() -> bool:
    return _ENABLED


def _note_unavailable() -> None:
    global _FAIL_COUNT
    with _FAIL_LOCK:
        _FAIL_COUNT += 1
        if _FAIL_COUNT >= _MAX_FAILS:
            _DISABLED.set()


def _note_ok() -> None:
    global _FAIL_COUNT
    with _FAIL_LOCK:
        _FAIL_COUNT = 0


def native_ping_disabled() -> bool:
    """原生 ICMP 是否已被本进程判定为不可用。"""
    return _DISABLED.is_set()


def ping(ip: str, timeout_ms: int = 500) -> Optional[dict]:
    """同步探测单个目标；返回 None 表示本环境不支持，调用方应回退。

    注意：**阻塞**。必须在线程池里调用（``ping_async`` 已封装）。
    """
    if not ip or not _ENABLED or _DISABLED.is_set():
        return None
    timeout_ms = max(50, int(timeout_ms))

    if _looks_v6(ip):
        fn = _ping_v6_windows if _WIN else _ping_v6_posix
    else:
        fn = _ping_v4_windows if _WIN else _ping_v4_posix

    if fn is None:
        return None
    try:
        result = fn(ip, timeout_ms)
    except (OSError, ValueError, struct.error, ctypes.ArgumentError):
        result = None
    if result is None:
        _note_unavailable()
    else:
        _note_ok()
    return result


#: 专用线程池：ICMP 是阻塞调用，不能占 asyncio 的默认 executor
#: （默认 executor 还要跑日志落盘、DNS 解析等，0.5s 一次的超时调用会把
#: 线程池占满）。4 个线程足够覆盖「网关 + 外网 v4/v6」的并发探测。
_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="net-probe")


def _shutdown_executor() -> None:
    try:
        _EXECUTOR.shutdown(wait=False, cancel_futures=True)
    except TypeError:  # Python < 3.9
        _EXECUTOR.shutdown(wait=False)
    except Exception:
        pass


atexit.register(_shutdown_executor)


async def ping_async(ip: str, timeout_ms: int = 500) -> Optional[dict]:
    """异步版 ``ping()``；任何失败都返回 None（交给调用方回退子进程）。"""
    loop = asyncio.get_running_loop()
    try:
        return await loop.run_in_executor(_EXECUTOR, ping, ip, timeout_ms)
    except (RuntimeError, asyncio.CancelledError):
        raise
    except Exception:
        return None
