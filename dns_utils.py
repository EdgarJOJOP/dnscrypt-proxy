"""
DNS 响应工具函数
- AAAA (IPv6) 优先于 A (IPv4) 排序
- 安全实现：只交换连续 A/AAAA 段内的顺序，不移动 CNAME/SOA/NS 等非地址记录
- 本机 IPv6 可用性探测（决定上游/权威是否优先用 IPv6）
"""

import ipaddress
import socket
from typing import NamedTuple, Optional

import dns.message
import dns.name
import dns.rdatatype
import dns.flags
import dns.rcode
import dns.rrset
import dns.rdtypes.ANY.OPT
import dns.wire

# 本机是否存在全局 IPv6 地址（进程内缓存；网络变化后可 reset_ipv6_probe()）
_HAS_GLOBAL_IPV6: Optional[bool] = None


class QueryFields(NamedTuple):
    """轻量解析出的查询关键字段（不构造 Message）"""
    qid: int
    flags: int
    qname: dns.name.Name
    rdtype: int
    rdclass: int
    do_bit: bool
    cd_bit: bool
    payload: int = 0      # OPT CLASS（EDNS payload size），无 OPT 时为 0
    edns_ttl: int = 0     # OPT TTL（含 EDNS version 与 DO 位），无 OPT 时为 0


def parse_query_fields(data: bytes) -> Optional[QueryFields]:
    """轻量查询解析：只取 header + question + OPT(DO 位)，不构造 Message。

    四个前端进入热路径时只需要这些字段（缓存键/过滤/日志/ID 回填），而
    ``dns.message.from_wire`` 实测约 55µs——它要构造 Message、解析 EDNS
    options、遍历 section、包装 TSIG 等，对普通客户端查询是纯浪费。这里用
    dnspython 自己的 ``dns.wire.Parser`` 只读需要的字段，实测约 20µs。

    快路径只覆盖常规形态：QDCOUNT=1、无 answer/authority、至多 1 条 OPT。
    任何非常规/畸形包（多问题、带 TSIG、压缩指针异常、截断）返回 None，
    调用方回退 ``from_wire``，语义与异常处理保持不变。
    """
    try:
        n = len(data)
        if n < 12:
            return None
        qid = (data[0] << 8) | data[1]
        flags = (data[2] << 8) | data[3]
        qd = (data[4] << 8) | data[5]
        an = (data[6] << 8) | data[7]
        ns = (data[8] << 8) | data[9]
        ar = (data[10] << 8) | data[11]
        if qd != 1 or an != 0 or ns != 0 or ar > 1:
            return None
        parser = dns.wire.Parser(data)
        parser.get_bytes(12)
        qname = dns.name.from_wire_parser(parser)
        rdtype = parser.get_uint16()
        rdclass = parser.get_uint16()
        do_bit = False
        payload = 0
        edns_ttl = 0
        if ar == 1:
            # 附加记录必须是 OPT（TSIG/SIG(0) 等一律回退完整解析）
            optname = dns.name.from_wire_parser(parser)
            if optname != dns.name.root:
                return None
            otype = parser.get_uint16()
            oclass = parser.get_uint16()
            ottl = parser.get_uint32()
            olen = parser.get_uint16()
            parser.get_bytes(olen)
            if otype != dns.rdatatype.OPT:
                return None
            # RFC 6891 §6.1.4：DO 位是 OPT TTL 的最高位
            do_bit = bool(ottl & 0x8000)
            payload = oclass
            edns_ttl = ottl
        return QueryFields(qid, flags, qname, rdtype, rdclass, do_bit,
                           bool(flags & dns.flags.CD), payload, edns_ttl)
    except Exception:
        return None


_OPT_RDATA_CACHE: dict = {}


def parse_query_message(data: bytes) -> dns.message.Message:
    """轻量构造查询 Message（只含 header/question/OPT），失败回退 from_wire。

    用于把四个前端的入口从 ``dns.message.from_wire``（约 55-60µs）换成
    "只解析必要字段 + 构造最小 Message"（约 30µs），而**不改变前端其余
    代码**：``query.question[0]``、``query.id``、``query.edns``、
    ``make_response(query)`` 等用法保持不变。

    与 from_wire 的差异只在 EDNS options（cookie/padding 等）不再解析——
    四个前端都不使用 query.options（make_response 也不复制 options），
    因此对行为无影响；非常规包（多 question/TSIG/非 OPT 附加/截断）走
    from_wire，语义与异常处理完全不变。
    """
    fields = parse_query_fields(data)
    if fields is None:
        return dns.message.from_wire(data)
    msg = dns.message.Message(fields.qid)
    msg.flags = fields.flags
    msg.question.append(
        dns.rrset.RRset(fields.qname, fields.rdclass, fields.rdtype))
    if fields.payload:
        # OPT 的 CLASS = payload size，TTL 含 EDNS version + DO 位。
        # OPT rdata 不可变，按 payload 缓存（构造一次约 7.6µs，命中后 0）。
        rd = _OPT_RDATA_CACHE.get(fields.payload)
        if rd is None:
            rd = dns.rdtypes.ANY.OPT.OPT(
                fields.payload, dns.rdatatype.OPT, ())
            if len(_OPT_RDATA_CACHE) < 128:
                _OPT_RDATA_CACHE[fields.payload] = rd
        opt = dns.rrset.RRset(dns.name.root, fields.payload,
                              dns.rdatatype.OPT)
        opt.ttl = fields.edns_ttl
        opt.items = {rd: None}
        msg.opt = opt
    return msg


def has_global_ipv6() -> bool:
    """本机是否存在**全局** IPv6 地址（能出公网），结果进程内缓存

    为什么不用 UDP connect 探测路由：Windows 上「有 IPv6 默认路由但实际不通」
    （运营商未下发前缀 / 防火墙丢弃 v6）非常常见，UDP connect 不会失败，
    于是「IPv6 优先」会退化成「每次先白等一个超时」。这里直接检查接口地址：
    只有存在全局单播地址（非回环 / 非链路本地 / 非 ULA / 非文档地址）才认为
    可用 IPv6；否则调用方应只用 IPv4。
    """
    global _HAS_GLOBAL_IPV6
    if _HAS_GLOBAL_IPV6 is not None:
        return _HAS_GLOBAL_IPV6
    ok = False
    try:
        try:
            import psutil
            ifaces = psutil.net_if_addrs()
        except Exception:
            ifaces = {}
        for _name, addrs in ifaces.items():
            for addr in addrs:
                if addr.family != socket.AF_INET6 or not addr.address:
                    continue
                raw = str(addr.address).split("%", 1)[0]
                try:
                    ip = ipaddress.ip_address(raw)
                except ValueError:
                    continue
                if ip.is_global:
                    ok = True
                    break
            if ok:
                break
    except Exception:
        ok = False
    _HAS_GLOBAL_IPV6 = ok
    return ok


def reset_ipv6_probe() -> None:
    """网络变化（网卡启停 / VPN 切换 / 重新拨号）后重新探测 IPv6 可用性"""
    global _HAS_GLOBAL_IPV6
    _HAS_GLOBAL_IPV6 = None


# 连通性探测目标：**跨族并发**——同时问一个 IPv6 根和一个 IPv4 根。
# v4 根在这里不是"兜底"，而是对照：用来区分「IPv6 不通」与「整体断网」。
_PROBE_V6_TARGET = "2001:7fd::1"     # k.root-servers.net (IPv6)
_PROBE_V4_TARGET = "192.5.5.241"     # f.root-servers.net (IPv4)


def probe_ipv6_path(timeout: float = 0.8) -> tuple:
    """跨族并发探测：同时向一个 IPv6 根和一个 IPv4 根发真实 DNS 查询

    返回 ``(v6_ok, v4_ok)``：
      - ``v6_ok``：IPv6 根有应答 → IPv6 真的能出网，可以用"IPv6 优先"；
      - ``v4_ok``：IPv4 根有应答 → 网络本身正常，仅作为对照。

    为什么要 v4 对照：只看 v6 超时无法区分「IPv6 不通」和「整台机器断网」，
    两者应给出不同的日志与处置（前者降级为纯 IPv4 继续服务，后者说明网络异常）。
    两台并发发出，总耗时最多 ``timeout`` 秒，只在启动/重探时调用一次。
    """
    import concurrent.futures as _futures

    import dns.message
    import dns.query
    import dns.rdatatype

    try:
        q = dns.message.make_query(".", dns.rdatatype.NS)
    except Exception:
        return (False, False)

    def _one(server: str) -> bool:
        try:
            r = dns.query.udp(q, server, timeout=timeout, ignore_unexpected=True)
            return r is not None and len(r.answer) > 0
        except Exception:
            return False

    try:
        with _futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_v6 = pool.submit(_one, _PROBE_V6_TARGET)
            f_v4 = pool.submit(_one, _PROBE_V4_TARGET)
            return (bool(f_v6.result()), bool(f_v4.result()))
    except Exception:
        return (False, False)


def ipv6_dns_reachable(timeout: float = 0.8) -> bool:
    """IPv6 是否真的能出网（等价于 ``probe_ipv6_path()[0]``）"""
    return probe_ipv6_path(timeout)[0]


def reorder_answer_aaaa_first(msg):
    """
    将 DNS 响应消息的 Answer section 中 AAAA (IPv6) 记录排在 A (IPv4) 前面。

    安全策略：只交换连续 A/AAAA 段内的顺序，
    CNAME、SOA、NS 等非地址记录保持原位不变。
    原地修改 msg.answer 列表。
    """
    if not msg.answer or len(msg.answer) < 2:
        return

    # 找到第一个和最后一个 A/AAAA 记录的位置
    first_aa = -1
    last_aa = -1
    for i, rrset in enumerate(msg.answer):
        if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            if first_aa == -1:
                first_aa = i
            last_aa = i

    # 如果没有 A 和 AAAA，或只有一个 A/AAAA，无需排序
    if first_aa < 0 or first_aa == last_aa:
        return

    # 检查范围内是否同时有 AAAA 和 A
    has_aaaa = any(
        rrset.rdtype == dns.rdatatype.AAAA
        for rrset in msg.answer[first_aa:last_aa + 1]
    )
    has_a = any(
        rrset.rdtype == dns.rdatatype.A
        for rrset in msg.answer[first_aa:last_aa + 1]
    )
    if not has_aaaa or not has_a:
        return

    # 范围内按类型分组重建（见下方 reordered）；这里只判断"两者都有"才值得重排

    # 构建新 answer：范围外的保持原位，范围内**只把 AAAA 块整体前移**，
    # 其余 RRset（A、RRSIG、HTTPS…）保持原相对顺序。
    #
    # 修复：早期版本用 `aaaa_in_range + a_in_range` 重建区间，只保留 A/AAAA，
    # 区间内的其它 RRset 会被**直接丢弃**。带 DO=1 的应答形如
    # [A, RRSIG(A), AAAA, RRSIG(AAAA)]，重排后变成 [AAAA, A]——两个 RRSIG
    # 都被静默剥离，下游（浏览器安全 DNS / 其它校验器）验签必然失败。
    range_items = list(msg.answer[first_aa:last_aa + 1])
    reordered = [rrset for rrset in range_items
                 if rrset.rdtype == dns.rdatatype.AAAA]
    reordered += [rrset for rrset in range_items
                  if rrset.rdtype != dns.rdatatype.AAAA]
    new_answer = (
        list(msg.answer[:first_aa])
        + reordered
        + list(msg.answer[last_aa + 1:])
    )
    # 防御：RRset 数量必须不变，否则说明重排逻辑漏项 → 放弃重排
    if len(new_answer) != len(msg.answer):
        return

    if msg.answer != new_answer:
        msg.answer.clear()
        msg.answer.extend(new_answer)


def sort_dns_response_wire(wire_bytes):
    """
    对 DNS 响应 wire bytes 进行 AAAA 优先排序。
    使用安全策略：只交换连续 A/AAAA 段内的顺序。
    失败时返回原始 bytes（不中断服务）。
    """
    if not wire_bytes:
        return wire_bytes
    try:
        msg = dns.message.from_wire(wire_bytes)
        reorder_answer_aaaa_first(msg)
        return msg.to_wire()
    except Exception:
        return wire_bytes


def set_response_id(wire_bytes: bytes, new_id: int) -> bytes:
    """零解析改写 DNS 响应的 ID（header 前 2 字节）。

    为什么不用 ``from_wire → 改 id → to_wire``：四个前端都要在返回前做一次
    ID 回填（DoH/DoQ 上游按 RFC 8484/9250 用 ID=0 提问，响应 ID 必须改回
    客户端查询的 ID），完整解析+重新序列化一条普通响应实测约 370µs，而 header
    的 ID 是固定偏移的 2 字节，直接替换在协议上完全等价（不动任何 section，
    也不改变报文长度）。对 ID 已正确的响应幂等（返回原对象，零拷贝）。
    """
    if not wire_bytes or len(wire_bytes) < 2:
        return wire_bytes
    try:
        nid = int(new_id) & 0xFFFF
        if wire_bytes[0] == (nid >> 8) and wire_bytes[1] == (nid & 0xFF):
            return wire_bytes
        return bytes((nid >> 8, nid & 0xFF)) + wire_bytes[2:]
    except Exception:
        return wire_bytes


def enable_tcp_nodelay(writer) -> bool:
    """对 asyncio StreamWriter 的 TCP 套接字开启 TCP_NODELAY（禁用 Nagle）。

    为什么重要：DNS 查询/响应都是几十字节的小包。Nagle 算法会把小包攒到
    ACK 或满 MSS 才发，Linux 默认开启时单次 TCP DNS 查询可能平白多等
    40ms（经典 delay-ACK 交互）；Windows 默认行为不一。服务端与客户端两侧
    都显式设置 TCP_NODELAY 后，小包立即发送，TCP/DoT 的延迟可预期。
    失败（非 TCP / 套接字已关闭）只返回 False，不影响服务。
    """
    try:
        sock = writer.get_extra_info("socket")
        if sock is None:
            return False
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return True
    except Exception:
        return False


# ============================================================
# 拦截应答统一构造（NXDOMAIN + SOA）
# ============================================================

# 合成 SOA 使用的域：blocked.invalid. 按 RFC 6761 保留，不会被误解析到真实域。
BLOCK_SOA_MNAME = "blocked.invalid."
BLOCK_SOA_RNAME = "hostmaster.blocked.invalid."
# SOA 的 refresh / retry / expire 与 AdGuard Home 的负应答字段一致。
BLOCK_SOA_REFRESH = 3600
BLOCK_SOA_RETRY = 600
BLOCK_SOA_EXPIRE = 86400
_MAX_TTL = 0xFFFFFFFF

# 拦截应答的缺省 TTL（仅在拿不到 config.cache_max_ttl 时兜底；正常路径
# 跟随 cache.max_ttl，见 make_block_response 的 TTL 说明）。
DEFAULT_BLOCK_TTL = 60
# 兼容旧名（历史调用点）
DEFAULT_BLOCK_NEGATIVE_TTL = DEFAULT_BLOCK_TTL


def normalize_block_ttl(value, default=DEFAULT_BLOCK_TTL):
    """把配置里的拦截 TTL 归一化为合法的 SOA TTL/MINIMUM。

    - None / 0 / 负数 / 非整数 / 超出 32 位 → default（60）；
    - 合法值原样返回（字符串数字也接受，兼容 YAML 里写成 "3600"）。

    为什么不在调用点各自 `int(... or 60)`：原实现里负数会让
    `dns.rrset.from_text` 抛异常并被静默吞掉，结果是“配置写了负数时
    所有入口都悄悄丢掉 SOA、客户端立刻重试”，而且各入口难以保持一致。
    """
    try:
        ttl = int(value)
    except (TypeError, ValueError):
        return default
    if ttl <= 0 or ttl > _MAX_TTL:
        return default
    return ttl


# 兼容旧名
normalize_block_negative_ttl = normalize_block_ttl


def make_block_response(query, config=None, *, negative_ttl=None):
    """构造“被过滤规则拦截”的统一 DNS 应答：NXDOMAIN + 合成 SOA。

    四个前端（plain / DoH / DoT / DoQ）以及 main 的缓存清扫必须返回完全
    相同的拦截形态；此前这段代码在 5 处各自复制了一份，改一处漏三处会
    直接导致“某个入口返回空 NXDOMAIN、客户端立刻重试”的重试风暴。

    形态与 AdGuard Home 的 ``blocking_mode=nxdomain`` 对齐：

    - ``rcode = NXDOMAIN``；
    - ``RA=1``（本机是递归服务端，RFC 1035 §4.1.1）；
    - authority 附一条 SOA：owner=查询名，MNAME=blocked.invalid.，
      RNAME=hostmaster.blocked.invalid.，``MINIMUM = TTL = cache.max_ttl``。
      没有 SOA 时客户端（浏览器 / B 站客户端）会立刻重试。

    TTL 策略（**明知违反 RFC，故意这么做**）：
      - 拦截应答的 SOA TTL / MINIMUM 取 ``cache.max_ttl``（默认 3600），
        而不是 ``cache.negative_ttl``（默认 60）。
      - 这**直接违反 RFC 2181 §5.1**（"TTL 不得增加"）：权威侧给的
        negative_ttl 是 60，我们对外宣告 3600；也**偏离 RFC 2308 §5** 的
        负缓存时长语义（客户端按 min(SOA.TTL, SOA.MINIMUM) 缓存，我们
        人为把它抬到 max_ttl）。注释里不再把它包装成"非标准扩展"——
        它就是违反，记录在此以免后来者误以为是合规行为。
      - 为什么明知违反还要做：被拦域名（广告/追踪/恶意）会被浏览器/系统
        解析器以 1-2 秒的节奏反复重试；TTL=60 意味着每分钟都要重新构造
        NXDOMAIN+SOA 并写缓存，前端重试风暴会挤占事件循环。抬到 max_ttl
        后客户端按"域名不存在"缓存更久，服务端重复构造显著减少。
      - 安全补偿：规则放宽（删规则 / 加 ``@@`` 例外 / hosts 白名单）时，
        ``_sweep_cache_after_filter_load`` 按条目的 blocked 标记精确清理，
        不会让客户端被旧拦截结果挡到 TTL 到期。
      - hosts 自定义映射（``hosts.enabled: true`` 且带 IP）不走本函数，
        仍按映射自身的 TTL（3600）返回，不受此策略影响。

    与 0.0.0.0/:: 方案的区别：不返回任何地址，客户端按“域名不存在”处理，
    不会去连 0.0.0.0 反复重试（实测 0.0.0.0 会让 data.bilibili.com 一次
    会话被拦 1.8 万次）。

    Args:
        query: 原始查询 ``dns.message.Message``（可以是无 question 的畸形包）。
        config: 可选配置对象；优先读 ``cache_max_ttl``，缺失时退回
            ``cache_negative_ttl``。
        negative_ttl: 显式 TTL，优先于 config（主要供测试 / 调用方覆盖）。

    Returns:
        新的 ``dns.message.Message``；调用方可直接 ``to_wire()`` 或写缓存。
    """
    response = dns.message.make_response(query)
    response.set_rcode(dns.rcode.NXDOMAIN)
    response.flags |= dns.flags.RA

    if negative_ttl is None:
        if config is not None:
            # 优先 cache.max_ttl（默认 3600）；旧配置对象退化为
            # cache_negative_ttl（60）。
            negative_ttl = (getattr(config, "cache_max_ttl", None)
                            or getattr(config, "cache_negative_ttl", None))
    ttl = normalize_block_ttl(negative_ttl)

    # 没有 question 的畸形查询（QTYPE 缺失 / 头部损坏）仍返回 NXDOMAIN，
    # 只是不附 SOA——绝不在这里抛异常，否则前端会把它变成 SERVFAIL，
    # 反而让客户端重试。
    try:
        question = query.question[0]
    except (IndexError, AttributeError):
        return response

    try:
        response.authority.append(dns.rrset.from_text(
            question.name, ttl, "IN", "SOA",
            "%s %s 1 %d %d %d %d" % (
                BLOCK_SOA_MNAME, BLOCK_SOA_RNAME,
                BLOCK_SOA_REFRESH, BLOCK_SOA_RETRY,
                BLOCK_SOA_EXPIRE, ttl,
            ),
        ))
    except Exception:
        # 极端情况下（owner 名非法）退化为“只有 NXDOMAIN 无 SOA”，
        # 保证拦截本身不失败。
        pass
    return response

