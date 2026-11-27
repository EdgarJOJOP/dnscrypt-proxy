"""
ECH-enabled DoH 解析器
使用 OpenSSL 4.0 + ctypes 实现真正的 ECH (Encrypted Client Hello) 支持。

原理：
  - 通过 ctypes 直接加载 OpenSSL 4.0 DLL（libssl-4-x64.dll）
  - 使用 SSL_set1_ech_config_list() 设置 ECHConfigList
  - 使用内存 BIO + asyncio 实现非阻塞 TLS
  - HTTP/1.1 POST (application/dns-message) 做 DoH 查询

当 OpenSSL 4.0 DLL 不可用时，创建此解析器会记录警告并标记不可用，
不会影响已有 DoH 解析器的正常运行。
"""

import asyncio
import logging
import ssl as py_ssl
from typing import Optional

from resolvers.base import BaseResolver
from crypto.ech_fetcher import ECHConfigFetcher
from crypto.openssl_ctypes import OpenSSL4Wrapper

logger = logging.getLogger("dns-proxy.resolver.ech_doh")


class ECHDoHResolver(BaseResolver):
    """DoH 解析器（通过 OpenSSL 4.0 ctypes 实现 ECH）

    每次建立连接前通过 ECHConfigFetcher 获取最新的 ECHConfigList，
    支持 Cloudflare 等动态刷新 ECH 公钥的服务器。
    """

    def __init__(self, url: str, timeout: float = 5.0,
                 ech_fetcher: Optional[ECHConfigFetcher] = None,
                 openssl_wrapper: Optional[OpenSSL4Wrapper] = None,
                 ca_path: Optional[str] = None,
                 ciphers: Optional[str] = None,
                 connect_ips: Optional[list] = None, concurrency: int = 100):
        super().__init__(url, timeout, concurrency=concurrency)
        self.url = url
        self._ech_fetcher = ech_fetcher
        self._openssl = openssl_wrapper
        self._ca_path = ca_path
        self._ciphers = ciphers
        self._connect_ips = connect_ips or []

        # 解析 URL（正确支持 IPv6 地址，含方括号表示法）
        rest = url.replace("https://", "")
        host_part = rest.split("/")[0]
        # [IPv6]:port 格式
        if host_part.startswith("["):
            raw_host, sep, port_part = host_part.partition("]")
            self._hostname = raw_host[1:]  # 去掉前导 [
            self._port = int(port_part.lstrip(":")) if port_part.lstrip(":") else 443
        elif host_part.count(":") > 1:
            # 裸 IPv6 地址，无端口
            self._hostname = host_part
            self._port = 443
        elif ":" in host_part:
            self._hostname = host_part.split(":")[0]
            self._port = int(host_part.split(":")[1])
        else:
            self._hostname = host_part
            self._port = 443
        self._path = "/" + "/".join(rest.split("/")[1:]) if "/" in rest else "/dns-query"

        if self._connect_ips:
            logger.info("ECHDoH %s 使用 bootstrap IP: %s", url, ", ".join(self._connect_ips[:4]))

        # 检查是否可用
        if self._openssl is None or not self._openssl.available:
            self._available = False
            logger.warning("ECHDoH %s: OpenSSL 4.0 不可用，ECH DoH 解析器禁用", url)
        elif self._ech_fetcher is None or not self._ech_fetcher.enabled:
            self._available = False
            logger.warning("ECHDoH %s: 未配置 ECHConfigFetcher，ECH DoH 解析器禁用", url)
        else:
            self._available = True
            logger.info("ECHDoH %s: ECH DoH 解析器就绪 (fetcher=%s)",
                        url, self._ech_fetcher._config_str[:48] if hasattr(self._ech_fetcher, '_config_str') else "yes")

    @property
    def available(self) -> bool:
        return self._available

    async def resolve(self, query_bytes: bytes) -> Optional[bytes]:
        """通过 DoH (ECH TLS) 执行 DNS 查询

        通过 bootstrap IP 直连上游（绕过系统 DNS 自引用 127.0.0.1）。
        """
        if not self._available:
            return None

        reader = None
        writer = None
        ssl_ptr = None
        ctx_ptr = None
        bio_in = None
        bio_out = None

        # 构建连接目标列表：hostname 优先，bootstrap IP 作为 fallback
        connect_targets = [self._hostname]
        if self._connect_ips:
            for ip in self._connect_ips:
                if ip != self._hostname:
                    connect_targets.append(ip)

        async with self._semaphore:
            last_error = None
            for target in connect_targets:
                try:
                    # 0. 获取最新的 ECHConfigList（每次连接刷新，fetcher 内部有缓存）
                    ech_config = await self._ech_fetcher.get_config()
                    if not ech_config:
                        continue
                        return None
                    # 诊断: ECHConfigList 格式 = [2byte总长][2byte版本][2byte内容长]...
                    if len(ech_config) >= 6:
                        _ver = int.from_bytes(ech_config[2:4], 'big')
                        logger.debug("ECHDoH %s: ECHConfig version=0x%04x len=%d",
                                     self.url, _ver, len(ech_config))
                    else:
                        logger.warning("ECHDoH %s: ECHConfig 过短 (%d bytes)", self.url, len(ech_config))

                    # 1. 建立 ECH TLS 连接（使用 target 直连，绕过系统 DNS）
                    try:
                        reader, writer, ssl_ptr, ctx_ptr, bio_in, bio_out = \
                            await self._openssl.connect_ech(
                                host=self._hostname,
                                port=self._port,
                                server_hostname=self._hostname,
                                ech_config=ech_config,
                                ca_path=self._ca_path,
                                ciphers=self._ciphers,
                                timeout=self.timeout,
                                connect_ip=target if target != self._hostname else None,
                            )
                    except ConnectionError as e:
                        # ECH 严格模式：ECH 失败（服务器拒绝 / 不支持 / 状态
                        # 非 SUCCESS）**绝不降级**。旧实现在这里回退到
                        # "Python SSL 无 ECH + HTTP/1.1"，等于把 SNI 明文泄露
                        # 并接受 HTTP/1.1，与项目安全策略（严格 TLS1.3、禁用
                        # HTTP/1.1、ECH fail-closed）直接冲突。
                        logger.warning("ECHDoH %s: ECH 连接失败，按严格策略拒绝"
                                       "（不降级到无 ECH/HTTP1）: %s", self.url, e)
                        raise
                    # 2. HTTP/2 请求（ALPN 已由 OpenSSL wrapper 硬校验为 h2）
                    #    项目策略禁用 HTTP/1.1：这里只发送 HTTP/2 帧，不再
                    #    拼接 "POST /dns-query HTTP/1.1" 文本请求。
                    dns_response = await self._h2_exchange(
                        ssl_ptr, bio_in, bio_out, reader, writer,
                        self._path, self._hostname, query_bytes)
                    if dns_response is None:
                        logger.debug("ECHDoH %s (%s) HTTP/2 响应为空，切换到下一地址",
                                     self.url, target)
                        continue
                    logger.info("ECHDoH %s 查询成功 (ECH+h2)", self.url)
                    return dns_response

                except asyncio.TimeoutError as e:
                    last_error = e
                    if len(connect_targets) > 1:
                        logger.debug("ECHDoH %s (%s) 超时，切换到下一地址", self.url, target)
                    continue
                except ConnectionError as e:
                    last_error = e
                    if len(connect_targets) > 1:
                        logger.debug("ECHDoH %s (%s) 连接错误，切换到下一地址", self.url, target)
                    continue
                except Exception as e:
                    last_error = e
                    if len(connect_targets) > 1:
                        logger.debug("ECHDoH %s (%s) 失败: %s，切换到下一地址", self.url, target, e)
                    continue
                finally:
                    if ssl_ptr and self._openssl:
                        self._openssl.destroy(ssl_ptr, ctx_ptr, writer)
                    elif writer:
                        try:
                            writer.close()
                        except Exception as e:
                            logger.debug("ECH DoH writer 关闭异常: %s", e)
                    # 重置变量防止在下一轮循环中被错误使用
                    ssl_ptr = None
                    ctx_ptr = None
                    bio_in = None
                    bio_out = None
                    reader = None
                    writer = None

        # 所有地址都失败（for 循环结束但未 return）
        if isinstance(last_error, asyncio.TimeoutError):
            logger.debug("ECHDoH %s:%d 全部超时 (timeout=%s)", self._hostname, self._port, self.timeout)
        elif isinstance(last_error, ConnectionError):
            logger.debug("ECHDoH %s:%d 全部连接失败: %s", self._hostname, self._port, last_error)
        elif last_error:
            logger.debug("ECHDoH %s:%d 全部失败: %s [%s]", self._hostname, self._port, last_error, type(last_error).__name__)
        return None

    async def _flush_h2(self, conn, ssl_ptr, bio_out, writer):
        """把 H2Connection 待发送的帧加密写出"""
        data = conn.data_to_send()
        if data:
            await self._openssl.ech_write(ssl_ptr, bio_out, writer, data)

    async def _h2_exchange(self, ssl_ptr: int, bio_in: int, bio_out: int,
                           reader: asyncio.StreamReader,
                           writer: asyncio.StreamWriter,
                           path: str, host: str,
                           query: bytes) -> Optional[bytes]:
        """在 ECH TLS 流上执行一次 HTTP/2 POST（RFC 9113 + RFC 8484）。

        为什么不再用 HTTP/1.1：项目策略明确禁用 HTTP/1.1（无头部压缩、易被
        中间盒指纹/降级，且用户要求"拒绝任何明文语义"）。OpenSSL wrapper 已
        把 ALPN 硬校验为 h2，这里用 h2 库手工驱动帧。
        """
        from h2.config import H2Configuration
        from h2.connection import H2Connection
        from h2.events import (DataReceived, ResponseReceived, StreamEnded,
                               StreamReset)

        conn = H2Connection(H2Configuration(client_side=True,
                                            header_encoding="utf-8"))
        conn.initiate_connection()
        await self._flush_h2(conn, ssl_ptr, bio_out, writer)

        sid = conn.get_next_available_stream_id()
        conn.send_headers(sid, [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", host),
            (":path", path),
            ("content-type", "application/dns-message"),
            ("accept", "application/dns-message"),
            ("content-length", str(len(query))),
        ], end_stream=False)
        conn.send_data(sid, query, end_stream=True)
        await self._flush_h2(conn, ssl_ptr, bio_out, writer)

        status = None
        body = bytearray()
        ended = False
        while not ended:
            chunk = await self._openssl.ech_read(
                ssl_ptr, bio_in, bio_out, reader, writer, self.timeout)
            if not chunk:
                break
            for ev in conn.receive_data(chunk):
                if isinstance(ev, ResponseReceived):
                    status = dict(ev.headers).get(":status")
                elif isinstance(ev, DataReceived):
                    body += ev.data
                    conn.acknowledge_received_data(
                        ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, StreamEnded):
                    if ev.stream_id == sid:
                        ended = True
                elif isinstance(ev, StreamReset):
                    logger.debug("ECHDoH %s: H2 stream reset (code=%s)",
                                 self.url, getattr(ev, "error_code", "?"))
                    return None
            await self._flush_h2(conn, ssl_ptr, bio_out, writer)

        if status is not None and str(status) != "200":
            logger.debug("ECHDoH %s: H2 状态码 %s", self.url, status)
            return None
        return bytes(body) if body else None

    async def close(self):
        """ECHDoH 解析器无需额外清理"""
        pass

    async def reset_connections(self):
        """重置连接（下次查询会自动新建）"""
        logger.debug("ECHDoH %s: 连接已重置", self.url)
