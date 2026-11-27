"""
OpenSSL 4.0 ctypes 封装层
提供对 OpenSSL 4.0 DLL 的直接 ctypes 调用，支持 ECH (Encrypted Client Hello)。
仅用于加密 DNS 解析器的 TLS 连接（不需要 Python ssl 模块的 ECH 支持）。

设计：
  - 使用 ctypes 加载 libssl-4 / libcrypto-4 DLL
  - 使用 OpenSSL 内存 BIO 实现非阻塞 TLS
  - 与 asyncio 集成（StreamReader/StreamWriter）
  - 通过 SSL_set1_ech_config_list() 设置 ECHConfigList
"""

import asyncio
import ctypes
import ctypes.util
import logging
import os
from typing import Optional, Tuple

logger = logging.getLogger("dns-proxy.crypto.openssl4")


# OpenSSL 函数返回/错误常量
SSL_ERROR_NONE = 0
SSL_ERROR_SSL = 1
SSL_ERROR_WANT_READ = 2
SSL_ERROR_WANT_WRITE = 3
SSL_ERROR_SYSCALL = 5
SSL_ERROR_ZERO_RETURN = 6

SSL_VERIFY_PEER = 1
SSL_VERIFY_FAIL_IF_NO_PEER_CERT = 2
SSL_VERIFY_CLIENT_ONCE = 4

# TLS protocol version options (SSL_OP_BIT(n) = 1 << n)
SSL_OP_NO_SSLv3 = 1 << 25       # 0x02000000
SSL_OP_NO_TLSv1 = 1 << 26       # 0x04000000
SSL_OP_NO_TLSv1_2 = 1 << 27     # 0x08000000
SSL_OP_NO_TLSv1_1 = 1 << 28     # 0x10000000

# TLS 版本号（RFC 8446 §4.2.1 / OpenSSL tls1.h）
TLS1_3_VERSION = 0x0304
TLS1_2_VERSION = 0x0303

# SSL_VERIFY_* 模式
SSL_VERIFY_NONE = 0

# X509_V_OK（SSL_get_verify_result 成功值）
X509_V_OK = 0

# SSL_SESS_CACHE_CLIENT（TLS 1.3 session resumption）
SSL_SESS_CACHE_CLIENT = 0x0001

# 强制 ALPN = h2（项目策略：上游加密 DNS 禁用 HTTP/1.1）
ALPN_H2 = b"\x02h2"
# TLS 1.3 密码套件（RFC 8446 标准 AEAD 套件，按强度排序）
TLS13_CIPHERS = (
    "TLS_AES_256_GCM_SHA384:"
    "TLS_CHACHA20_POLY1305_SHA256:"
    "TLS_AES_128_GCM_SHA256"
)
# 只允许椭圆曲线密钥交换（排除 FFDHE；X448/P-521 作为后备）
TLS13_GROUPS = "X25519:P-256:P-384:X448:P-521"
# TLS 1.3 允许的签名算法（RSA 必须是 PSS；禁止 RSA PKCS#1 v1.5 与 SHA-1）
TLS13_SIGALGS = (
    "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:"
    "ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:"
    "rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:"
    "ed25519:ed448"
)

# ECH handshake status (from OpenSSL 4.0 ech.h)
SSL_ECH_STATUS_SUCCESS = 1          # ECH negotiated successfully
SSL_ECH_STATUS_GREASE = 2           # ECH GREASE only
SSL_ECH_STATUS_GREASE_ECH = 3       # GREASEd and got ECH in return
SSL_ECH_STATUS_BACKEND = 4          # ECH backend: saw an ech_is_inner
SSL_ECH_STATUS_FAILED = 0           # Some internal or protocol error
SSL_ECH_STATUS_NOT_TRIED = -101     # ECH was not attempted


class OpenSSL4Wrapper:
    """
    OpenSSL 4.0 ctypes 封装器

    延迟加载 DLL，提供 SSL 连接所需的底层函数。
    通过 hasattr(ssl4, 'available') 检查是否加载成功。
    """

    def __init__(self, dll_dir: Optional[str] = None):
        self._libssl = None
        self._libcrypto = None
        self._available = False
        self._has_openssl_free = False
        # SSL_CTX 复用缓存：{(ca_path, ciphers): ctx_ptr}
        # 每连接新建 CTX 会重复加载 CA（数毫秒）且丢弃 TLS 1.3 session 缓存，
        # ECH 上游在高并发下每次查询都要付这笔开销。
        self._ctx_cache = {}
        self._load(dll_dir)

    @property
    def available(self) -> bool:
        return self._available

    @property
    def ech_supported(self) -> bool:
        """OpenSSL 4.0 是否支持 ECH"""
        return self._available and self._has_ech

    # ── DLL 加载 ──────────────────────────────────────────────────

    def _load(self, dll_dir: Optional[str] = None):
        """尝试加载 OpenSSL 4.0 DLL"""
        # 搜索路径优先级：指定目录 → PATH → 默认名
        ssl_names = ["libssl-4-x64.dll", "libssl-4.dll"]
        crypto_names = ["libcrypto-4-x64.dll", "libcrypto-4.dll"]

        ssl_paths = []
        if dll_dir:
            for name in ssl_names:
                ssl_paths.append(os.path.join(dll_dir, name))
        ssl_paths.extend(ssl_names)

        crypto_paths = []
        if dll_dir:
            for name in crypto_names:
                crypto_paths.append(os.path.join(dll_dir, name))
        crypto_paths.extend(crypto_names)

        # 加载 libssl
        for sp in ssl_paths:
            try:
                self._libssl = ctypes.cdll.LoadLibrary(sp)
                logger.info("OpenSSL 4.0 libssl 已加载: %s", sp)
                break
            except OSError:
                continue
        else:
            logger.warning("无法加载 OpenSSL 4.0 libssl DLL（libssl-4-x64.dll）")
            return

        # 加载 libcrypto
        for cp in crypto_paths:
            try:
                self._libcrypto = ctypes.cdll.LoadLibrary(cp)
                logger.info("OpenSSL 4.0 libcrypto 已加载: %s", cp)
                break
            except OSError:
                continue
        else:
            logger.warning("无法加载 OpenSSL 4.0 libcrypto DLL（libcrypto-4-x64.dll）")
            self._libssl = None
            return

        # 定义所有函数签名
        self._define_functions()
        # 检查初始化是否成功（OPENSSL_init_ssl / SSL_library_init 必须可用）
        if not getattr(self, '_has_init', False):
            logger.error("OpenSSL 4.0 初始化失败，标记为不可用")
            self._libssl = None
            self._libcrypto = None
            return
        self._available = True

    # ── 函数签名定义 ──────────────────────────────────────────────

    def _define_functions(self):
        S = self._libssl
        C = self._libcrypto

        # ── SSL 库初始化 ──
        # OpenSSL 4.0: int OPENSSL_init_ssl(uint64_t opts, const OPENSSL_INIT_SETTINGS *settings)
        # SSL_library_init 在 4.0 中已移除，用 OPENSSL_init_ssl 替代
        if hasattr(S, "OPENSSL_init_ssl"):
            S.OPENSSL_init_ssl.restype = ctypes.c_int
            S.OPENSSL_init_ssl.argtypes = [ctypes.c_uint64, ctypes.c_void_p]
            self._has_init = True
        elif hasattr(S, "SSL_library_init"):
            S.SSL_library_init.restype = ctypes.c_int
            S.SSL_library_init.argtypes = []
            self._has_init = True
        else:
            self._has_init = False
            logger.error("OpenSSL 4.0 DLL 中找不到 SSL_init 函数")
            return

        # void SSL_load_error_strings(void) - 4.0 中可能已移除
        if hasattr(S, "SSL_load_error_strings"):
            S.SSL_load_error_strings.restype = None
            S.SSL_load_error_strings.argtypes = []

        # void OpenSSL_add_all_algorithms(void) - 4.0 中可能已移除
        if hasattr(C, "OpenSSL_add_all_algorithms"):
            C.OpenSSL_add_all_algorithms.restype = None
            C.OpenSSL_add_all_algorithms.argtypes = []

        # ── SSL_CTX ──
        # SSL_CTX *SSL_CTX_new(const SSL_METHOD *method)
        S.SSL_CTX_new.restype = ctypes.c_void_p
        S.SSL_CTX_new.argtypes = [ctypes.c_void_p]

        # void SSL_CTX_free(SSL_CTX *ctx)
        S.SSL_CTX_free.restype = None
        S.SSL_CTX_free.argtypes = [ctypes.c_void_p]

        # const SSL_METHOD *TLS_client_method(void)
        S.TLS_client_method.restype = ctypes.c_void_p
        S.TLS_client_method.argtypes = []

        # int SSL_CTX_load_verify_locations(SSL_CTX *ctx, const char *CAfile, const char *CApath)
        S.SSL_CTX_load_verify_locations.restype = ctypes.c_int
        S.SSL_CTX_load_verify_locations.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]

        # void SSL_CTX_set_verify(SSL_CTX *ctx, int mode, void *callback)
        S.SSL_CTX_set_verify.restype = None
        S.SSL_CTX_set_verify.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]

        # uint64 SSL_CTX_set_options(SSL_CTX *ctx, uint64 options)
        S.SSL_CTX_set_options.restype = ctypes.c_uint64
        S.SSL_CTX_set_options.argtypes = [ctypes.c_void_p, ctypes.c_uint64]

        # int SSL_CTX_set_ciphersuites(SSL_CTX *ctx, const char *str)
        S.SSL_CTX_set_ciphersuites.restype = ctypes.c_int
        S.SSL_CTX_set_ciphersuites.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

        # int SSL_CTX_set_cipher_list(SSL_CTX *ctx, const char *str)
        S.SSL_CTX_set_cipher_list.restype = ctypes.c_int
        S.SSL_CTX_set_cipher_list.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

        # ── TLS 1.3 强制与椭圆曲线套件（2026-11 安全硬化新增）──
        # 注意：SSL_CTX_set_min_proto_version / set1_groups_list / set1_sigalgs_list
        # 在 OpenSSL 头文件里是**宏**（实际调用 SSL_CTX_ctrl），因此 DLL 里
        # 往往没有这些符号。这里两条路都支持：有直接函数就用，没有就 ctrl。
        self._has_min_proto = hasattr(S, "SSL_CTX_set_min_proto_version")
        if self._has_min_proto:
            S.SSL_CTX_set_min_proto_version.restype = ctypes.c_int
            S.SSL_CTX_set_min_proto_version.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self._has_max_proto = hasattr(S, "SSL_CTX_set_max_proto_version")
        if self._has_max_proto:
            S.SSL_CTX_set_max_proto_version.restype = ctypes.c_int
            S.SSL_CTX_set_max_proto_version.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self._has_groups = hasattr(S, "SSL_CTX_set1_groups_list")
        if self._has_groups:
            S.SSL_CTX_set1_groups_list.restype = ctypes.c_int
            S.SSL_CTX_set1_groups_list.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self._has_sigalgs = hasattr(S, "SSL_CTX_set1_sigalgs_list")
        if self._has_sigalgs:
            S.SSL_CTX_set1_sigalgs_list.restype = ctypes.c_int
            S.SSL_CTX_set1_sigalgs_list.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        # long SSL_CTX_ctrl(SSL_CTX *ctx, int cmd, long larg, void *parg)
        # 宏的底层实现；SSL_CTRL_SET_MIN/MAX_PROTO_VERSION=123/124，
        # SSL_CTRL_SET_GROUPS_LIST=92，SSL_CTRL_SET_SIGALGS_LIST=98
        self._has_ctx_ctrl = hasattr(S, "SSL_CTX_ctrl")
        if self._has_ctx_ctrl:
            S.SSL_CTX_ctrl.restype = ctypes.c_long
            S.SSL_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int,
                                       ctypes.c_long, ctypes.c_void_p]
        # int SSL_CTX_set_alpn_protos(SSL_CTX *ctx, const unsigned char *protos, unsigned int len)
        self._has_alpn = hasattr(S, "SSL_CTX_set_alpn_protos")
        if self._has_alpn:
            S.SSL_CTX_set_alpn_protos.restype = ctypes.c_int
            S.SSL_CTX_set_alpn_protos.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint]
        # void SSL_get0_alpn_selected(const SSL *ssl, const unsigned char **data, unsigned int *len)
        self._has_alpn_get = hasattr(S, "SSL_get0_alpn_selected")
        if self._has_alpn_get:
            S.SSL_get0_alpn_selected.restype = None
            S.SSL_get0_alpn_selected.argtypes = [
                ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(ctypes.c_uint)]
        # const char *SSL_get_version(const SSL *ssl)
        self._has_get_version = hasattr(S, "SSL_get_version")
        if self._has_get_version:
            S.SSL_get_version.restype = ctypes.c_char_p
            S.SSL_get_version.argtypes = [ctypes.c_void_p]
        # long SSL_get_verify_result(const SSL *ssl)
        self._has_verify_result = hasattr(S, "SSL_get_verify_result")
        if self._has_verify_result:
            S.SSL_get_verify_result.restype = ctypes.c_long
            S.SSL_get_verify_result.argtypes = [ctypes.c_void_p]
        # int SSL_set1_host(SSL *ssl, const char *hostname)
        self._has_set1_host = hasattr(S, "SSL_set1_host")
        if self._has_set1_host:
            S.SSL_set1_host.restype = ctypes.c_int
            S.SSL_set1_host.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        # int SSL_CTX_set_default_verify_paths(SSL_CTX *ctx)
        self._has_default_paths = hasattr(S, "SSL_CTX_set_default_verify_paths")
        if self._has_default_paths:
            S.SSL_CTX_set_default_verify_paths.restype = ctypes.c_int
            S.SSL_CTX_set_default_verify_paths.argtypes = [ctypes.c_void_p]
        # long SSL_CTX_set_session_cache_mode(SSL_CTX *ctx, long mode)
        self._has_session_mode = hasattr(S, "SSL_CTX_set_session_cache_mode")
        if self._has_session_mode:
            S.SSL_CTX_set_session_cache_mode.restype = ctypes.c_long
            S.SSL_CTX_set_session_cache_mode.argtypes = [ctypes.c_void_p, ctypes.c_long]

        # ── SSL ──
        # SSL *SSL_new(SSL_CTX *ctx)
        S.SSL_new.restype = ctypes.c_void_p
        S.SSL_new.argtypes = [ctypes.c_void_p]

        # void SSL_free(SSL *ssl)
        S.SSL_free.restype = None
        S.SSL_free.argtypes = [ctypes.c_void_p]

        # int SSL_set_fd(SSL *ssl, int fd)
        S.SSL_set_fd.restype = ctypes.c_int
        S.SSL_set_fd.argtypes = [ctypes.c_void_p, ctypes.c_int]

        # void SSL_set_connect_state(SSL *ssl)
        S.SSL_set_connect_state.restype = None
        S.SSL_set_connect_state.argtypes = [ctypes.c_void_p]

        # void SSL_set_bio(SSL *ssl, BIO *rbio, BIO *wbio)
        S.SSL_set_bio.restype = None
        S.SSL_set_bio.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]

        # int SSL_do_handshake(SSL *ssl)
        S.SSL_do_handshake.restype = ctypes.c_int
        S.SSL_do_handshake.argtypes = [ctypes.c_void_p]

        # int SSL_get_error(SSL *ssl, int ret)
        S.SSL_get_error.restype = ctypes.c_int
        S.SSL_get_error.argtypes = [ctypes.c_void_p, ctypes.c_int]

        # int SSL_write(SSL *ssl, const void *buf, int num)
        S.SSL_write.restype = ctypes.c_int
        S.SSL_write.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]

        # int SSL_read(SSL *ssl, void *buf, int num)
        S.SSL_read.restype = ctypes.c_int
        S.SSL_read.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]

        # int SSL_shutdown(SSL *ssl)
        S.SSL_shutdown.restype = ctypes.c_int
        S.SSL_shutdown.argtypes = [ctypes.c_void_p]

        # int SSL_set_tlsext_host_name(SSL *ssl, const char *name) - SNI
        # OpenSSL 4.0 中此函数已移除；ECH 配置中的 public_name 会自动设置 SNI
        self._has_sni_func = hasattr(S, "SSL_set_tlsext_host_name")
        if self._has_sni_func:
            S.SSL_set_tlsext_host_name.restype = ctypes.c_int
            S.SSL_set_tlsext_host_name.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

        # ── ECH ──
        self._has_ech = False
        # int SSL_set1_ech_config_list(SSL *ssl, const uint8_t *ecl, size_t ecl_len)
        if hasattr(S, "SSL_set1_ech_config_list"):
            S.SSL_set1_ech_config_list.restype = ctypes.c_int
            S.SSL_set1_ech_config_list.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
            self._has_ech = True
            logger.info("OpenSSL 4.0 ECH API 可用（SSL_set1_ech_config_list）")
        else:
            logger.warning("OpenSSL 4.0 无 ECH API（SSL_set1_ech_config_list）")

        # ECH 状态查询：OpenSSL 4.0 的正确 API 是
        #   int SSL_ech_get1_status(SSL *s, char **inner_sni, char **outer_sni);
        # 返回状态码。旧实现尝试的 SSL_get_ech_status 在 4.0 DLL 中并不导出
        # （它是头文件宏），导致 _has_ech_status=False → 严格模式会拒绝一切
        # ECH 连接（ECH 实际不可用）。这里改用真正导出的 API。
        self._has_ech_status = False
        if hasattr(S, "SSL_ech_get1_status"):
            S.SSL_ech_get1_status.restype = ctypes.c_int
            S.SSL_ech_get1_status.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_char_p),
                ctypes.POINTER(ctypes.c_char_p)]
            self._has_ech_status = True
            # SSL_ech_get1_status 返回的 SNI 字符串由 OpenSSL strdup 分配，
            # 需要 OPENSSL_free 释放（否则每条 ECH 连接泄漏两个小字符串）。
            self._has_openssl_free = hasattr(C, "OPENSSL_free")
            if self._has_openssl_free:
                C.OPENSSL_free.restype = None
                C.OPENSSL_free.argtypes = [ctypes.c_void_p]
            logger.info("OpenSSL 4.0 ECH 状态 API 可用（SSL_ech_get1_status）")
        elif hasattr(S, "SSL_get_ech_status"):
            # 兼容导出旧名字的构建
            S.SSL_get_ech_status.restype = ctypes.c_int
            S.SSL_get_ech_status.argtypes = [ctypes.c_void_p,
                                             ctypes.POINTER(ctypes.c_int)]
            self._has_ech_status = True

        # ── BIO ──
        # BIO *BIO_new(const BIO_METHOD *type)
        C.BIO_new.restype = ctypes.c_void_p
        C.BIO_new.argtypes = [ctypes.c_void_p]

        # BIO_METHOD *BIO_s_mem(void)
        C.BIO_s_mem.restype = ctypes.c_void_p
        C.BIO_s_mem.argtypes = []

        # int BIO_free(BIO *a)
        C.BIO_free.restype = ctypes.c_int
        C.BIO_free.argtypes = [ctypes.c_void_p]

        # int BIO_read(BIO *b, void *buf, int len)
        C.BIO_read.restype = ctypes.c_int
        C.BIO_read.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]

        # int BIO_write(BIO *b, const void *buf, int len)
        C.BIO_write.restype = ctypes.c_int
        C.BIO_write.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]

        # size_t BIO_ctrl_pending(BIO *b)
        C.BIO_ctrl_pending.restype = ctypes.c_size_t
        C.BIO_ctrl_pending.argtypes = [ctypes.c_void_p]

        # int BIO_flush(BIO *b) - for BIO_s_mem this is a no-op
        try:
            C.BIO_flush.restype = ctypes.c_int
            C.BIO_flush.argtypes = [ctypes.c_void_p]
        except AttributeError:
            pass

        # ── 错误处理 ──
        # unsigned long ERR_get_error(void)
        if hasattr(C, "ERR_get_error"):
            C.ERR_get_error.restype = ctypes.c_ulong
            C.ERR_get_error.argtypes = []
        else:
            logger.warning("OpenSSL 4.0 中找不到 ERR_get_error")

        # char *ERR_error_string(unsigned long e, char *buf)
        if hasattr(C, "ERR_error_string"):
            C.ERR_error_string.restype = ctypes.c_char_p
            C.ERR_error_string.argtypes = [ctypes.c_ulong, ctypes.c_void_p]
        else:
            logger.warning("OpenSSL 4.0 中找不到 ERR_error_string")

        # ── X509 验证 ──
        # X509_VERIFY_PARAM *SSL_CTX_get0_param(SSL_CTX *ctx)
        S.SSL_CTX_get0_param.restype = ctypes.c_void_p
        S.SSL_CTX_get0_param.argtypes = [ctypes.c_void_p]

        # int X509_VERIFY_PARAM_set1_host(X509_VERIFY_PARAM *param, const char *name, size_t namelen)
        C.X509_VERIFY_PARAM_set1_host.restype = ctypes.c_int
        C.X509_VERIFY_PARAM_set1_host.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]

        # ── 初始化 ──
        # OpenSSL 4.0: OPENSSL_init_ssl(0, NULL)，替代已移除的 SSL_library_init
        if hasattr(S, "OPENSSL_init_ssl"):
            S.OPENSSL_init_ssl(0, None)
        elif hasattr(S, "SSL_library_init"):
            S.SSL_library_init()
        else:
            logger.error("无法初始化 OpenSSL（无初始化函数）")
            return

        if hasattr(S, "SSL_load_error_strings"):
            S.SSL_load_error_strings()
        if hasattr(C, "OpenSSL_add_all_algorithms"):
            C.OpenSSL_add_all_algorithms()

    def _get_ssl_error_string(self) -> str:
        """获取 OpenSSL 错误队列中的最新错误（字符串形式）"""
        if not hasattr(self._libcrypto, 'ERR_get_error'):
            return "ERR_get_error 不可用"
        err_code = self._libcrypto.ERR_get_error()
        if err_code == 0:
            return "无 OpenSSL 错误"
        if hasattr(self._libcrypto, 'ERR_error_string'):
            err_str = self._libcrypto.ERR_error_string(err_code, None)
            return f"{err_str} (code={err_code})" if err_str else f"code={err_code}"
        return f"code={err_code}"

    # ── 高层 SSL 连接管理 ──────────────────────────────────────────

    def _bio_new(self) -> int:
        """创建内存 BIO，返回指针"""
        method = self._libcrypto.BIO_s_mem()
        bio = self._libcrypto.BIO_new(method)
        if not bio:
            raise MemoryError("BIO_new 失败")
        return bio

    def _bio_write(self, bio: int, data: bytes):
        """向 BIO 写入数据（从网络接收的数据进入 read BIO）"""
        n = self._libcrypto.BIO_write(bio, data, len(data))
        if n <= 0:
            # 对于内存 BIO，只可能在 OOM 时失败
            logger.warning("BIO_write 返回 %d", n)

    def _bio_read_all(self, bio: int) -> bytes:
        """读取 BIO 中所有待处理数据"""
        pending = self._libcrypto.BIO_ctrl_pending(bio)
        if pending <= 0:
            return b""
        buf = ctypes.create_string_buffer(pending)
        n = self._libcrypto.BIO_read(bio, buf, pending)
        if n > 0:
            return buf.raw[:n]
        return b""

    def _ctx_ctrl(self, ctx: int, cmd: int, larg: int = 0, parg=None) -> bool:
        """SSL_CTX_ctrl 包装（宏型 API 的底层实现）"""
        if not self._has_ctx_ctrl:
            return False
        try:
            return self._libssl.SSL_CTX_ctrl(ctx, cmd, larg, parg) > 0
        except Exception:
            return False

    def _set_proto_versions(self, ctx: int) -> bool:
        """锁定 TLS 1.3（min=max=1.3）。返回是否两项都设置成功。"""
        if self._has_min_proto:
            ok_min = self._libssl.SSL_CTX_set_min_proto_version(
                ctx, TLS1_3_VERSION) == 1
        else:
            ok_min = self._ctx_ctrl(ctx, 123, TLS1_3_VERSION, None)
        if self._has_max_proto:
            ok_max = self._libssl.SSL_CTX_set_max_proto_version(
                ctx, TLS1_3_VERSION) == 1
        else:
            ok_max = self._ctx_ctrl(ctx, 124, TLS1_3_VERSION, None)
        return bool(ok_min and ok_max)

    def _set_groups(self, ctx: int, groups: str) -> bool:
        """设置椭圆曲线群组列表（SSL_CTRL_SET_GROUPS_LIST=92）"""
        buf = ctypes.create_string_buffer(groups.encode("ascii"))
        if self._has_groups:
            return self._libssl.SSL_CTX_set1_groups_list(ctx, buf) == 1
        return self._ctx_ctrl(ctx, 92, 0, buf)

    def _set_sigalgs(self, ctx: int, sigalgs: str) -> bool:
        """设置签名算法列表（SSL_CTRL_SET_SIGALGS_LIST=98）"""
        buf = ctypes.create_string_buffer(sigalgs.encode("ascii"))
        if self._has_sigalgs:
            return self._libssl.SSL_CTX_set1_sigalgs_list(ctx, buf) == 1
        return self._ctx_ctrl(ctx, 98, 0, buf)

    def _create_ssl_ctx(self, ca_path: Optional[str] = None,
                        ciphers: Optional[str] = None) -> int:
        """创建 SSL_CTX：**严格 TLS 1.3 + 椭圆曲线群组 + ALPN=h2**

        2026-11 安全硬化（原实现的问题）：
          1. 只靠 ``SSL_OP_NO_*`` 位禁旧版本——这些位在 OpenSSL 3/4 中对
             TLS 1.3 无效且已废弃，必须用 ``SSL_CTX_set_min/max_proto_version``；
          2. 没有设置密钥交换群组，OpenSSL 默认还包含 FFDHE（非椭圆）；
          3. 没有设置签名算法，TLS 1.3 下应限定 RSA-PSS / ECDSA / EdDSA；
          4. 没有设置 ALPN，服务器可能协商到 HTTP/1.1（项目策略明确禁止）；
          5. ``ca_path`` 为空时只打 warning，不加载任何 CA——连接必然失败但
             错误发生在握手期；现在改为**自动加载 certifi / 系统 CA，全部失败
             就直接拒绝建连**（fail-closed，绝不在未配置信任锚时连接）。

        SSL_CTX 按 ``(ca_path, ciphers)`` 缓存复用：主机名校验走 per-SSL 的
        ``SSL_set1_host``，因此同一 CTX 可以安全服务多个上游域名。缓存释放
        由 ``close()`` 统一完成（``destroy()`` 不再释放共享 CTX）。
        """
        cache_key = (ca_path or "", ciphers or "")
        cached = self._ctx_cache.get(cache_key)
        if cached:
            return cached

        method = self._libssl.TLS_client_method()
        ctx = self._libssl.SSL_CTX_new(method)
        if not ctx:
            raise MemoryError("SSL_CTX_new 失败")

        try:
            # ── 1. 证书链验证（必须）──
            self._libssl.SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, None)

            loaded = False
            if ca_path:
                ca_buf = ctypes.create_string_buffer(ca_path.encode("utf-8"))
                loaded = self._libssl.SSL_CTX_load_verify_locations(
                    ctx, ca_buf, None) == 1
                if not loaded:
                    logger.error("SSL_CTX_load_verify_locations 失败: %s", ca_path)
            else:
                # 未显式配置 CA：优先 certifi（项目依赖），再用系统 CA 路径
                try:
                    import certifi
                    ca_file = certifi.where()
                    ca_buf = ctypes.create_string_buffer(ca_file.encode("utf-8"))
                    loaded = self._libssl.SSL_CTX_load_verify_locations(
                        ctx, ca_buf, None) == 1
                    if loaded:
                        logger.debug("上游 ECH 连接使用 certifi CA: %s", ca_file)
                except Exception as e:
                    logger.debug("加载 certifi CA 失败: %s", e)
                if not loaded and self._has_default_paths:
                    loaded = self._libssl.SSL_CTX_set_default_verify_paths(ctx) == 1
                    if loaded:
                        logger.debug("上游 ECH 连接使用系统默认 CA 路径")

            if not loaded:
                raise ConnectionError(
                    "没有可用的可信 CA（tls.ca_path 为空且 certifi/系统 CA 均不可用）"
                    "，拒绝建立未验证的 TLS 连接")

            # ── 2. 锁死 TLS 1.3 ──
            if self._set_proto_versions(ctx):
                logger.debug("TLS 版本已锁定为 1.3（min=max）")
            else:
                logger.warning("无法设置 TLS 1.3 min/max 版本"
                               "（握手后仍会硬校验版本）")
            # 兼容旧版本：禁用 SSLv3/TLS1.0/1.1/1.2（对 TLS1.2 及以下有效）
            no_mask = (SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1
                       | SSL_OP_NO_TLSv1_2)
            self._libssl.SSL_CTX_set_options(ctx, no_mask)

            # ── 3. TLS 1.3 密码套件（固定 AEAD 三件套）──
            # 注意：tls.ciphers 配置是 TLS 1.2 风格的 OpenSSL 套件串，对
            # TLS 1.3 的 ciphersuites 无效；这里始终用 RFC 8446 标准套件。
            ciphers_buf = ctypes.create_string_buffer(TLS13_CIPHERS.encode("ascii"))
            if self._libssl.SSL_CTX_set_ciphersuites(ctx, ciphers_buf) != 1:
                raise ConnectionError("SSL_CTX_set_ciphersuites 失败（TLS 1.3 套件）")

            # ── 4. 椭圆曲线群组（排除 FFDHE）──
            if self._set_groups(ctx, TLS13_GROUPS):
                logger.debug("TLS 1.3 群组: %s", TLS13_GROUPS)
            elif self._set_groups(ctx, "X25519:P-256:P-384"):
                logger.warning("X448/P-521 群组不可用，已退回 X25519:P-256:P-384")
            else:
                raise ConnectionError("无法设置椭圆曲线群组")

            # ── 5. TLS 1.3 签名算法（RSA-PSS / ECDSA / EdDSA）──
            if not self._set_sigalgs(ctx, TLS13_SIGALGS):
                raise ConnectionError("无法设置 TLS 1.3 签名算法列表")

            # ── 6. ALPN 只声明 h2（禁止 HTTP/1.1）──
            if not self._has_alpn:
                raise ConnectionError("OpenSSL 无 ALPN 支持，拒绝连接（无法禁用 HTTP/1.1）")
            abuf = ctypes.create_string_buffer(ALPN_H2, len(ALPN_H2))
            # 注意：该函数返回 0 表示成功（与其它 OpenSSL 函数相反）
            if self._libssl.SSL_CTX_set_alpn_protos(ctx, abuf, len(ALPN_H2)) != 0:
                raise ConnectionError("SSL_CTX_set_alpn_protos(h2) 失败")

            # ── 7. 客户端 session 缓存（TLS 1.3 resumption，降低重连延迟）──
            if self._has_session_mode:
                self._libssl.SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT)

            self._ctx_cache[cache_key] = ctx
            return ctx
        except Exception:
            try:
                self._libssl.SSL_CTX_free(ctx)
            except Exception:
                pass
            raise

    def _new_ssl(self, ctx: int, server_hostname: str) -> int:
        """创建 SSL 对象：设置 SNI + **证书主机名校验**（per-SSL）"""
        ssl = self._libssl.SSL_new(ctx)
        if not ssl:
            raise MemoryError("SSL_new 失败")

        try:
            name_bytes = server_hostname.encode("utf-8")
            # SNI（OpenSSL 4.0 可能移除；ECH 的 public_name 也会设置）
            if self._has_sni_func:
                name_buf = ctypes.create_string_buffer(name_bytes)
                self._libssl.SSL_set_tlsext_host_name(ssl, name_buf)

            # 证书主机名校验：SSL_CTX_set_verify 只验证链，不验证「证书是否
            # 属于该主机名」。原实现漏了这一步 → 任何受信任 CA 签发的任意
            # 域名证书都能冒充上游（中间人）。必须 per-SSL 设置。
            if not self._has_set1_host:
                raise ConnectionError("OpenSSL 无 SSL_set1_host，无法校验证书主机名")
            host_buf = ctypes.create_string_buffer(name_bytes, len(name_bytes) + 1)
            if self._libssl.SSL_set1_host(ssl, host_buf) != 1:
                raise ConnectionError(
                    "SSL_set1_host 失败（无法启用证书主机名校验）")
            return ssl
        except Exception:
            try:
                self._libssl.SSL_free(ssl)
            except Exception:
                pass
            raise

    def _ssl_write_all(self, ssl: int, data: bytes):
        """SSL_write 全部数据"""
        offset = 0
        while offset < len(data):
            n = self._libssl.SSL_write(
                ssl,
                ctypes.c_char_p(data[offset:]),
                len(data) - offset,
            )
            if n <= 0:
                err = self._libssl.SSL_get_error(ssl, n)
                if err == SSL_ERROR_WANT_READ or err == SSL_ERROR_WANT_WRITE:
                    break  # 需要刷新 BIO
                raise ConnectionError(f"SSL_write 失败 (err={err})")
            offset += n

    async def _flush_bio(self, bio_out: int, writer: asyncio.StreamWriter):
        """将 BIO 输出缓存中的数据通过 writer 发送出去"""
        data = self._bio_read_all(bio_out)
        if data:
            writer.write(data)
            await writer.drain()

    async def _handshake(self, ssl: int, reader: asyncio.StreamReader,
                         writer: asyncio.StreamWriter,
                         bio_in: int, bio_out: int,
                         timeout: float):
        """异步 TLS 握手循环（内存 BIO + asyncio）"""
        while True:
            ret = self._libssl.SSL_do_handshake(ssl)
            if ret == 1:
                # 握手成功，刷新最后的输出
                await self._flush_bio(bio_out, writer)
                return

            err = self._libssl.SSL_get_error(ssl, ret)

            if err == SSL_ERROR_WANT_READ:
                # 1) 刷出待发送的数据
                await self._flush_bio(bio_out, writer)
                # 2) 从网络读取数据
                try:
                    data = await asyncio.wait_for(
                        reader.read(65536), timeout=timeout
                    )
                except asyncio.TimeoutError:
                    raise ConnectionError("TLS 握手超时")
                if not data:
                    raise ConnectionError("TLS 握手时连接关闭")
                # 3) 喂给 read BIO
                self._bio_write(bio_in, data)

            elif err == SSL_ERROR_WANT_WRITE:
                # 刷出待发送数据
                await self._flush_bio(bio_out, writer)

            else:
                err_str = self._get_ssl_error_string()
                logger.debug("TLS 握手错误 (err=%d): %s", err, err_str)
                raise ConnectionError(f"TLS 握手失败 (err={err}: {err_str})")

    def _verify_handshake(self, ssl: int, server_hostname: str,
                          ech_config: bytes):
        """握手后硬校验：TLS 1.3 / 证书链 / ALPN=h2 / ECH 状态（fail-closed）。

        这是"严格 TLS 1.3 + 拒绝明文/HTTP1"策略的最后一道闸：即使前面的
        CTX 配置被 OpenSSL 忽略（版本差异），这里也会拒绝不可接受的连接。
        任何一项不满足都抛 ConnectionError，绝不降级回退。
        """
        # 1) 协议版本必须是 TLS 1.3
        if not self._has_get_version:
            raise ConnectionError("无法读取 TLS 版本（SSL_get_version 不可用）")
        ver = self._libssl.SSL_get_version(ssl)
        if ver != b"TLSv1.3":
            raise ConnectionError(f"TLS 版本不是 1.3（实际 {ver!r}），拒绝连接")

        # 2) 证书链验证结果
        if not self._has_verify_result:
            raise ConnectionError("无法读取证书验证结果")
        vr = self._libssl.SSL_get_verify_result(ssl)
        if vr != X509_V_OK:
            raise ConnectionError(f"证书链验证失败 (X509_V_ERR={vr})")

        # 3) ALPN 必须是 h2（HTTP/1.1 一律拒绝）
        if not self._has_alpn_get:
            raise ConnectionError("无法读取 ALPN 协商结果")
        data = ctypes.c_void_p()
        ln = ctypes.c_uint(0)
        self._libssl.SSL_get0_alpn_selected(
            ssl, ctypes.byref(data), ctypes.byref(ln))
        # 注意：string_at 必须传整数地址（c_void_p.value），直接传 c_void_p
        # 对象会被当成"指向 c_void_p 的指针"，读出野地址导致进程崩溃。
        selected = (ctypes.string_at(data.value, ln.value)
                    if data.value and ln.value else b"")
        if selected != b"h2":
            raise ConnectionError(
                f"ALPN 协商结果不是 h2（{selected!r}），拒绝 HTTP/1.1 连接")

        # 4) ECH 必须真正生效（SUCCESS / GREASE_ECH）；GREASE 与 NOT_TRIED
        #    意味着外部 SNI 已明文发出，按严格策略一律拒绝。
        if ech_config:
            if not self._has_ech:
                raise ConnectionError("OpenSSL 无 ECH API，拒绝连接")
            if not self._has_ech_status:
                raise ConnectionError("无法确认 ECH 状态（DLL 无 ECH 状态 API），"
                                      "拒绝连接")
            if hasattr(self._libssl, "SSL_ech_get1_status"):
                # 注意：该实现的 NULL 参数会返回 0（FAILED），必须传真实
                # char** 指针；get1 语义返回的是 strdup 的字符串，需释放。
                inner = ctypes.c_char_p()
                outer = ctypes.c_char_p()
                st = self._libssl.SSL_ech_get1_status(
                    ssl, ctypes.byref(inner), ctypes.byref(outer))
                for p in (inner, outer):
                    if p.value and getattr(self, "_has_openssl_free", False):
                        try:
                            self._libcrypto.OPENSSL_free(
                                ctypes.cast(p, ctypes.c_void_p))
                        except Exception:
                            pass
            else:
                status = ctypes.c_int(-1)
                if self._libssl.SSL_get_ech_status(
                        ssl, ctypes.byref(status)) != 1:
                    raise ConnectionError("SSL_get_ech_status 调用失败，拒绝连接")
                st = status.value
            if st in (SSL_ECH_STATUS_SUCCESS, SSL_ECH_STATUS_GREASE_ECH,
                      SSL_ECH_STATUS_BACKEND):
                return
            raise ConnectionError(
                f"ECH 未生效 (status={st})：SNI 已明文，拒绝连接"
                f"（{server_hostname}）")

    # ── 公开接口：建立 ECH TLS 连接 ────────────────────────────────

    async def connect_ech(
        self,
        host: str,
        port: int,
        server_hostname: str,
        ech_config: bytes,
        *,
        ca_path: Optional[str] = None,
        ciphers: Optional[str] = None,
        timeout: float = 10.0,
        connect_ip: Optional[str] = None,
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter, int, int, int, int]:
        """
        建立带有 ECH 的 TLS 连接。

        参数:
            host: 原始域名（仅用于日志/SNI，当 connect_ip 为 None 时也用于 TCP 连接）
            port: 端口
            server_hostname: TLS SNI 主机名
            ech_config: ECHConfigList 字节数据
            connect_ip: 用于 TCP 连接的 IP 地址（绕过系统 DNS 自引用）
                       为 None 时使用 host 参数进行系统 DNS 解析

        返回:
            (reader, writer, ssl, ctx, bio_in, bio_out)
            使用完毕后调用 destroy() 释放。
        """
        if not self._available:
            raise RuntimeError("OpenSSL 4.0 不可用")

        # 1. TCP 连接（使用 connect_ip 绕过系统 DNS 自引用）
        connect_addr = connect_ip or host
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(connect_addr, port),
                timeout=timeout,
            )
        except asyncio.TimeoutError:
            raise ConnectionError(f"TCP 连接超时: {connect_addr}:{port}")
        except OSError as e:
            raise ConnectionError(f"TCP 连接失败: {connect_addr}:{port} - {e}")

        # 2. 创建 SSL_CTX
        try:
            ctx = self._create_ssl_ctx(ca_path=ca_path, ciphers=ciphers)
        except Exception as e:
            writer.close()
            raise

        # 3. 创建 SSL 对象（配置 SNI + 证书主机名校验）
        try:
            ssl = self._new_ssl(ctx, server_hostname)
        except Exception as e:
            # ctx 是 _ctx_cache 里的共享对象，不能释放
            writer.close()
            raise

        # 4. 设置内存 BIO
        bio_in = self._bio_new()   # 网络→SSL 方向
        bio_out = self._bio_new()  # SSL→网络方向
        self._libssl.SSL_set_bio(ssl, bio_in, bio_out)
        # 显式设置为 client/connect 模式（使用内存 BIO 时需要）
        self._libssl.SSL_set_connect_state(ssl)

        # 5. 设置 ECH 配置（必须在 SSL_set_connect_state 之后设置）
        if ech_config and self._has_ech:
            ret = self._libssl.SSL_set1_ech_config_list(
                ssl, ech_config, len(ech_config)
            )
            if ret != 1:
                logger.warning("SSL_set1_ech_config_list 失败 (%s, %d bytes)",
                               server_hostname, len(ech_config))
            else:
                logger.debug("ECH 配置已设置: %s (%d bytes)",
                             server_hostname, len(ech_config))

        # 6. TLS 握手
        try:
            await self._handshake(ssl, reader, writer, bio_in, bio_out, timeout)
        except Exception:
            try:
                self._libssl.SSL_free(ssl)
            except Exception:
                pass
            # ctx 由 _ctx_cache 复用：这里若 SSL_CTX_free，缓存里会留下
            # 已释放指针，下一条连接复用即野指针崩溃（实测 access violation）。
            try:
                writer.close()
            except Exception:
                pass
            raise

        # 7. 握手后硬校验：TLS 1.3 / 证书链 / ALPN=h2 / ECH 真正生效
        #    任何一项不满足都直接拒绝（fail-closed），不再"warning 后放行"。
        try:
            self._verify_handshake(ssl, server_hostname, ech_config)
        except Exception:
            try:
                self._libssl.SSL_free(ssl)
            except Exception:
                pass
            try:
                writer.close()
            except Exception:
                pass
            raise

        # SSL 对象拥有 BIO 的所有权（SSL_free 会自动释放 BIO）。
        # SSL_CTX 由 wrapper 的 _ctx_cache 统一持有并复用（见 close()），
        # 调用方**不要**释放 ctx；destroy() 也已不再释放它。
        return reader, writer, ssl, ctx, bio_in, bio_out

    async def connect_tls(
        self,
        host: str,
        port: int,
        server_hostname: str,
        *,
        ca_path: Optional[str] = None,
        ciphers: Optional[str] = None,
        timeout: float = 10.0,
        connect_ip: Optional[str] = None,
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter, int, int, int, int]:
        """
        建立普通 TLS 连接（无 ECH），用于诊断对比。
        注意：OpenSSL 4.0 已移除 SSL_set_tlsext_host_name，此方法可能无法正确设置 SNI。
        ECH 连接请使用 connect_ech()。
        """
        import warnings
        warnings.warn("connect_tls 已弃用，请使用 connect_ech", DeprecationWarning, stacklevel=2)
        connect_addr = connect_ip or host
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(connect_addr, port),
                timeout=timeout,
            )
        except Exception as e:
            raise ConnectionError(f"TCP 连接失败: {e}")

        ctx = self._create_ssl_ctx(ca_path=ca_path, ciphers=ciphers)
        ssl = self._new_ssl(ctx, server_hostname)
        bio_in = self._bio_new()
        bio_out = self._bio_new()
        self._libssl.SSL_set_bio(ssl, bio_in, bio_out)
        self._libssl.SSL_set_connect_state(ssl)
        try:
            await self._handshake(ssl, reader, writer, bio_in, bio_out, timeout)
            # 与 connect_ech 同一套硬校验（不含 ECH；仍强制 TLS1.3/ALPN=h2/主机名）
            self._verify_handshake(ssl, server_hostname, b"")
        except Exception:
            try:
                self._libssl.SSL_free(ssl)
            except Exception:
                pass
            # ctx 是缓存共享对象，这里不能释放
            try:
                writer.close()
            except Exception:
                pass
            raise
        return reader, writer, ssl, ctx, bio_in, bio_out

    async def ech_read(self, ssl: int, bio_in: int, bio_out: int,
                       reader: asyncio.StreamReader,
                       writer: asyncio.StreamWriter,
                       timeout: float) -> bytes:
        """从 ECH TLS 连接读取解密后的数据（循环重试，不递归）"""
        while True:
            buf = ctypes.create_string_buffer(65536)
            n = self._libssl.SSL_read(ssl, buf, 65536)
            if n > 0:
                return buf.raw[:n]
            if n == 0:
                return b""

            err = self._libssl.SSL_get_error(ssl, n)
            if err == SSL_ERROR_WANT_READ:
                # 需要更多网络数据
                await self._flush_bio(bio_out, writer)
                try:
                    data = await asyncio.wait_for(
                        reader.read(65536), timeout=timeout
                    )
                except asyncio.TimeoutError:
                    raise ConnectionError("SSL_read 超时")
                if not data:
                    return b""
                self._bio_write(bio_in, data)
                continue
            if err == SSL_ERROR_WANT_WRITE:
                await self._flush_bio(bio_out, writer)
                continue
            if err == SSL_ERROR_ZERO_RETURN:
                return b""
            raise ConnectionError(f"SSL_read 失败 (err={err})")

    async def ech_write(self, ssl: int, bio_out: int,
                        writer: asyncio.StreamWriter,
                        data: bytes):
        """向 ECH TLS 连接写入加密数据"""
        offset = 0
        while offset < len(data):
            chunk = data[offset:offset + 16384]
            n = self._libssl.SSL_write(ssl, chunk, len(chunk))
            if n <= 0:
                err = self._libssl.SSL_get_error(ssl, n)
                if err == SSL_ERROR_WANT_WRITE:
                    await self._flush_bio(bio_out, writer)
                    continue
                elif err == SSL_ERROR_WANT_READ:
                    await self._flush_bio(bio_out, writer)
                    continue
                raise ConnectionError(f"SSL_write 失败 (err={err})")
            offset += n
        # 刷出剩余数据
        await self._flush_bio(bio_out, writer)

    def destroy(self, ssl: int, ctx: int, writer: asyncio.StreamWriter):
        """释放单条 ECH 连接资源（**不释放共享的 SSL_CTX**）。

        ctx 现在由 ``_ctx_cache`` 按 (ca_path, ciphers) 复用；若在这里
        SSL_CTX_free，后续复用同一 CTX 的连接会踩野指针。CTX 由 close() 统一
        释放。参数 ctx 保留以兼容现有调用方。
        """
        try:
            if ssl:
                self._libssl.SSL_shutdown(ssl)
        except Exception:
            pass
        try:
            if ssl:
                self._libssl.SSL_free(ssl)
        except Exception:
            pass
        try:
            writer.close()
        except Exception:
            pass

    def close(self):
        """释放所有缓存的 SSL_CTX（上游重建 / 进程退出时调用）"""
        for ctx in list(self._ctx_cache.values()):
            try:
                self._libssl.SSL_CTX_free(ctx)
            except Exception:
                pass
        self._ctx_cache.clear()
