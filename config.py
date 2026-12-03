"""
配置管理模块 - 支持 YAML 配置文件热加载

NDP 防护参数说明（位于 config.yaml network_monitor.ndp_protection）:
  enabled              - 默认开启，未检测到 IPv6 时自动关闭
  gateway_ipv6         - 手动指定 IPv6 网关，逗号交替格式 "IPv6,MAC,VLAN_ID,IPv6,MAC,VLAN_ID"
  vxlan_enabled        - false=VLAN(802.1Q), true=VXLAN(VNI)（ARP/NDP 共用）
  nud_window_ms        - NUD 检测窗口（毫秒），内网 <1ms，默认 80
  nud_threshold        - NUD 失败阈值：窗口内 NS 重传超过此数则告警，默认 3
  baseline_learn_ms    - 基线 MAC 学习确认时间（毫秒），默认 1
  send_ns_probe        - 是否启用主动 NS 探测验证网关真实性，默认 true

注：check_interval / ra_sniff_timeout / max_ra_routers 已移除。
    Worker 4 常驻 sniff 实时检测，无需轮询间隔和嗅探超时配置。
    Gateway/gateway_ipv6 现支持 3 元素格式 "(IP, MAC, VLAN_ID)"，
    vxlan_enabled 控制第 3 元素解释为 VLAN ID 或 VXLAN VNI。
"""

import os
import time
import asyncio
import ipaddress
from typing import Any, Dict, List, Optional, Callable
from pathlib import Path

import yaml
import logging


# ============================================================
# 完整配置模板（带注释）
#
# 仅作为 `_save()` 在“文件存在但内容为空”时的兜底结构；
# **不再用于 config.yaml 缺失时自动生成**——缺失必须拒绝启动。
# ============================================================
CONFIG_TEMPLATE = '# ============================================================\n# DNS 加密代理 - 全局配置文件（支持热加载）\n# 修改文件后自动检测变更并应用\n# ============================================================\n\nserver:\n  # 本地 DoH 服务（HTTPS 加密 DNS）\n  doh:\n    enabled: true\n    host: "127.0.0.1"            # IPv4 监听地址\n    port: 8443                  # DoH 端口\n    path: "/dns-query"\n    # 内部明文站点地址（h3 / TLS 前端转发进来的地方，仅本机使用）\n    #   只接受回环地址：127.0.0.1 / ::1 / localhost；其它值会被忽略并回退 127.0.0.1\n    #   该站点无 TLS（仅进程内随机 token 保护），绑到非回环会削弱安全边界\n    internal_host: "127.0.0.1"\n    # 协议开关（降级链 h3 → h2 → h1.1；三者全关时回落 HTTP/1.1）\n    #   http2 必须开启：Windows 11 原生加密 DNS 客户端只支持 HTTP/2(ALPN=h2)\n    protocols:\n      http1_1: true\n      http2: true\n      http3: true\n    cert_path: "certs/localhost.crt"\n    key_path: "certs/localhost.key"\n    # IPv6 支持（同时监听 IPv6）\n    ipv6:\n      enabled: true\n      host: "::1"\n      port: 8443\n\n  # 本地 DoT 服务（DNS over TLS，RFC 7858）\n  dot:\n    enabled: false               # 默认关闭，设为 true 开启\n    host: "127.0.0.1"           # IPv4 监听地址\n    port: 853                   # 标准 DoT 端口\n    domain: ""                  # 服务器域名（SNI），留空则使用证书 CN\n    cert_path: "certs/localhost.crt"\n    key_path: "certs/localhost.key"\n    ipv6:\n      enabled: false\n      host: "::1"\n      port: 853\n\n  # 本地 DoQ 服务（DNS over QUIC，RFC 9250）\n  doq:\n    enabled: false               # 默认关闭，设为 true 开启\n    host: "127.0.0.1"           # IPv4 监听地址\n    port: 784                   # 标准 DoQ 端口\n    domain: ""                  # 服务器域名（SNI），留空则使用证书 CN\n    cert_path: "certs/localhost.crt"\n    key_path: "certs/localhost.key"\n    ipv6:\n      enabled: false\n      host: "::1"\n      port: 784\n\n  # 本地纯 DNS 服务器（UDP 53，不加密，默认关闭）\n  plain_dns:\n    enabled: false               # 默认关闭，设为 true 开启\n    host: "127.0.0.1"           # IPv4 监听地址\n    port: 53                    # 标准 DNS 端口（需要管理员权限）\n    ipv6:\n      enabled: false\n      host: "::1"\n\n# ============================================================\n# 上游 DNS 服务器\n# 并行查询所有启用的上游，取最快响应\n# ============================================================\nupstream:\n  # 加密上游总开关（DoH/DoT/DoQ）：false = 完全不创建加密上游，查询只走顶层 iterative:\n  enabled: true\n  # bootstrap DNS：仅用于解析 DoH/DoT/DoQ 服务器的 IP 地址\n  # 包含 IPv4 + IPv6 双栈 DNS 服务器\n  bootstrap_resolvers:\n    - "9.9.9.9"\n    - "223.5.5.5"               # 阿里 DNS (IPv4)\n    - "114.114.114.114"         # 114 DNS (IPv4)\n    - "119.29.29.29"            # 腾讯 DNS (IPv4)\n    - "2400:3200::1"            # 阿里 DNS (IPv6)\n    - "2001:dc7:1000::1"         # CNNIC DNS (IPv6)\n\n  # 上游 DoH 协议策略（h3 优先 → h2；HTTP/1.1 永久禁用）\n  doh_protocols:\n    http3: true\n    http2: true\n\n  # DNS over HTTPS\n  doh:\n    - "https://dns.alidns.com/dns-query"\n    - "https://doh.pub/dns-query"\n    - "https://dns.adguard-dns.com/dns-query"\n    - "https://dns.cloudflare.com/dns-query"\n    - "https://dns11.quad9.net/dns-query"\n    - "https://sm2.doh.pub/dns-query"          # 腾讯国密SM2加密DNS\n\n  # DNS over TLS\n  dot:\n    - "dns.alidns.com"\n    - "dns.pub"\n    - "dns.adguard-dns.com"\n    - "one.one.one.one"\n    - "1dot1dot1dot1.cloudflare-dns.com"\n\n  # DNS over QUIC\n  doq:\n    - "quic://dns9.quad9.net:853"         # Quad9 DoQ（已验证可用）\n    - "quic://dns.alidns.com:853"         # 阿里 DNS（部分环境可能不支持）\n\n  # DNSSEC 验证配置（作用于全部上游，含 iterative:；不受 upstream.enabled 影响）\n  dnssec:\n    enabled: true                     # 全局 DNSSEC 验证开关\n    mode: "ad_check"                  # ad_check / strict\n    drop_bogus: false                 # 是否丢弃验证失败的响应（bogus）\n    require_rrsig: false              # strict 下无 RRSIG 是否判 bogus（默认否）\n\n# ============================================================\n# DNS 缓存配置\n# ============================================================\ncache:\n  enabled: true\n  max_size: 10000           # 最大缓存条目数，超限 LRU 淘汰\n  default_ttl: 300          # 无 TTL 信息时的缺省基线（秒），不是上限\n  min_ttl: 30               # 缓存 TTL 下限（秒），但豁免极短 TTL：无 TTL 信息时兜底；上游 TTL>ttl_floor_threshold 时不足则抬升\n  max_ttl: 86400            # 缓存 TTL 上限（秒）：权威 TTL 超过它时向下截断\n  # ---- 非标准扩展：min_ttl 下限（**明确违反 RFC 2181 §5.1**）----\n  # 只有上游 TTL > 本阈值时才抬到 min_ttl；TTL <= 本阈值（1-5 秒，通常是\n  # DDNS/健康检查/动态调度）完全尊重权威原值。0 = 关闭，回到纯 RFC 行为。\n  ttl_floor_threshold: 5    # 秒\n  negative_ttl: 60          # 负应答缓存**上限**（秒）：实际取 min(SOA.TTL, SOA.MINIMUM)\n  cleanup_interval: 60      # 过期清理间隔（秒）\n  # ---- 主动预刷新（正应答条目在过期前自动重新解析）----\n  # 开启后：后台用最小堆按「每条目最终 TTL（权威 TTL 经 max_ttl 向下钳制）」动态调度，\n  #         没有固定扫描周期——条目剩余 TTL 降到 advance_ratio 比例时提前重查上游，\n  #         使客户端访问始终命中未过期条目（避免"访问时才发现过期→本次请求等上游"）。\n  #         队列无长度上限、可随时插入；每批处理 batch_size 条，上一批执行完再执行下一批。\n  prefetch:\n    enabled: true            # 主动预刷新正应答条目开关（false=关闭，退回"访问时惰性判过期"）\n    advance_ratio: 0.5       # 提前量比例：0.5=剩余一半 TTL 时预刷新（越大越早刷、上游压力越大）\n    batch_size: 1000         # 每批（每轮）最多处理的条目数；队列本身无限长，按批串行执行\n    concurrency: 50          # 批内并发上游查询上限\n\n\n# ============================================================\n# 迭代解析上游（根 → TLD → 权威；与 upstream: 同级）\n# 与 upstream: 加密上游共用同一套优选逻辑（preferred_count/suffix_dedup/健康评分/波次）\n# ============================================================\niterative:\n  enabled: false            # 是否启用迭代解析上游（注册为上游参与优选）\n  prefer: true              # 迭代优先：首波直接用根服务器迭代（不依赖第三方 DoH，单查询 1-5s）；false 则加密上游优先、迭代只兜底\n  root_servers: []          # 根服务器列表（留空用内置 IANA 根）\n  timeout_ms: 2000          # 单跳查询超时（毫秒）\n  max_depth: 8              # 迭代最大深度（跳数）\n  strict_dnssec: true       # 严格 DNSSEC：链验证失败（bogus）时丢弃\n  cross_verify: false       # 已废弃，仅保留兼容\n  hop_parallel: 2           # 每跳并行协程数（同跳 2 台竞速、先回者胜；失败过半放弃本跳）\n\n# ============================================================\n# 自定义域名映射（白名单功能，类似 Windows hosts 文件）\n#\n# 白名单功能：在此 mappings 中列出的域名将绕过所有过滤规则！\n#    即使有拦截规则（如 ||123.com^ 或 *.123.com），也不会被拦截。\n#\n# 支持两种格式：\n#\n#   格式1（纯域名白名单 - 绕过过滤，正常解析）:\n#     - "123.com"\n#     仅填写域名，不指定 IP。该域名将绕过所有过滤规则，正常通过上游 DNS 解析。\n#     适用于：某些网站被拦截规则误杀导致无法访问时，强制放行。\n#\n#   格式2（自定义 IP 映射 - 直接返回指定 IP）:\n#     - "my.dns 127.0.0.1,192.168.1.1"\n#     域名 + 空格 + IP（多个IP用逗号分隔）。直接返回指定 IP，完全跳过过滤和上游解析。\n#     适用于：内网域名解析、开发测试环境、广告服务器重定向等。\n#\n# 支持 IPv4 和 IPv6\n# 运行时修改此配置会自动热加载，无需重启程序\n# ============================================================\nhosts:\n  enabled: false\n  mappings:\n    # 白名单示例：只写域名，不写 IP，绕过 ||123.com^ 等拦截规则\n    # - "123.com"\n    # - "example.com"\n    # 自定义 IP 示例：\n    # - "my.dns 127.0.0.1,192.168.1.1"\n    # - "router.local 192.168.1.1"\n    # - "ipv6test.local ::1"\n\n# ============================================================\n# 域名过滤规则（AdGuard Home 语法）\n# ============================================================\nfilter:\n  enabled: true\n  # 规则文件路径（支持本地文件和远程 URL）\n  rules_files:\n  # 远程规则列表（定时自动更新）\n  rules_urls:\n    - "https://proxy.gitwarp.top/https://raw.githubusercontent.com/hululu1068/AdGuard-Rule/main/rule/all.txt"\n    # AdGuard 官方推荐规则列表（按需启用）\n    # - "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"\n    # - "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_2_Chinese/filter.txt"\n    # - "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"\n  # 远程规则更新间隔（小时，0=不自动更新）\n  update_interval: 24\n  # 拦截统一返回 NXDOMAIN（2026-10-30：block_nxdomain / block_ip 已废弃）\n\n# ============================================================\n# 请求日志（异步缓冲写入）\n# ============================================================\nlogging:\n  enabled: true\n  level: INFO\n  buffer_size: 500          # 内存缓冲条目数，达到后写入文件并清空\n  flush_interval: 10        # 定时刷新间隔（秒）\n  log_dir: "logs"\n  log_file: "dns_queries.log"\n  detailed: true\n  max_log_size_mb: 10      # 日志文件最大大小（MB），超限自动裁剪保留后半部分\n\n# ============================================================\n# TLS/SSL 配置（加密连接参数）\n# ============================================================\ntls:\n  # Encrypted Client Hello（加密客户端问候）\n  # 防止 SNI 明文泄露导致的域名嗅探和干扰\n  # 注意：需要 OpenSSL 4.0+ 才能真正启用 ECH\n  ech_enabled: false\n  # 密码套件（默认安全配置）\n  ciphers: "HIGH:!aNULL:!kRSA:!PSK:!SRP:!MD5:!RC4"\n  # OpenSSL 4.0 DLL 路径（用于上游 ECH 连接）\n  # 下载: https://github.com/TaurusTLS-Developers/OpenSSL-Distribution/releases/tag/v4.0.0\n  # 解压后将 libssl-4-x64.dll 和 libcrypto-4-x64.dll 所在目录填在这里\n  # 支持正斜杠和反斜杠两种格式:\n  #   Windows: "D:/dns/openssl4" 或 \'D:\\dns\\openssl4\' 或 "D:\\\\dns\\\\openssl4"\n  #   Linux:   "/usr/local/openssl4"\n  openssl4_dll_path: "D:/dns/1/dnscrypt-proxy/openssl-4.0.0-Windows-x64"\n  # 留空则尝试使用 certifi（推荐）: pip install certifi(默认安装了)\n  ca_path: ""\n\n  # ============================================================\n  # ECH 配置（每台上游服务器）\n  # 支持 3 种格式:\n  #   1. Base64 编码的 ECHConfigList（静态配置）\n  #      "dns.alidns.com": "AFj+DQAAAC..."\n  #   2. DNS 查询 URL（自动查询此上游的 HTTPS 记录）\n  #      "dns.cloudflare.com": "https://cloudflare-dns.com/dns-query"\n  #   3. hostname+DNS 查询（查询指定 hostname 的 HTTPS 记录）\n  #      "dns.cloudflare.com": "cloudflare-ech.com+https://cloudflare-dns.com/dns-query"\n  # ============================================================\n  ech:\n    # Cloudflare DNS 的 ECH 配置：查询 cloudflare-ech.com 的 HTTPS 记录\n    "dns.cloudflare.com": "cloudflare-ech.com+https://cloudflare-dns.com/dns-query"\n    "1dot1dot1dot1.cloudflare-dns.com": "cloudflare-ech.com+https://cloudflare-dns.com/dns-query"\n\n# ============================================================\n# 网络连通性监控（自动恢复上游服务器连接）\n# 多IP/多网关场景下，IP/网关变更后自动检测并恢复\n# ============================================================\nnetwork_monitor:\n  enabled: true\n  native_ping: true\n  ping_interval: 0.05       # 网关检测间隔（秒，0.01 = 10ms）\n  external_interval: 15     # 外网 ping/DNS 探测间隔（秒）\n  ping_timeout: 0.085       # ping 超时（秒，与 ping_interval 一致）\n  # ICMP ping 检测目标（IPv4 + IPv6 双栈）\n  ping_targets_v4:\n    - "223.5.5.5"\n    - "114.114.114.114"\n  ping_targets_v6:\n    - "2400:3200::1"\n    - "2400:da00::6666"\n  # DNS 探测域名（向公共 DNS 发送 DNS 查询验证）\n  dns_probe_domains:\n    - "www.baidu.com"\n    - "www.qq.com"\n  # 连续检测失败多少次后进入降级模式\n  failure_threshold: 3\n  # 退出降级需要连续成功检测次数\n  recovery_check_count: 2\n\n  # ============================================================\n  # ARP 防护（检测并修复因 ARP 投毒/IP 冲突导致的网络中断）\n  # 当 ping 检测失败但本地网卡配置正常时:\n  #   1. 检测本机 ARP 表是否被 MITM 篡改（对比网关 MAC 预期值）\n  #   2. 爆发 GARP 广播强制刷新路由器 ARP 表\n  #   3. 检测 IP 冲突并自动修复\n  #   4. 两阶段 IP 切换抗持续 ARP 中毒\n  # 支持多网关/多网卡场景。支持 Windows / Linux。\n  # ============================================================\n  arp_protection:\n    enabled: true                  # ARP 防护总开关\n    # 手动指定网关（自动探测的高优先级替代）\n    # 格式: "网关IP,网关MAC,VLAN_ID" (英文逗号隔开), 留空则自动探测\n    # VLAN_ID 默认为空（无 VLAN/VXLAN）；vxlan_enabled=true 时解释为 VXLAN VNI\n    # 多组: "IP1,MAC1,VLAN1,IP2,MAC2,VLAN2" (交替逗号隔开), 适配多网关场景\n    # 例如: "192.168.1.1,00-11-22-33-44-55,12"    IP+MAC+VLAN 12\n    #       "192.168.1.1,00-11-22-33-44-55,"       IP+MAC, 无 VLAN\n    #       "192.168.1.1,,"                        仅 IP, MAC/VLAN 自动\n    #       多组: "192.168.1.1,aa-bb,10,10.0.0.1,cc-dd,20"\n    # 注意: 只填 IP 不填 MAC, 自动探测 MAC; 都留空则完全自动探测\n    vxlan_enabled: false           # false=VLAN(802.1Q), true=VXLAN(VNI)\n    gateway: ""\n\n  # ============================================================\n  # NDP 防护（IPv6 版 ARP 防护 — 邻居发现协议欺骗防护）\n  # 当 ping 检测失败但本地网卡正常时，检测 IPv6 NDP 缓存是否被投毒，\n  # 发送 Unsolicited NA 刷新路由器邻居表，设静态 NDP 条目防篡改。\n  #\n  # 覆盖攻击面（RFC 3756）:\n  #   T1  NA 欺骗       — 常驻嗅探实时基线比对\n  #   T2  NS 欺骗       — 主动 NS 探测验证网关真实性\n  #   T3  RA 欺骗       — 非信任 MAC 源发 RA 即告警（源 MAC 自动学习）\n  #   T4  DAD DoS       — 追踪 DAD NS 重复地址检测\n  #   T5  NUD 失败      — 窗口内 NS 重传超阈值告警\n  #   T6  Redirect 欺骗 — 非信任源 Redirect 丢弃\n  #   T7  NDP 泛洪      — 邻居表增长率超限检测\n  #   T8  Replay 攻击   — 静态 NDP 条目终局防御\n  #   T9  Rogue DHCPv6  — Event 驱动嗅探检测\n  # 5 个常驻 Worker，Event 驱动，不用就冻结。\n  # 需要安装 Npcap 以使用 scapy 发包（否则降级为 ping 等效方案）。\n  # ============================================================\n  ndp_protection:\n    enabled: true                 # 默认开启，未检测到 IPv6 时自动关闭\n    # 手动指定 IPv6 网关（自动探测的高优先级替代）\n    # 格式: "网关IPv6,网关MAC,VLAN_ID" (英文逗号隔开), 留空则自动探测\n    # VLAN_ID 默认为空（无 VLAN/VXLAN）；vxlan_enabled=true 时解释为 VXLAN VNI\n    # IPv6 与 MAC 的区分: MAC 为 6 组 2 位十六进制数 (xx:xx:xx:xx:xx:xx)\n    #                      IPv6 含 :: 或超过 2 个冒号\n    # 示例:\n    #   "2001:db8::1,00-11-22-33-44-55,100"      指定 IPv6 + MAC + VLAN 100\n    #   "2001:db8::1,00-11-22-33-44-55,"         指定 IPv6 + MAC, 无 VLAN\n    #   "2001:db8::1,,"                           指定 IPv6, MAC/VLAN 自动探测\n    #   "fe80::1,aa-bb,10,2001:db8::1,cc-dd,20"  多组（3 元素交替格式）\n    vxlan_enabled: false           # false=VLAN(802.1Q), true=VXLAN(VNI)\n    gateway_ipv6: ""\n    # NUD 检测窗口（毫秒），内网 <1ms，默认 80\n    # 窗口内追踪对网关的 NS 重传次数，超过 nud_threshold 则触发告警（T5）\n    nud_window_ms: 80\n    # NUD 失败阈值：窗口内 NS 重传超过此数则告警，默认 3\n    nud_threshold: 3\n    # 基线 MAC 学习确认时间（毫秒），默认 1\n    # 首次捕获到网关 NA 后等待此时间确认 MAC 稳定，再写入静态 NDP 条目\n    baseline_learn_ms: 1\n    # 主动 NS 探测：构造 NS 查询验证网关真实性，检测 T2 NS 欺骗攻击\n    # 有 scapy 时必启用\n    send_ns_probe: True\n\n# ============================================================\n# 性能与资源优化\n# ============================================================\nperformance:\n  parallel_timeout: 2.0     # 并行查询超时（秒）\n  max_concurrent: 1000      # 最大并发查询数（受 Windows 句柄数限制，需注册表调整 HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Ancillary Function Driver for Winsock\\Parameters\\MaxUserPort，默认 16384，建议 ≥30000）\n  max_concurrent_per_ip: 50 # 单 IP 最大并发查询数（127.0.0.1 和 ::1 除外）\n  connection_pool_size: 1000 # 连接池大小（同时打开的上游连接数，每个 TCP 连接消耗 2-3 个句柄）\n  memory_limit_mb: 512      # 内存软限制（MB）\n  cpu_core_limit: 0         # CPU 核心限制（0=自动=总核心数-1；手动设置如 4 表示只使用编号最大的 4 个核）；同时是阻塞任务共享池线程数（1:1，不再×2）和 CPU 亲和性绑定核数\n  monitor_interval: 30      # 资源监控间隔（秒）\n  priority: below_normal    # 进程优先级（idle/below_normal/normal/above_normal/high/none）\n  aggressive_gc: true       # 低负载时主动 GC\n  gc_interval: 60           # GC 触发间隔（秒）\n  # ============================================================\n  # QPS 限速（每秒请求数上限，0=无限制）\n  # 所有客户端（含 localhost）共同遵守\n  # ============================================================\n  doh_qps_limit: 1000       # 本地DoH 每秒最多处理 1000 个请求\n  dot_qps_limit: 500        # 本地DoT 每秒最多处理 500 个请求\n  doq_qps_limit: 500        # 本地DoQ 每秒最多处理 500 个请求\n  # ============================================================\n  # 连接数上限（防止恶意客户端耗尽连接池）\n  # ============================================================\n  dot_max_connections: 200  # 本地DoT 最大并发 TCP 连接数\n  doq_max_connections: 100  # 本地DoQ 最大 QUIC 连接数\n  doh_max_connections: 200  # 本地DoH 最大并发客户端 TCP 连接数（HTTP/1.1/HTTP/2；HTTP/3 走 QUIC 不受此项限制）'


logger = logging.getLogger("dns-proxy.config")


class ConfigError(Exception):
    """配置文件缺失、无法读取或格式非法。

    启动阶段必须由调用方捕获并终止进程；绝不能再回退到“自动生成默认配置”
    ——否则路径写错、配置被删、容器挂载失败都会变成静默使用默认值。
    """


class ConfigFileNotFoundError(ConfigError, FileNotFoundError):
    """config.yaml 不存在（继承 FileNotFoundError，便于按 I/O 错误统一处理）。"""


DEFAULT_CONFIG_PATH = Path(__file__).parent / "config.yaml"

# ============================================================
# IANA 根服务器列表（Root Servers，a–m.root-servers.net IPv4 地址）
# 作为迭代解析（根→TLD→权威）的信任起点，硬编码避免 bootstrap 依赖
# 来源: https://www.iana.org/domains/root/servers
# ============================================================
DEFAULT_ROOT_SERVERS = (
    "198.41.0.4",      # a.root-servers.net
    "170.247.170.2",   # b.root-servers.net
    "192.33.4.12",     # c.root-servers.net
    "199.7.91.13",     # d.root-servers.net
    "192.203.230.10",  # e.root-servers.net
    "192.5.5.241",     # f.root-servers.net
    "192.112.36.4",    # g.root-servers.net
    "198.97.190.53",   # h.root-servers.net
    "192.36.148.17",   # i.root-servers.net
    "192.58.128.30",   # j.root-servers.net
    "193.0.14.129",    # k.root-servers.net
    "199.7.83.42",     # l.root-servers.net
    "202.12.27.33",    # m.root-servers.net
)


# ============================================================
# bootstrap 解析器配置归一化
#
# 背景（实测 PyYAML 6.x）：config.yaml 里**不加引号**的 IPv6 地址，只要以
# "::" 结尾（例如 `- 2402:4e00::`），YAML 1.1 的 plain scalar 规则会把它
# 误解析成 mapping：{'2402:4e00:': None}。旧代码把该 dict 直接传给
# PlainDNSResolver，BaseResolver._extract_name 里执行 address.replace(...)
# 抛 AttributeError → 整个 bootstrap 初始化任务中断 → 上游域名一个 IP 都
# 解析不到 → DoH/DoT/DoQ 全部不可用（日志表现为「并行任务 [bootstrap DNS]
# 异常: 'dict' object has no attribute 'replace'」）。
#
# 修复原则：
#   1. 把「单键 + 值 None + key 以冒号结尾」的 mapping 还原成原 IPv6 字符串；
#   2. 还原结果必须是合法 IP（ipaddress 校验），否则按非法项跳过并警告；
#   3. 其余非法类型（int/bool/list/多键 dict/None）一律跳过并警告，
#      绝不让单条坏配置中断整个 bootstrap 初始化。
# ============================================================


def restore_yaml_misparsed_ipv6(item: Any) -> Optional[str]:
    """把 PyYAML 误解析成 ``{key: None}`` 的「以 :: 结尾的 IPv6」还原成字符串。

    ``- 2402:4e00::`` → ``{'2402:4e00:': None}`` → ``'2402:4e00::'``
    ``- ::``          → ``{':': None}``          → ``'::'``

    PyYAML 把行尾最后一个 ``:`` 当成 mapping 的 key/value 分隔符，所以解析
    出来的 key 正好是原字符串去掉最后一个 ``:``；补回即还原。
    """
    if not isinstance(item, dict) or len(item) != 1:
        return None
    key, value = next(iter(item.items()))
    if isinstance(key, str) and value is None:
        return key + ":"
    return None


def normalize_bootstrap_resolvers(raw: Any):
    """把 upstream.bootstrap_resolvers 归一化成 ``(List[str], List[str])``。

    返回 ``(地址列表, 警告列表)``。覆盖的 YAML 解析分支：
      * 正常字符串（IPv4、``2400:3200::1``、带引号的 ``"2402:4e00::"``）→ 原样；
      * 无引号且以 ``::`` 结尾的 IPv6（``2402:4e00::``）→ 从 dict 还原；
      * 列表混入非法类型（int/bool/list/多键 dict 等）→ 跳过并给出警告；
      * 标量字符串（漏写 ``-``）→ 包成单元素列表；
      * 空/缺失（None）→ 空列表。
    """
    warnings: List[str] = []
    if raw is None:
        return [], warnings
    if isinstance(raw, str):
        text = raw.strip()
        return ([text], warnings) if text else ([], warnings)
    if not isinstance(raw, list):
        warnings.append(
            f"bootstrap_resolvers 不是列表（实际 {type(raw).__name__}: {raw!r}），已忽略")
        return [], warnings
    out: List[str] = []
    for idx, item in enumerate(raw):
        if isinstance(item, str):
            text = item.strip()
            if text:
                out.append(text)
            else:
                warnings.append(f"bootstrap_resolvers[{idx}] 为空字符串，已跳过")
            continue
        restored = restore_yaml_misparsed_ipv6(item)
        if restored is not None:
            try:
                ipaddress.ip_address(restored)
            except ValueError:
                warnings.append(
                    f"bootstrap_resolvers[{idx}] 无法识别（{item!r}），已跳过；"
                    f"如果这是 IPv6 地址，请加引号写成 \"{restored}\"")
                continue
            out.append(restored)
            continue
        warnings.append(
            f"bootstrap_resolvers[{idx}] 类型非法（{type(item).__name__}: {item!r}），已跳过")
    return out, warnings


class Config:
    """配置管理"""

    #: performance.priority 的合法取值（含常用别名）。
    #: 由 main.apply_process_priority() 消费；未知值一律回退 below_normal。
    PRIORITY_ALIASES = {
        "idle": "idle",
        "low": "idle",
        "lowest": "idle",
        "below_normal": "below_normal",
        "belownormal": "below_normal",
        "below": "below_normal",
        "normal": "normal",
        "default": "normal",
        "above_normal": "above_normal",
        "abovenormal": "above_normal",
        "above": "above_normal",
        "high": "high",
        "none": "none",
        "off": "none",
        "disable": "none",
        "disabled": "none",
        "keep": "none",
    }

    def __init__(self, config_path=None):
        self._path = Path(config_path or DEFAULT_CONFIG_PATH)
        self._data = {}
        self._last_mtime = 0.0
        self._lock = asyncio.Lock()
        self._reload_callbacks = []
        self._section_snapshots = {}
        self._load()

    def _load(self):
        """从磁盘加载配置；文件不存在/为空/格式非法时抛 ConfigError。

        历史行为：config.yaml 不存在时自动写入 CONFIG_TEMPLATE 再继续启动。
        这会让“路径写错/配置被删/挂载失败”静默退化成默认配置，运维完全
        看不到错误；现在明确拒绝启动，由 main() 打印路径并以非零码退出。
        """
        if not self._path.exists():
            raise ConfigFileNotFoundError(
                f"配置文件不存在: {self._path}。本程序不会自动生成配置，"
                "请先创建 config.yaml 再启动。")
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except OSError as e:
            raise ConfigFileNotFoundError(
                f"无法读取配置文件 {self._path}: {e}") from e
        except (yaml.YAMLError, UnicodeError) as e:
            raise ConfigError(
                f"配置文件解析失败（YAML/编码错误） {self._path}: {e}") from e
        if not isinstance(data, dict) or not data:
            raise ConfigError(
                f"配置文件为空或顶层不是 mapping: {self._path}")
        self._data = data
        self._normalize_upstream_bootstrap()
        self._last_mtime = self._path.stat().st_mtime
        self._update_section_snapshots()

    def _normalize_upstream_bootstrap(self) -> None:
        """把 upstream.bootstrap_resolvers 就地归一化为字符串列表。

        在 _load() 里替换 ``_data``，保证所有读取方（main / network_monitor /
        plain_dns_server / resolver_manager）拿到的都是 List[str]，不会再把
        PyYAML 误解析出的 dict 当字符串传给解析器。
        """
        upstream = self._data.get("upstream")
        if not isinstance(upstream, dict):
            return
        if "bootstrap_resolvers" not in upstream:
            return
        normalized, warns = normalize_bootstrap_resolvers(
            upstream.get("bootstrap_resolvers"))
        for w in warns:
            logger.warning("配置项 bootstrap_resolvers: %s", w)
        # 保留空列表（而不是删掉 key）：用户显式写了这一段却全部非法时，
        # 语义就是「没有可用的 bootstrap」，不应静默回退到默认 223.5.5.5
        # 把配置错误掩盖掉。
        upstream["bootstrap_resolvers"] = normalized

    def _update_section_snapshots(self):
        self._section_snapshots = {}
        for key in self._data:
            if isinstance(self._data[key], dict):
                self._section_snapshots[key] = dict(self._data[key])
            else:
                self._section_snapshots[key] = self._data[key]

    def get_changed_sections(self) -> set:
        changed = set()
        all_sections = set(self._section_snapshots.keys()) | set(self._data.keys())
        for section in all_sections:
            old = self._section_snapshots.get(section)
            new = self._data.get(section)
            if old != new:
                changed.add(section)
        return changed

    def _save(self):
        """保存配置到文件（调用方必须在 self._lock 保护下调用）

        只服务于运行中的 update_section/update_upstream；启动加载不再调用它，
        因此这里不再保留“写 CONFIG_TEMPLATE”的自动生成路径。

        ruamel.yaml 是**可选依赖**（用于保留注释/格式）；未安装时回退到
        PyYAML 的 safe_dump。旧实现无条件 import ruamel，缺失时运行期
        update_section/update_upstream 直接 ModuleNotFoundError（requirements
        里也没有它），配置写回功能实际不可用。
        """
        ryaml = None
        try:
            from ruamel.yaml import YAML as _YAML
            ryaml = _YAML()
            ryaml.indent(mapping=2, sequence=4, offset=2)
        except Exception:
            ryaml = None

        if ryaml is None:
            tmp = self._path.with_suffix(self._path.suffix + ".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                yaml.safe_dump(self._data, f, allow_unicode=True,
                               sort_keys=False, default_flow_style=False)
            os.replace(tmp, self._path)
            self._last_mtime = self._path.stat().st_mtime
            return

        ryaml_data = None
        if self._path.exists() and self._path.stat().st_size > 0:
            with open(self._path, "r", encoding="utf-8") as f:
                ryaml_data = ryaml.load(f)
        if not ryaml_data:
            ryaml_data = yaml.safe_load(CONFIG_TEMPLATE)
        def _deep_update(dst, src):
            for k, v in src.items():
                if isinstance(v, dict) and k in dst and isinstance(dst[k], dict):
                    _deep_update(dst[k], v)
                else:
                    dst[k] = v
        _deep_update(ryaml_data, self._data)
        tmp = self._path.with_suffix(self._path.suffix + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            ryaml.dump(ryaml_data, f)
        os.replace(tmp, self._path)
        self._last_mtime = self._path.stat().st_mtime

    async def check_reload(self) -> set:
        if not self._path.exists():
            return set()
        async with self._lock:
            mtime = self._path.stat().st_mtime
            if mtime > self._last_mtime:
                old_snapshots = dict(self._section_snapshots)
                try:
                    self._load()
                except ConfigError as e:
                    # 运行中文件被改坏/清空：保留旧配置继续服务，不因一次
                    # 热加载失败把正在运行的 DNS 服务打死。启动阶段仍严格拒绝。
                    self._last_mtime = mtime
                    logger.error("配置热加载失败，保留旧配置: %s", e)
                    return set()
                sections_to_check = set(old_snapshots.keys()) | set(self._section_snapshots.keys())
                changed = set()
                for section in sections_to_check:
                    old = old_snapshots.get(section)
                    new = self._section_snapshots.get(section)
                    if old != new:
                        changed.add(section)
                for cb in self._reload_callbacks:
                    try:
                        if asyncio.iscoroutinefunction(cb):
                            await cb(self._data, changed)
                        else:
                            cb(self._data, changed)
                    except Exception as e:
                        logger.warning("配置回调异常: %s", e)
                return changed
        return set()

    def on_reload(self, callback):
        self._reload_callbacks.append(callback)

    # --- Properties ---
    @property
    def doh_host(self) -> str:
        return self._data.get("server", {}).get("doh", {}).get("host", "0.0.0.0")
    @property
    def doh_port(self) -> int:
        return self._data.get("server", {}).get("doh", {}).get("port", 8443)
    @property
    def doh_path(self) -> str:
        return self._data.get("server", {}).get("doh", {}).get("path", "/dns-query")
    @property
    def doh_enabled(self) -> bool:
        return self._data.get("server", {}).get("doh", {}).get("enabled", True)
    @property
    def doh_cert_path(self) -> str:
        from pathlib import Path
        return str(Path(__file__).parent / self._data.get("server", {}).get("doh", {}).get("cert_path", "certs/localhost.crt"))
    @property
    def doh_key_path(self) -> str:
        from pathlib import Path
        return str(Path(__file__).parent / self._data.get("server", {}).get("doh", {}).get("key_path", "certs/localhost.key"))
    @property
    def doh_internal_host(self) -> str:
        """内部明文站点地址（server.doh.internal_host，默认 127.0.0.1）

        h3 / TLS 前端把请求转发到这里的 aiohttp 站点。该站点是**明文 HTTP**，
        仅靠一个进程内随机 token 保护，因此只允许回环地址：
          - ``127.0.0.1``（默认）/ ``127.x.y.z`` → 原样使用
          - ``localhost`` → 归一为 ``127.0.0.1``（避免 DNS 解析顺序带来的抖动）
          - ``::1`` → 内部站点走 IPv6（前端会自动补方括号拼 URL）
        其它值（0.0.0.0、局域网 IP、域名等）一律忽略并回退 ``127.0.0.1``，
        防止把无 TLS 的内部通道意外暴露到网卡上。
        """
        try:
            raw = self._data.get("server", {}).get("doh", {}).get("internal_host",
                                                                  "127.0.0.1")
            raw = str(raw).strip()
        except Exception:
            return "127.0.0.1"
        if not raw:
            return "127.0.0.1"
        if raw.lower() == "localhost":
            return "127.0.0.1"
        if raw == "::1":
            return "::1"
        if raw.startswith("127.") and raw.count(".") == 3:
            return raw
        return "127.0.0.1"
    @property
    def doh_protocols(self) -> Dict[str, bool]:
        """本地 DoH 协议开关（server.doh.protocols）

        返回 {"http1_1": bool, "http2": bool, "http3": bool}，可用集合决定
        对外广告的 ALPN 与是否监听 QUIC(UDP)；三者全关时回落 HTTP/1.1
        （与旧行为一致）。

        注意：Windows 11 原生加密 DNS 客户端（Dnscache）只支持 HTTP/2
        （ALPN=h2），关掉 http2 会让系统级 DoH 无法工作（浏览器等自带 DoH
        客户端的应用不受影响）。
        """
        raw = self._data.get("server", {}).get("doh", {}).get("protocols", {}) or {}
        if not isinstance(raw, dict):
            raw = {}
        protocols = {
            "http1_1": bool(raw.get("http1_1", True)),
            "http2": bool(raw.get("http2", True)),
            "http3": bool(raw.get("http3", True)),
        }
        if not any(protocols.values()):
            protocols["http1_1"] = True
        return protocols
    @property
    def bootstrap_resolvers(self) -> List[str]:
        """bootstrap DNS 地址列表（已归一化为 List[str]）

        双保险：_load() 时已把 _data 归一化；这里再归一化一次，覆盖
        update_upstream() 等运行期写入的非法值（例如调用方直接塞了 dict）。
        """
        upstream = self._data.get("upstream")
        raw = (upstream.get("bootstrap_resolvers", ["223.5.5.5"])
               if isinstance(upstream, dict) else ["223.5.5.5"])
        normalized, _warns = normalize_bootstrap_resolvers(raw)
        return normalized or []
    @property
    def upstream_enabled(self) -> bool:
        """加密上游总开关（upstream.enabled）。

        False = 不创建/不运行任何 DoH/DoT/DoQ 加密上游。实现方式是
        doh_servers/dot_servers/doq_servers 三个属性一律返回空列表，
        下游据此：不创建加密上游解析器与连接、不创建共享 DoH session、
        不启动 ECH fetcher、不解析上游服务器域名（bootstrap 解析器对象仍会
        创建，但整个模式不会向它发起查询）；查询只走顶层 iterative:
        （根→TLD→权威）。
        只控制"是否创建加密上游"，不影响 DNSSEC 验证链——upstream.dnssec.*
        始终完整生效（对所有上游，含 iterative）。
        """
        return bool(self._data.get("upstream", {}).get("enabled", True))
    @property
    def doh_servers(self) -> List[str]:
        if not self.upstream_enabled:
            return []
        return self._data.get("upstream", {}).get("doh", []) or []

    @property
    def upstream_doh_protocols(self) -> Dict[str, bool]:
        """上游 DoH 协议策略（upstream.doh_protocols）

        返回 {"http2": bool, "http3": bool}。**HTTP/1.1 永久禁用**：上游加密
        DNS 不允许降级到明文 HTTP/1.1（ALPN 未协商到 h2/h3 时该上游按失败
        处理，不会静默改走 h1.1）。策略：优先 HTTP/3，不可用时用 HTTP/2。
        两项都关闭时强制 http2=True（否则 DoH 上游完全无法工作）。

        注意：这里只约束**上游** DoH；本地 DoH 前端对外协议仍由
        server.doh.protocols 决定（Windows 11 原生加密 DNS 只支持 h2）。
        """
        raw = self._data.get("upstream", {}).get("doh_protocols", {}) or {}
        if not isinstance(raw, dict):
            raw = {}
        protocols = {
            "http2": bool(raw.get("http2", True)),
            "http3": bool(raw.get("http3", True)),
        }
        if not any(protocols.values()):
            protocols["http2"] = True
        return protocols
    @property
    def dot_servers(self) -> List[str]:
        if not self.upstream_enabled:
            return []
        return self._data.get("upstream", {}).get("dot", []) or []
    @property
    def doq_servers(self) -> List[str]:
        if not self.upstream_enabled:
            return []
        return self._data.get("upstream", {}).get("doq", []) or []
    @property
    def preferred_server_count(self) -> int:
        """一致性验证后台对照的优选上游数量（upstream.preferred_count）"""
        return int(self._data.get("upstream", {}).get("preferred_count", 3))
    @property
    def suffix_dedup_enabled(self) -> bool:
        """上述优选是否避免同后缀域名（upstream.suffix_dedup）"""
        return bool(self._data.get("upstream", {}).get("suffix_dedup", True))
    @property
    def all_upstream_addresses(self) -> List[str]:
        addrs = []
        for s in self.doh_servers:
            addrs.append(s.replace("https://", "").split("/")[0])
        addrs.extend(self.dot_servers)
        for s in self.doq_servers:
            # 正确解析 IPv6 地址（可能带方括号 [::1]）
            host = s.replace("quic://", "")
            if host.startswith("["):
                host = host.split("]")[0].lstrip("[")
            else:
                host = host.split(":")[0]
            addrs.append(host)
        return list(set(addrs))
    @property
    def cache_enabled(self) -> bool:
        return self._data.get("cache", {}).get("enabled", True)
    @property
    def cache_max_size(self) -> int:
        return self._data.get("cache", {}).get("max_size", 10000)
    @property
    def cache_default_ttl(self) -> int:
        return self._data.get("cache", {}).get("default_ttl", 300)
    @property
    def cache_min_ttl(self) -> int:
        return self._data.get("cache", {}).get("min_ttl", 30)
    @property
    def cache_ttl_floor_threshold(self) -> int:
        """「min_ttl 下限豁免」阈值（cache.ttl_floor_threshold，默认 5，钳制 0-60）

        语义：**只有上游 TTL > 该阈值**的记录，才把不足 cache.min_ttl 的缓存
        寿命抬到 min_ttl；上游 TTL <= 该阈值（默认 5 秒）的极短记录完全尊重
        权威原值——这类 1-5 秒的记录通常是 DDNS / 健康检查 / 动态调度，变化
        极快，强行原地缓存会让客户端拿到过期数据。设为 0 = 关闭整个抬升，
        回到纯 RFC 行为（一律只做 `min(上游 TTL, max_ttl)`）。

        ⚠ 抬升本身是**非标准扩展**，明确违反 RFC 2181 §5.1（"TTL 不得增加"）；
        BIND 的 min-cache-ttl 同样被官方标注为非标准扩展。
        """
        try:
            value = int(self._data.get("cache", {}).get("ttl_floor_threshold", 5))
        except (TypeError, ValueError):
            value = 5
        return max(0, min(60, value))
    @property
    def cache_max_ttl(self) -> int:
        return self._data.get("cache", {}).get("max_ttl", 86400)
    @property
    def cache_negative_ttl(self) -> int:
        return self._data.get("cache", {}).get("negative_ttl", 60)
    @property
    def cache_cleanup_interval(self) -> int:
        return self._data.get("cache", {}).get("cleanup_interval", 60)
    @property
    def cache_prefetch_enabled(self) -> bool:
        """主动预刷新正应答条目开关（cache.prefetch.enabled）"""
        pref = self._data.get("cache", {}).get("prefetch") or {}
        return bool(pref.get("enabled", True))
    @property
    def cache_prefetch_advance_ratio(self) -> float:
        """预刷新提前量比例（0~1；剩余该比例 TTL 时刷新）"""
        pref = self._data.get("cache", {}).get("prefetch") or {}
        try:
            return float(pref.get("advance_ratio", 0.5))
        except (TypeError, ValueError):
            return 0.5
    @property
    def cache_prefetch_batch_size(self) -> int:
        """每批（每轮）最多处理的预刷新条目数；队列本身无长度上限"""
        pref = self._data.get("cache", {}).get("prefetch") or {}
        try:
            return max(1, int(pref.get("batch_size", 1000)))
        except (TypeError, ValueError):
            return 1000
    @property
    def cache_prefetch_concurrency(self) -> int:
        """批内并发上游查询上限"""
        pref = self._data.get("cache", {}).get("prefetch") or {}
        try:
            return max(1, int(pref.get("concurrency", 50)))
        except (TypeError, ValueError):
            return 50
    @property
    def filter_enabled(self) -> bool:
        return self._data.get("filter", {}).get("enabled", True)
    @property
    def filter_rules_files(self) -> List[str]:
        return self._clean_rule_entries(self._data.get("filter", {}).get("rules_files"))

    @staticmethod
    def _clean_rule_entries(raw) -> List[str]:
        """清洗规则列表（rules_files / rules_urls）。

        YAML 中以 '#' 开头的整行本身就是注释，yaml.safe_load 不会把它解析成值，
        因此被注释掉的规则文件/URL 根本不会出现在这里。此处还要挡掉两类残留：
          * `- # https://...` 这类「列表项位置的行内注释」会被解析成 None；
          * 空字符串、纯空白条目，以及以 '#' 开头的裸字符串。
        统一丢弃，确保注释掉的 URL 绝不会被下载、注释掉的规则文件绝不会被加载。
        """
        if not isinstance(raw, list):
            return []
        cleaned: List[str] = []
        for item in raw:
            if not isinstance(item, str):
                continue
            value = item.strip()
            if not value or value.startswith("#"):
                continue
            cleaned.append(value)
        return cleaned

    @property
    def logging_enabled(self) -> bool:
        return self._data.get("logging", {}).get("enabled", True)
    @property
    def logging_buffer_size(self) -> int:
        return self._data.get("logging", {}).get("buffer_size", 500)
    @property
    def logging_flush_interval(self) -> int:
        return self._data.get("logging", {}).get("flush_interval", 10)
    @property
    def logging_dir(self) -> str:
        from pathlib import Path
        return str(Path(__file__).parent / self._data.get("logging", {}).get("log_dir", "logs"))
    @property
    def logging_file(self) -> str:
        return self._data.get("logging", {}).get("log_file", "dns_queries.log")
    @property
    def logging_detailed(self) -> bool:
        return self._data.get("logging", {}).get("detailed", True)
    @property
    def logging_level(self) -> int:
        """日志级别（logging.level），默认 INFO。

        可选 DEBUG / INFO / WARNING / ERROR / CRITICAL（大小写不敏感，
        WARN 等同 WARNING）。未知值回退 INFO。

        历史默认是 DEBUG：每条 DNS 查询的迭代、缓存、上游细节都会写进
        proxy.log（实测 1.5 小时 16MB），既拖慢 I/O 也没有排障价值。
        """
        raw = self._data.get("logging", {}).get("level", "INFO")
        name = str(raw if raw is not None else "INFO").strip().upper()
        return {
            "DEBUG": logging.DEBUG,
            "INFO": logging.INFO,
            "WARNING": logging.WARNING,
            "WARN": logging.WARNING,
            "ERROR": logging.ERROR,
            "CRITICAL": logging.CRITICAL,
            "FATAL": logging.CRITICAL,
        }.get(name, logging.INFO)

    @property
    def logging_max_log_size_mb(self) -> int:
        return int(self._data.get("logging", {}).get("max_log_size_mb", 100))
    @property
    def parallel_timeout(self) -> float:
        return float(self._data.get("performance", {}).get("parallel_timeout", 3.0))
    @property
    def max_concurrent(self) -> int:
        """最大并发查询数（performance.max_concurrent，钳制 1-10000）

        必须钳制：0 会让 `asyncio.Semaphore(0)` 永远拿不到许可，resolver_manager
        里所有查询静默挂死（无日志、无超时提示）；非数字/字符串则会在初始化
        Semaphore 时抛 TypeError 导致服务起不来。与 iterative_max_inflight /
        doh_max_connections 等其它并发项保持一致的防御写法。
        """
        try:
            value = int(self._data.get("performance", {}).get("max_concurrent", 100))
        except (TypeError, ValueError):
            value = 100
        return max(1, min(10000, value))
    @property
    def connection_pool_size(self) -> int:
        return self._data.get("performance", {}).get("connection_pool_size", 100)
    @property
    def max_concurrent_per_ip(self) -> int:
        return self._data.get("performance", {}).get("max_concurrent_per_ip", 50)
    @property
    def iterative_max_inflight(self) -> int:
        """迭代上游「同时在飞的单台 UDP 查询」上限（performance.iterative_max_inflight）

        迭代查询走原生 asyncio 数据报端点，不经过 task_pool 的优先级闸门，
        并发完全由这个值约束：超出的查询排队等待。设太小会排队变慢，
        设太大（或 0/负数）会把根/TLD 权威打到 RRL 限速、整体失败。
        钳制到 16-1024，默认 128。
        """
        try:
            raw = int(self._data.get("performance", {}).get("iterative_max_inflight", 128))
        except (TypeError, ValueError):
            raw = 128
        return max(16, min(1024, raw))
    @property
    def memory_limit_mb(self) -> int:
        return self._data.get("performance", {}).get("memory_limit_mb", 768)
    @property
    def cpu_core_limit(self) -> int:
        return self._data.get("performance", {}).get("cpu_core_limit", 0)
    @property
    def effective_cpu_cores(self) -> int:
        """可用 CPU 核数预算（performance.cpu_core_limit）

        0 = 自动（总核数 - 1，至少 1）；>0 = 手动指定。
        与 optimizer.py 的 CPU 超限判定口径一致；同时按「核数 × 2」推导
        阻塞任务共享池线程数（不再单独设置线程数开关）。
        """
        try:
            limit = int(self.cpu_core_limit)
        except (TypeError, ValueError):
            limit = 0
        if limit > 0:
            return limit
        return max(1, (os.cpu_count() or 1) - 1)
    @property
    def monitor_interval(self) -> int:
        return self._data.get("performance", {}).get("monitor_interval", 30)
    @property
    def aggressive_gc(self) -> bool:
        return self._data.get("performance", {}).get("aggressive_gc", True)
    @property
    def gc_interval(self) -> int:
        return self._data.get("performance", {}).get("gc_interval", 60)
    @property
    def doh_qps_limit(self) -> int:
        return int(self._data.get("performance", {}).get("doh_qps_limit", 1000))
    @property
    def dot_qps_limit(self) -> int:
        return int(self._data.get("performance", {}).get("dot_qps_limit", 500))
    @property
    def doq_qps_limit(self) -> int:
        return int(self._data.get("performance", {}).get("doq_qps_limit", 500))
    @property
    def dot_max_connections(self) -> int:
        return int(self._data.get("performance", {}).get("dot_max_connections", 200))
    @property
    def doq_max_connections(self) -> int:
        return int(self._data.get("performance", {}).get("doq_max_connections", 100))
    @property
    def doh_max_connections(self) -> int:
        """本地 DoH 最大并发客户端连接数（协议前端，TCP：HTTP/1.1 + HTTP/2）

        与 max_concurrent 的区别：max_concurrent 限制「同时在处理的查询数」，
        本项限制「客户端 TCP 连接数」（HTTP/1.1 一条连接串行复用，HTTP/2 一条
        连接可承载多路请求）。防的是大量空连接/慢连接耗尽文件句柄。
        HTTP/3 走 QUIC/UDP，没有 TCP 连接概念，不受本项限制。
        """
        try:
            value = int(self._data.get("performance", {}).get("doh_max_connections", 200))
        except (TypeError, ValueError):
            value = 200
        return value if value > 0 else 200
    @property
    def plain_dns_udp_workers(self) -> int:
        """plain UDP 常驻 worker 数（**默认不配置**，自动 = max(1, cpu_core_limit)）

        默认行为：config.yaml 里不写 server.plain_dns.udp_workers 时，worker
        数直接等于 performance.cpu_core_limit（cpu_core_limit=0 表示「自动」→
        使用全部核心数）。需要覆盖自动值时，自行加一行
        ``udp_workers: <N>``（钳制 1-1024）。

        为什么要有 worker 池：UDP 路径原本**每个请求** `asyncio.ensure_future`
        创建一个 task。高并发下 task 创建/销毁、调度与 GC 开销叠加，表现为
        p99 长尾——实测 30 并发 p50 19.9ms 但 **p99 1142ms**，而同负载的 TCP
        只有 25.5ms（TCP 是「每连接一个常驻协程循环处理」）。

        现在改为 N 个常驻 worker 消费有界队列（上限 max(1024, N*32)），队列满
        时丢弃（UDP 语义允许丢包，客户端会重传）。

        实测参考（30 并发、缓存命中、16 核机器）：
            worker=2   →   88 QPS / p99 3767ms
            worker=4   →  600 QPS / p99 1903ms
            worker=8   →  754 QPS / p99  785ms（最优）
            worker=16  →  724 QPS / p99 1134ms
            worker=24  →  685 QPS / p99 1162ms
            worker=64  →   21.8 QPS / p99 6132ms（常驻 worker 过密）
        对照：每请求 create_task 的旧实现是 727 QPS / p99 1142ms。
        """
        try:
            raw = int(self._data.get("server", {}).get("plain_dns", {}).get("udp_workers", 0))
        except (TypeError, ValueError):
            raw = 0
        if raw > 0:
            return max(1, min(1024, raw))
        # 未显式配置：跟随 cpu_core_limit（0 = 全部核心）
        try:
            limit = int(self.cpu_core_limit)
        except (TypeError, ValueError):
            limit = 0
        if limit > 0:
            return max(1, min(1024, limit))
        import os as _os
        return max(1, min(1024, _os.cpu_count() or 1))

    def _dnssec_section(self) -> Dict[str, Any]:
        """DNSSEC 配置段：优先 upstream.dnssec（新位置），
        回退顶层 dnssec（旧位置），都没有则空字典。
        """
        up = self._data.get("upstream", {}).get("dnssec")
        if isinstance(up, dict):
            return up
        legacy = self._data.get("dnssec")
        return legacy if isinstance(legacy, dict) else {}
    @staticmethod
    def _as_bool(value, default: bool) -> bool:
        """把 YAML 布尔值/常见字符串写法归一化为 bool（非法值回退 default）。"""
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return value != 0
        if isinstance(value, str):
            v = value.strip().lower()
            if v in ("1", "true", "yes", "on", "enable", "enabled"):
                return True
            if v in ("0", "false", "no", "off", "disable", "disabled", ""):
                return False
        return default

    @property
    def dnssec_enabled(self) -> bool:
        return self._as_bool(self._dnssec_section().get("enabled", True), True)
    @property
    def dnssec_mode(self) -> str:
        """DNSSEC 验证模式：ad_check / strict；非法值安全回退 strict。

        旧实现直接返回原始字符串：把 ``strict`` 拼错成 ``strictt`` 时，
        DNSSECValidator 内部所有 ``mode == "strict"`` 判断都会变成 False，
        从而静默退化为 ad_check（无 RRSIG 的应答直接放行）——配置笔误
        等于悄悄关闭严格验证。这里钳制到合法集合，未知值按安全优先取
        strict。
        """
        try:
            mode = str(self._dnssec_section().get("mode", "ad_check")).strip().lower()
        except Exception:
            return "strict"
        return mode if mode in ("ad_check", "strict") else "strict"
    @property
    def dnssec_drop_bogus(self) -> bool:
        return self._as_bool(self._dnssec_section().get("drop_bogus", False), False)
    @property
    def dnssec_require_rrsig(self) -> bool:
        """strict 模式下是否要求响应必须带 RRSIG（否则视为签名被剥离 → bogus）

        默认 False：实测多数国内 DoH 上游（阿里/腾讯等）即使客户端带 DO=1
        也不返回 RRSIG，若强制要求会导致几乎所有域名被丢弃、解析全面失败。
        """
        return self._as_bool(
            self._dnssec_section().get("require_rrsig", False), False)
    @property
    def doh_ipv6_enabled(self) -> bool:
        return self._data.get("server", {}).get("doh", {}).get("ipv6", {}).get("enabled", False)
    @property
    def doh_ipv6_host(self) -> str:
        return self._data.get("server", {}).get("doh", {}).get("ipv6", {}).get("host", "::")
    @property
    def doh_ipv6_port(self) -> int:
        return self._data.get("server", {}).get("doh", {}).get("ipv6", {}).get("port", 8443)
    @property
    def local_dot_enabled(self) -> bool:
        return self._data.get("server", {}).get("dot", {}).get("enabled", False)
    @property
    def local_dot_host(self) -> str:
        return self._data.get("server", {}).get("dot", {}).get("host", "127.0.0.1")
    @property
    def local_dot_port(self) -> int:
        return self._data.get("server", {}).get("dot", {}).get("port", 853)
    @property
    def local_dot_domain(self) -> str:
        return self._data.get("server", {}).get("dot", {}).get("domain", "")
    @property
    def local_dot_cert_path(self) -> str:
        from pathlib import Path
        return str(Path(__file__).parent / self._data.get("server", {}).get("dot", {}).get("cert_path", "certs/localhost.crt"))
    @property
    def local_dot_key_path(self) -> str:
        from pathlib import Path
        return str(Path(__file__).parent / self._data.get("server", {}).get("dot", {}).get("key_path", "certs/localhost.key"))
    @property
    def local_dot_ipv6_enabled(self) -> bool:
        return self._data.get("server", {}).get("dot", {}).get("ipv6", {}).get("enabled", False)
    @property
    def local_dot_ipv6_host(self) -> str:
        return self._data.get("server", {}).get("dot", {}).get("ipv6", {}).get("host", "::1")
    @property
    def local_dot_ipv6_port(self) -> int:
        return self._data.get("server", {}).get("dot", {}).get("ipv6", {}).get("port", 853)
    @property
    def local_doq_enabled(self) -> bool:
        return self._data.get("server", {}).get("doq", {}).get("enabled", False)
    @property
    def local_doq_host(self) -> str:
        return self._data.get("server", {}).get("doq", {}).get("host", "127.0.0.1")
    @property
    def local_doq_port(self) -> int:
        # DoQ 标准端口 = 853（RFC 9250 沿用 DoT 端口）；旧默认 784 是非标准值，
        # 且与 config.yaml 注释/示例不一致。
        return self._data.get("server", {}).get("doq", {}).get("port", 853)
    @property
    def local_doq_domain(self) -> str:
        return self._data.get("server", {}).get("doq", {}).get("domain", "")
    @property
    def local_doq_cert_path(self) -> str:
        from pathlib import Path
        return str(Path(__file__).parent / self._data.get("server", {}).get("doq", {}).get("cert_path", "certs/localhost.crt"))
    @property
    def local_doq_key_path(self) -> str:
        from pathlib import Path
        return str(Path(__file__).parent / self._data.get("server", {}).get("doq", {}).get("key_path", "certs/localhost.key"))
    @property
    def local_doq_ipv6_enabled(self) -> bool:
        return self._data.get("server", {}).get("doq", {}).get("ipv6", {}).get("enabled", False)
    @property
    def local_doq_ipv6_host(self) -> str:
        return self._data.get("server", {}).get("doq", {}).get("ipv6", {}).get("host", "::1")
    @property
    def local_doq_ipv6_port(self) -> int:
        return self._data.get("server", {}).get("doq", {}).get("ipv6", {}).get("port", 853)
    @property
    def plain_dns_enabled(self) -> bool:
        return self._data.get("server", {}).get("plain_dns", {}).get("enabled", False)
    @property
    def plain_dns_host(self) -> str:
        return self._data.get("server", {}).get("plain_dns", {}).get("host", "0.0.0.0")
    @property
    def plain_dns_port(self) -> int:
        return self._data.get("server", {}).get("plain_dns", {}).get("port", 53)
    @property
    def plain_dns_ipv6_enabled(self) -> bool:
        return self._data.get("server", {}).get("plain_dns", {}).get("ipv6", {}).get("enabled", False)
    @property
    def plain_dns_ipv6_host(self) -> str:
        return self._data.get("server", {}).get("plain_dns", {}).get("ipv6", {}).get("host", "::")

    # ---------- 迭代解析上游（根→TLD→权威，顶层 iterative: 段） ----------
    def _iterative_section(self) -> Dict[str, Any]:
        """迭代解析配置段：优先顶层 iterative（新位置，与 upstream: 同级），
        回退 server.plain_dns.iterative（旧位置）。"""
        top = self._data.get("iterative")
        if isinstance(top, dict):
            return top
        legacy = self._data.get("server", {}).get("plain_dns", {}).get("iterative")
        return legacy if isinstance(legacy, dict) else {}

    @property
    def plain_dns_iterative_enabled(self) -> bool:
        """是否启用迭代解析上游（顶层 iterative.enabled；默认 False，走加密上游递归）"""
        return bool(self._iterative_section().get("enabled", False))
    @property
    def plain_dns_iterative_prefer(self) -> bool:
        """迭代解析是否优先（iterative.prefer，默认 True）

        True：首波直接用根服务器迭代（不依赖第三方 DoH），单查询通常 1-5s；
              超过首波预算后仍由加密上游兜底。
        False：加密上游首波优先（25-100ms），迭代只做备用/兜底。
        """
        return bool(self._iterative_section().get("prefer", True))

    @property
    def plain_dns_iterative_root_servers(self) -> List[str]:
        """迭代解析起点：根服务器 IP 列表（留空/省略则用内置 IANA 根列表）"""
        raw = self._iterative_section().get("root_servers")
        if isinstance(raw, list) and raw:
            return [str(x) for x in raw]
        return list(DEFAULT_ROOT_SERVERS)

    @property
    def plain_dns_iterative_timeout_ms(self) -> float:
        """单跳查询超时（毫秒），默认 2000ms"""
        return float(self._iterative_section().get("timeout_ms", 2000))

    @property
    def plain_dns_iterative_max_depth(self) -> int:
        """迭代最大深度（跳数），默认 8"""
        return int(self._iterative_section().get("max_depth", 8))

    @property
    def plain_dns_iterative_strict_dnssec(self) -> bool:
        """严格 DNSSEC：链验证失败（bogus）时丢弃响应返回 SERVFAIL（默认 True）"""
        return bool(self._iterative_section().get("strict_dnssec", True))

    @property
    def plain_dns_iterative_cross_verify(self) -> bool:
        """全局确认：迭代结果与加密上游结果做一致性交叉验证（已废弃，仅保留兼容）"""
        return bool(self._iterative_section().get("cross_verify", True))

    @property
    def plain_dns_iterative_qname_minimization(self) -> bool:
        """QNAME 最小化（RFC 9156，iterative.qname_minimization，默认 true）

        开启后向根/TLD 只发送「下一级名字」（根只看到 com.、TLD 只看到
        example.com.），完整查询名只发给最终权威——减少隐私泄露与根区负载。
        对实现不规范的权威会自动回退全名查询（见 _iterate 的 _minimize 逻辑）。
        """
        try:
            return bool(self._iterative_section().get("qname_minimization", True))
        except Exception:
            return True

    @property
    def plain_dns_iterative_hop_parallel(self) -> int:
        """每跳并行协程数（iterative.hop_parallel，默认 2，钳制 1-4）

        同一跳同时向 N 台候选服务器发非递归查询，先回者胜（哪个快用哪个）；
        已失败的服务器超过本跳候选总数的一半时整跳放弃。N 越大越能避开单台
        坏权威，代价是查询量按 N 倍增加（DNS 查询体很小，默认 2 已足够）。
        """
        try:
            value = int(self._iterative_section().get("hop_parallel", 2))
        except (TypeError, ValueError):
            value = 2
        return max(1, min(4, value))

    @property
    def plain_dns_iterative_family(self) -> str:
        """根/TLD/权威的地址族策略（iterative.family，默认 auto）

        auto = 自动判定哪一族真的能到达权威（见 IterativeResolver.
               _probe_family_integrity）；两族都正常时不限定族。
        ipv4 = 强制只用 IPv4（境内网络常见：v6 不通或不被信任）。
        ipv6 = 强制只用 IPv6（境内 IPv4 根 IP 由镜像应答、不带 DNSSEC 时用）。
        非法值一律退回 auto（绝不因为手误把解析打死）。
        """
        try:
            value = str(self._iterative_section().get("family", "auto")).strip().lower()
        except Exception:
            value = "auto"
        return value if value in ("auto", "ipv4", "ipv6") else "auto"

    @property
    def plain_dns_iterative_ipv4_verify(self) -> str:
        """「无 DNSSEC 能力的地址族」路径的验证策略（iterative.ipv4_verify）

        背景（境内实测）：IPv4 根服务器 IP 由境内镜像应答，镜像不下发任何
        DNSSEC 记录（根 `. DNSKEY` 甚至回 NXDOMAIN），因此这条路径上
        strict DNSSEC 在数学上不可能通过；而 IPv6 方向通常直达真实权威。

          strict      = 维持 strict DNSSEC 判定（不可验证 → 按
                        upstream.dnssec.require_rrsig 决定放行/丢弃）。
          corroborate = **最大有效能防中间人**：这类应答（连同整条链）必须再用
                        「真族」（通常是 IPv6）重解析同一问题做交叉印证——
                        真族答案可用 DNSSEC 验签。判定分两级：
                          * 结构性矛盾（rcode / CNAME 链 / 记录类型结构 /
                            RRSIG 存在性不同）→ 疑似中间人，计 mismatch 并告警；
                          * 仅 A/AAAA 地址内容不同 → CDN 按源地址族调度与轮转
                            的正常行为，计 cdn_variance，不告警。
                        两种情况都改用真族答案；真族拿不到该名字时按
                        require_rrsig 降级放行并在日志里标注「未验证」。
          none        = 不做额外校验（只保可用性，不建议）。

        非法值一律退回 strict（安全优先，绝不因手误静默降级）。
        """
        try:
            value = str(
                self._iterative_section().get("ipv4_verify", "strict")
            ).strip().lower()
        except Exception:
            value = "strict"
        return value if value in ("strict", "corroborate", "none") else "strict"

    @property
    def filter_rules_urls(self) -> List[str]:
        return self._clean_rule_entries(self._data.get("filter", {}).get("rules_urls"))
    @property
    def filter_update_interval(self) -> int:
        return self._data.get("filter", {}).get("update_interval", 0)
    @property
    def hosts_config(self) -> dict:
        return self._data.get("hosts", {})
    @property
    def ech_enabled(self) -> bool:
        return self._data.get("tls", {}).get("ech_enabled", False)
    @property
    def tls_ciphers(self) -> str:
        return self._data.get("tls", {}).get("ciphers", "HIGH:!aNULL:!kRSA:!PSK:!SRP:!MD5:!RC4")
    @property
    def openssl4_dll_path(self) -> str:
        raw = self._data.get("tls", {}).get("openssl4_dll_path", "") or ""
        return self._normalize_path(raw)
    @property
    def openssl4_ca_path(self) -> str:
        raw = self._data.get("tls", {}).get("ca_path", "") or ""
        return self._normalize_path(raw)
    @property
    def ech_configs(self) -> dict:
        return dict(self._data.get("tls", {}).get("ech", {}) or {})
    @staticmethod
    def _normalize_path(path: str) -> str:
        if not path:
            return ""
        return os.path.normpath(path)
    @property
    def process_priority(self) -> str:
        """进程优先级（performance.priority）

        取值：idle / below_normal / normal / above_normal / high /
              none（不改动，继承启动者的优先级）

        默认 below_normal —— 后台 DNS 服务不应该和前台游戏抢 CPU 时间片。
        支持 - 和大小写混写（below-normal / BelowNormal 都能识别）。
        """
        raw = self._data.get("performance", {}).get("priority", "below_normal")
        name = str(raw if raw is not None else "").strip().lower()
        name = name.replace("-", "_").replace(" ", "_")
        return self.PRIORITY_ALIASES.get(name, "below_normal")

    @property
    def native_ping(self) -> bool:
        """是否用进程内 ICMP 取代 ping.exe（network_monitor.native_ping）

        默认 True：Windows 走 iphlpapi!IcmpSendEcho，Linux 走 raw socket。
        置 false 则回退到系统 ping 命令（调试用）。
        """
        raw = self._data.get("network_monitor", {}).get("native_ping", True)
        if isinstance(raw, str):
            return raw.strip().lower() not in ("0", "false", "no", "off", "")
        return bool(raw)

    @property
    def network_monitor_enabled(self) -> bool:
        return self._data.get("network_monitor", {}).get("enabled", True)
    @property
    def all_failed_silent_rounds(self) -> int:
        """进入静默模式的连续全部失败轮数阈值（默认5）"""
        return int(self._data.get("network_monitor", {}).get("all_failed_silent_rounds", 5))
    @property
    def network_monitor_config(self) -> dict:
        return self._data.get("network_monitor", {})
    @property
    def arp_protection_config(self) -> dict:
        raw = dict(self._data.get("network_monitor", {}).get("arp_protection", {}))
        raw.setdefault("gateway_ip", "")
        raw.setdefault("gateway_mac", "")
        raw.setdefault("vxlan_enabled", False)
        return raw
    @property
    def ndp_protection_config(self) -> dict:
        """NDP 防护配置（由 NDPProtection 自行解析）"""
        raw = dict(self._data.get("network_monitor", {}).get("ndp_protection", {}))
        raw.setdefault("gateway_ipv6", "")
        raw.setdefault("vxlan_enabled", False)
        raw.setdefault("nud_window_ms", 80)
        raw.setdefault("nud_threshold", 3)
        raw.setdefault("baseline_learn_ms", 1)
        raw.setdefault("send_ns_probe", True)
        return raw
    @property
    def response_verification_config(self) -> dict:
        """DNS 响应验证配置（多上游一致性 + 异常检测）"""
        return dict(self._data.get("network_monitor", {}).get("response_verification", {}))
    @property
    def response_consistency_enabled(self) -> bool:
        return self._data.get("network_monitor", {}).get("response_verification", {}).get("consistency", {}).get("enabled", True)
    @property
    def response_consistency_min_responses(self) -> int:
        return self._data.get("network_monitor", {}).get("response_verification", {}).get("consistency", {}).get("min_responses", 2)
    @property
    def response_consistency_window_ms(self) -> float:
        return float(self._data.get("network_monitor", {}).get("response_verification", {}).get("consistency", {}).get("consistency_window_ms", 800.0))
    @property
    def anomaly_detection_enabled(self) -> bool:
        return self._data.get("network_monitor", {}).get("response_verification", {}).get("anomaly_detection", {}).get("enabled", True)
    @property
    def anomaly_detection_learning_samples(self) -> int:
        return self._data.get("network_monitor", {}).get("response_verification", {}).get("anomaly_detection", {}).get("learning_samples", 200)
    @property
    def anomaly_detection_z_score_threshold(self) -> float:
        return float(self._data.get("network_monitor", {}).get("response_verification", {}).get("anomaly_detection", {}).get("z_score_threshold", 3.0))
    @property
    def response_verification_max_background_servers(self) -> int:
        """后台验证时最多查询的上游数（随机抽样），减少连接开销。"""
        return int(self._data.get("network_monitor", {}).get("response_verification", {}).get("consistency", {}).get("max_background_servers", 5))
    def get_raw(self) -> Dict[str, Any]:
        return dict(self._data)
    async def update_section(self, section: str, data: dict):
        async with self._lock:
            keys = section.split(".")
            current = self._data
            for k in keys[:-1]:
                current = current.setdefault(k, {})
            current[keys[-1]] = data
            self._save()
    async def update_upstream(self, upstream_type: str, servers: List[str]):
        valid_types = {"bootstrap_resolvers", "doh", "dot", "doq"}
        if upstream_type not in valid_types:
            raise ValueError(f"类型必须为: {valid_types}")
        async with self._lock:
            self._data.setdefault("upstream", {})[upstream_type] = servers
            self._save()
