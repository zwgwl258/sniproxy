# DNS 选路与命令行兼容说明

## 当前托管版：按规则组指定 DNS

一键安装和面板不再按客户端国家／IP 选 DNS。请用空行划分域名组，在「规则组 DNS 设置」选择分组并保存一台 DNS 的 IP。指定 DNS 故障后整组切入全局兜底，连续 3 次恢复复核通过后自动切回。未指定的组直接使用全局兜底，两者都空时才使用默认解析器。

组设置独立存于 `/etc/sniproxy-managed/group-dns.json`，由监测服务发布运行期精确规则路由。保存组 DNS、故障切换与恢复切回均不重启；调整全局兜底列表或域名配置仍会应用配置并重启。完整说明见[首页](README.md#规则组指定-dns故障兜底与自动切回)。

托管服务设置 `SNIPROXY_RULE_GROUPS=1`，会忽略旧的国家／IP resolver 块；升级时先备份再移除它们。不要用下面的旧格式配置当前面板。

## 旧版独立命令行兼容格式（非托管服务）

未设置 `SNIPROXY_RULE_GROUPS` 时仍保留以下 CLI 兼容能力和回归测试；它不是当前面板的选路策略。

这个版本保留原版 HTTP Host / TLS SNI 转发，只改变后端域名由哪台 DNS 解析。同一个进程可监听原来的 80/443。

```conf
resolver {
    nameserver 1.1.1.1
    mode ipv4_only
}

resolver {
    client 192.0.2.10
    nameserver 9.9.9.9
    mode ipv4_only
}

resolver {
    client 198.51.100.0/24
    nameserver 8.8.8.8
    mode ipv4_only
}

table {
    ^(.*\.)?netflix\.ca$ *
}
```

把示例客户端地址替换为代理实际看到的 TCP 来源地址，并保留现有的 listener 配置。
支持 IPv4、IPv6、单 IP 和 CIDR；重叠网段取最长前缀，同等长度取最后声明的规则。
没有匹配时使用不带 client 的 resolver。每个 client 块至少写一个 nameserver。
地址族模式和搜索域由各块单独配置；建议明确写出 mode。
可配置 `client fallback` 全局兜底解析器。客户端专用组未返回可用地址时才尝试兜底组；未配置则保持原行为。目标为字面 IP 的转发不进行 DNS 查询。
所有需要解析的后端域名都适用，不限于示例的 Netflix 规则。
同一个 NAT 公网出口的客户端不能仅靠 TCP 来源 IP 区分。
修改 DNS 配置后重启服务；SIGHUP 不重载 resolver（与上游行为一致）。

## Ubuntu / Debian 构建

```sh
sudo apt-get install build-essential autoconf automake libev-dev libpcre2-dev libudns-dev
autoreconf -fi
./configure --enable-dns
make -j"$(nproc)"
sudo python3 tests/client_dns_integration.py ./src/sniproxy
```

集成测试仅绑定本机回环地址，使用两个临时 DNS 和 HTTP 后端，
验证同域名的并发请求按来源分流，且未匹配客户端使用默认 DNS。
部署前先备份原二进制和配置；要回滚时恢复两者并重启服务。
只允许受信任客户端访问代理，避免把通配转发暴露到公网。
