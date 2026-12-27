# 内置内核与地理数据库目录说明

本目录用于存放从源码构建 ProxyPicker `src_v8` 时所需的第三方运行时二进制文件（**不随 Git 源码树提交**，已由 `.gitignore` 忽略）。

若您仅需直接运行软件，请前往 [Releases](https://github.com/wuerchenai-cell/ProxyPicker/releases/latest) 下载已完整内置的便携包 `ProxyPicker-8.2.1-win-x64.zip`，解压即用。

如需自行从源码构建，请在执行 `scripts/build_release.ps1` 前将以下 Windows x64 文件放置于本目录：

- `mihomo.exe`：官方 [Mihomo Meta](https://github.com/MetaCubeX/mihomo) 内核（推荐 `v1.19.x` 及以上）
- `Country.mmdb`：GeoIP Country 数据库
- `geoip.dat`：GeoIP 规则库
- `geosite.dat`：GeoSite 域名规则库
- `ASN.mmdb`：ASN 归属数据库
