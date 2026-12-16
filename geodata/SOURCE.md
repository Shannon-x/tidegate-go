# 数据来源

`geosite.dat` 是 [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)
发布的 `dlc.dat`，MIT 许可证（全文见同目录的 `LICENSE.v2fly`），未作修改。

- 版本：20261215090911
- SHA-256：`07289bd272656454bea236b3a9366aff01cf1886ebba2534e9218402c8522047`（与发布页的 `dlc.dat.sha256sum` 一致）

安装后用 `tidegate fetch-geo -c /etc/tidegate/config.yaml` 更新到最新版本。该命令下载后先按发布方给出的
SHA-256 校验、再确认文件能正常解析，才会替换本地文件。

仓库里没有附带 `geoip.dat`（约 16 MB）。需要 `geoip:` 规则时，在配置里写上 `geodata.geoip` 的路径再运行
`fetch-geo`，默认从 [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) 下载：
这一份除了各国地址段，还带 `telegram`、`netflix`、`google`、`twitter`、`facebook`、`cloudflare` 等服务的地址段。
v2fly 官方的 `geoip.dat` 只有国家和 `private`。
