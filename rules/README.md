# 自己维护的规则清单

这个目录放手工维护的清单，配置里用 `lists: [文件名]` 引用。第一行的 `# tidegate:curated`
标记表示这是自己维护的文件，升级安装时不会被覆盖。

- `pinned-social`：社交媒体（含 Telegram 的 IP 段）
- `pinned-verify`：人机验证与支付

清单里一行一条规则，可以写域名、`full:`、`keyword:`、`regexp:`、`ip:`、`geosite:分类`、
`geoip:分类`，以及它们的 `exclude:` 形式。大批量的域名数据来自 `geosite.dat`，这里只写
要引用哪些分类，再补上数据库里没有的条目。
