# 合成测试数据库

同目录的 `GeoIP2-City-Test.mmdb`、`GeoIP2-Country-Test.mmdb` 和 `GeoLite2-ASN-Test.mmdb` 来自 MaxMind 官方格式测试库：

https://github.com/maxmind/MaxMind-DB/tree/b532ae5dbdbdb04a9588a631af0030e01cbcdcd0/test-data

固定版本为读取库上游使用的测试数据提交。许可证见同目录 `LICENSE-MIT`。

Copyright (c) 2013–2026 MaxMind, Inc.

测试文件只含少量合成记录。demo 或生产环境要显示真实 IP 的地区，须安装真实地理数据库。生产数据库由部署者独立取得并更新。
