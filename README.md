# Cerunite Core

Go 后端提供 OIDC 签发、账号与管理 API、首次安装页和后台任务。启动服务需要 PostgreSQL 和 Redis。

```sh
go build -o cerunite .
./cerunite serve --help
```

`cerunite --version` 显示构建版本。GitHub Release 的程序和容器使用同一个 Git 标签。

[启动配置示例](config.example.yaml)列出了设施参数，[初始数据库结构](internal/infra/database/migrations/001_initial.sql)定义表、约束和索引。[接口契约](contracts/)供 SDK 和发布检查读取。随配套工作区使用时，从同级的 `Cerunite-docs/deployment.md` 开始安装。
