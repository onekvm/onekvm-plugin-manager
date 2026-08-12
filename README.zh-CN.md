# onekvm-plugin-manager

[English](README.md) | 简体中文

OneKVM 运行时扩展生命周期管理器。它负责安装和验证扩展 IPK，通过 extension
host 管理扩展进程，并实施资源、设备、端口、凭据和文件系统权限策略。

仓库同时包含扩展控制器、扩展日志和 IPK 布局的协议文档。

## 编译和测试

```sh
go build ./...
go test ./...
```

OpenEmbedded 配方仍保留在 `meta-onekvm` layer，因为软件包、系统用户、可信
feed 配置和升级钩子属于发行版集成逻辑。

## 许可证

MIT，详见 [LICENSE](LICENSE)。
