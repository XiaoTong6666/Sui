# Nightly Build

- **Version:** `v13.5.4.3`
- **VersionCode:** `621`
- **Commit:** [`e79cb0c`](https://github.com/XiaoTong6666/Sui/commit/e79cb0c20832d881f16c24337cf77f8fc953758a)
- **Build time:** `1m 56s`
- **SHA256:** `832919931ed23a53d327deecd7765aa10283c741ea4fe81ca63b0a12315cf109`

## Message

```text
fix(adb-root): Wait for system ADB before restarting adbd, Meow

执行 `init restart` 也会启动已停止的服务，因此启用 Sui ADB Root 可能会唤醒系统级的 `adbd`

在请求重启之前，应先检查 USB/无线调试意图（intent）以及当前运行的 `adbd` 身份。

当系统 ADB 不可用时，将重启请求加入队列，且不计入重试次数，也不重复发起已挂起的重启请求。

在报告状态时，将“等待中”与“成功”或“失败”区分开来，同时保留原有的回调事务值及后端错误语义。

对属性写入操作进行约束；若监督进程（supervisor）退出，则终止其辅助进程，以确保所继承的锁不会在监督进程退出后依然存在。

```
