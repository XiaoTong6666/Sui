# Nightly Build

- **Version:** `v13.5.4.3`
- **VersionCode:** `607`
- **Commit:** [`d550a7b`](https://github.com/XiaoTong6666/Sui/commit/d550a7b7e0e3fc72cd7e53652112c8cfeeb399f3)
- **Build time:** `2m 14s`
- **SHA256:** `a18ebb1f9b42ae504e559cca252aff4a028e45102db02fa4a0871f4d407fe998`

## Message

```text
fix(supervisor): Handle module lifecycle and Zygisk readiness, Meow

模块禁用或标记卸载时，Supervisor 保持存活并停止 Root/Shell，方便重新启用或重新刷入后恢复管理喵（轻轻摇尾巴）

通过 disable 和 remove 标记控制暂停状态，并比较运行中与已安装 Supervisor 的可执行文件身份，让新版实例在旧进程退出并释放锁后接管喵

模块重新启用不代表当前 system_server 已经历 Sui 的 Zygisk 注入流程，因此复用 Companion 的 DEX 交接通道记录 boot ID、PID 和进程启动时间，在启动 Root/Shell 前核对当前进程身份喵

将安装阶段同步查询系统包信息改为 Supervisor 运行期异步刷新，在暂停、注入状态失效或退出时终止并回收 Java Installer，清理对应的临时元数据文件喵

统一复用文件读取与进程启动时间解析逻辑，并精简 Supervisor 接管时的重复身份检查，避免维护多套相同实现喵

```
