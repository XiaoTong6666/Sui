# Nightly Build

- **Version:** `v13.5.4.3`
- **VersionCode:** `603`
- **Commit:** [`49a1fe5`](https://github.com/XiaoTong6666/Sui/commit/49a1fe5528c4f7a2b1c9c71d60918baab83efd15)
- **Build time:** `2m 09s`
- **SHA256:** `4949f02898fa806df2b8c051367e4b86e2f2e6eeb259853a3aee4f5e42218d59`

## Message

```text
fix(supervisor): avoid inheriting stale working directories, Meow

模块更新或软重启后，Supervisor 可能保留已失效的工作目录。

在 Spawn 的子进程执行 execv 前切换至根目录，避免 app_process 在初始化系统属性时因 getcwd 失败而崩溃。

```
