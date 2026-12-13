# Nightly Build

- **Version:** `v13.5.4.3`
- **VersionCode:** `605`
- **Commit:** [`9e74267`](https://github.com/XiaoTong6666/Sui/commit/9e74267e5581c80250ab484d376a7b76bfddfe13)
- **Build time:** `2m 52s`
- **SHA256:** `63edbeb7c8b9fc74c14dab6254a25788941916639f57c20debcee76cf5c207ad`

## Message

```text
fix(server): handle PackageManager queries across Android versions, Meow

修复软重启后 Sui 应用列表查询可能复用失效 PackageManager Binder 的问题，回退查询直接从 ServiceManager 获取当前服务

```
