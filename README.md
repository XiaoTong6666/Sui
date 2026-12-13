# Nightly Build

- **Version:** `v13.5.4.3`
- **VersionCode:** `606`
- **Commit:** [`d6fb8b5`](https://github.com/XiaoTong6666/Sui/commit/d6fb8b57bebaae74428bb814e388c69b4af35d6c)
- **Build time:** `2m 36s`
- **SHA256:** `536083476b773d2a533e598e68d78b4c70ac127c40c4c9da11465c0ded399b3e`

## Message

```text
fix(server): upgrade HiddenApi and retain package service fallback, Meow

升级 HiddenApi compat/stub 到 JitPack 1b018df，适配 Android 17 的 PackageManager 和 UserManager 接口。

将 compileSdk 提升到 37.2，满足新依赖的 AAR 元数据要求，保持 targetSdk 与最低系统版本不变。

保留通过 ServiceManager 重新获取 PackageManager Binder 的回退逻辑，避免失效 Binder 被误判为应用列表为空。

```
