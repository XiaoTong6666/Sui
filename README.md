# Nightly Build

- **Version:** `v13.5.4.3`
- **VersionCode:** `610`
- **Commit:** [`f695408`](https://github.com/XiaoTong6666/Sui/commit/f6954089d16b308bf35d2aa2e64411710b2d8a00)
- **Build time:** `2m 17s`
- **SHA256:** `172f707e5ff9eb0e989733f409a9df55a80a339cf90036ea9f0571b47ec09082`

## Message

```text
fix(management): Skip stale toolbar callbacks, Meow

管理页销毁或重建后，之前投递到工具栏的回调仍可能执行，导致已分离的 Fragment 调用 requireActivity() 时崩溃。

初始化菜单按钮前检查 Fragment 是否仍附着，并确认当前绑定的根视图就是投递回调时的视图喵

```
