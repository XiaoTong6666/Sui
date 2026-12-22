# Nightly Build

- **Version:** `v13.5.4.3`
- **VersionCode:** `611`
- **Commit:** [`3b34bc1`](https://github.com/XiaoTong6666/Sui/commit/3b34bc11c548fd114a9d5daca0c04b1bb7d756d7)
- **Build time:** `2m 51s`
- **SHA256:** `b34abe26f97e90cee9530e28595d15a3a43cad5cf31967751795c5c5bc7a7f86`

## Message

```text
fix(management): Guard menu callbacks after view teardown, Meow

工具栏初始化完成后，按钮和菜单项的点击回调仍可能晚于页面销毁。用创建菜单时的视图生命周期和锚点挂载状态判断点击是否有效，避免旧回调访问已分离的 Fragment 喵。

关闭菜单时不再通过 requireContext() 查询主题，销毁视图时关闭主菜单，并忽略旧界面的搜索、窗口边距和快速滚动回调。

```
