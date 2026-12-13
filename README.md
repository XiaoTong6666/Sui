# Nightly Build

- **Version:** `v13.5.4.3`
- **VersionCode:** `604`
- **Commit:** [`513fc1b`](https://github.com/XiaoTong6666/Sui/commit/513fc1b293970fbbd64ed6cbc706d0da02fe774e)
- **Build time:** `1m 55s`
- **SHA256:** `3019ba7e3f4cd8cda5b7bb7f87c81da91ae9b5b97e8d70985a555fd0ea189ac5`

## Message

```text
fix(ui): correct popup placement near screen edges, Meow

弹出菜单使用 WRAP_CONTENT 高度时，定位阶段无法可靠判断下方剩余空间，导致靠近屏幕底部的菜单被裁切。

展示前测量菜单的实际高度，使 PopupWindow 在下方空间不足时自动选择上方位置。保留原有样式和操作逻辑。

```
