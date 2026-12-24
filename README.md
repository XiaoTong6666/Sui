# Nightly Build

- **Version:** `v13.5.4.3`
- **VersionCode:** `618`
- **Commit:** [`0a0e9a7`](https://github.com/XiaoTong6666/Sui/commit/0a0e9a7144165ccd3a3b5dd5c9170cb985ee263e)
- **Build time:** `2m 02s`
- **SHA256:** `cc0e39148fbb414cfa37366edae8b5c5fedff570bd7131655dc12d841c08f41e`

## Message

```text
feat(management): Drive runtime adb root switching from the UI, Meow

保存ADB Root配置后，服务还需要一点时间才能确认是否生效，旋转屏幕或离开管理页时也要继续等这次操作的结果喵（轻轻摇尾巴）

把等待回调和状态更新交给应用级的AdbRootController，切换开关和更换后端共用同一套结果处理逻辑，在主线程更新菜单状态，并丢弃操作前发起的过期查询喵

菜单去掉仅下次开机生效的选项，只在服务确认后勾选始终启用或关闭，暂时无法确认时两项都不勾选喵
每次操作只提示一次结果，旧服务需要重启时再提醒用户，单独保存后端偏好时只提示已保存喵（耳朵轻轻动了动）

Material菜单只给可用的选项绑定点击监听，避免切换期间误触禁用项把菜单关掉喵
过滤应用列表时也会先记下这次的搜索词，避免遍历到一半又读到已经清空的查询值喵

```
