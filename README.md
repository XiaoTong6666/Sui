# Nightly Build

- **Version:** `v13.5.4.3`
- **VersionCode:** `620`
- **Commit:** [`7e28ed4`](https://github.com/XiaoTong6666/Sui/commit/7e28ed4dfdb06790dbee0ea11d179bd950f8884d)
- **Build time:** `2m 05s`
- **SHA256:** `2a73959c6daf2d9a972805aa575f022144979b750696c8614c0529162f4f20fb`

## Message

```text
refactor(storage): Consolidate Sui configuration and runtime files, Meow

从旧版升级后请完整冷重启一次，热更新和软重启都无法保证旧进程退出并重新生成运行状态喵（认真地竖起耳朵）

原本一次设置变更要分别写入好几个标记，Supervisor可能读到不同批次的开关和请求号喵 现在由root server把ADB Root开关、后端、请求号和KernelSU no-escape一起写进/data/adb/sui/settings.conf，同一次更新共用一份快照，临时文件同步到磁盘后再原子替换，Supervisor和shell子进程只读，Native和Java都能识别LF、CRLF和CR换行喵

首次迁移按已发布版本的enable_adb_root、enable_adb_root_injection和ksu_no_escape标记恢复开关，已开启时生成新请求号，旧请求和回执都不沿用，新配置写入成功才清理旧标记喵 文件格式损坏时用默认设置重建，遇到I/O读取异常则保留原文件，查询暂用默认值并拒绝基于这次读取保存修改喵（小心地收好旧配置）

sui_main探测到KernelSU不支持no-escape时通过启动参数通知root server关闭该选项，写回失败只记录警告，继续启动服务喵 Supervisor读不到有效配置时跳过本轮协调，确认ADB Root关闭且请求仍匹配后清理seclabel喵

SystemUI和Settings的身份信息合并到/data/adb/sui/packages，Installer写入临时文件并回读校验后再原子替换喵 Supervisor定期检查磁盘文件，发现缺失、损坏或身份不一致时停止两个server并安排重建，保留上次确认的身份用于比较，重建失败就等待重试，正常后台刷新期间仍可用有效缓存拉起服务喵

每次启动前清理旧的sui_shell运行目录，生成随机路径并通过参数交给root server，省去shell_dir_name喵 root server先给授权快照的临时文件设置0644权限再原子替换，避免shell收到通知时还读不了文件喵 shell server先注册FileObserver再读sui_uids.txt，核对切换编号、每行授权和末尾记录数后才替换内存快照，这样也能分清合法的空授权和被截断的文件喵（轻轻摇了摇尾巴）

保留uid_configs表结构，把快捷方式Token迁入新增的metadata表，已有的非空Token优先，只有记录缺失或值为空时才补写，回读成功才缓存并删除旧文件，拿不到Token时跳过快捷方式创建，数据库损坏重建后原Token也会丢失喵

日志采集器把PID写进持有的logcat.lock，启动时清理旧logcat.pid和shell_dir_name，旧固定运行目录清理成功或确认不存在后才删除install_boot_id喵 示例脚本post-install.example.sh随模块发布，用户自己的post-install.sh仍放在数据目录喵（收好工具）

```
