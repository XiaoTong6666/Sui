# Nightly Build

- **Version:** `v13.5.4.3`
- **VersionCode:** `612`
- **Commit:** [`8f6fbde`](https://github.com/XiaoTong6666/Sui/commit/8f6fbdedbc63f5d643a00aa0401a2e5036f4d7f8)
- **Build time:** `2m 28s`
- **SHA256:** `adc121ed8eca3e2f2238aceda34b322d0d12e6e92d351cef92305f35f470e48f`

## Message

```text
fix(supervisor): Restore missing Android runtime variables, Meow #168

Supervisor在late load时可能只继承到部分Android运行时环境变量，软重启后即使再次执行service.sh，常驻的Supervisor也不会继承新进程的环境喵（轻轻摇尾巴）

现在每次确认system_server就绪后，Supervisor都会在启动Installer和服务前检查六个运行时变量，只补齐缺失或为空的项喵
运行时根目录从/init.environ.rc读取，三个classpath优先采用/data/system/environ/classpath里的有效值，找不到时再用init配置里的值喵

重复启动时会核对实际持锁的进程，确认是同一份可执行文件就保留原来的Supervisor喵
即使system_server在两次轮询之间已经完成重启和注入，也能通过PID和启动时间识别这次更替，等旧服务退出后再拉起新的Root和Shell服务喵

调试日志会记录复用的Supervisor、补齐前后仍缺失的变量名和Java入口，配合Installer和服务进程的退出信息，就能看出启动停在哪一步喵

```
