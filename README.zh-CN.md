# onekvm-extension-host

环境包使用 `kind: environment`，安装后即可使用，无需启用，不运行常驻服务。
`kernel_modules` 声明模块依赖，不表示预加载；网络设置只在配置对应接口时加载
所需模块。旧网络环境包升级时清除启用状态并保留设置，不卸载已经加载的模块。
宿主启动和系统升级后的恢复流程也不会预加载环境包的模块。
创建网络接口时，Core 通过仅允许 root 调用的 `LoadNetworkModule(st)` D-Bus 方法
请求白名单内的单个模块，保留的 revision 参数为 0；CLI 入口为
`onekvm-extension load-network-module <module>`。Core 无需获取 `CAP_SYS_MODULE`。
启动准备阶段的 CLI 可直接加载，未启用的 VPN 连接不请求模块。

[English](README.md) | 简体中文

面向 OneKVM 扩展的低内存 D-Bus 生命周期宿主（libsystemd sd-bus）。同一二进制
也是扩展管理 CLI：无参数时认领 `org.onekvm.ExtensionHost1`；`catalog` /
`install` / `enable` 在进程内执行。CLI 入口是 `onekvm-extension`（指向本
二进制的符号链接）。Core 调用 `/usr/bin/onekvm-extension-host`。滚动升级
期间仍提供 `onekvm-extension-manager`。

运行 `kvmfs` 查看存储策略和当前读写状态。自动模式下，存储分区空闲时只读。
编辑文件前运行 `kvmfs rw`，完成后运行 `kvmfs auto` 恢复自动模式。
`kvmfs rw` 在重启后仍然生效。运行 `kvmfs ro` 可禁止写入，
`kvmfs holders` 可列出需要持续写入的已启用插件。

运行 `kvmfs --help` 查看命令。终端默认显示易读文本，管道和文件重定向默认输出 JSON。
脚本可用 `kvmfs --json` 指定 JSON，未分配终端的 SSH 会话可用 `kvmfs --text` 显示文本。

## 插件市场大小

下载大小按当前设备的架构优先级，递归统计插件的 `Pre-Depends`、`Depends` 和
`Recommends`，与 opkg 默认安装策略一致。统计保留版本约束、备选依赖和虚拟包提供者，
共享包只计一次；已安装且满足条件的依赖不增加下载量或空间开销，需要升级的包仍计入。
安装大小来自软件源中解压后的载荷大小，已安装插件仍显示自身占用。缓存同时跟踪
opkg 安装状态、软件源和架构配置。

## 软件源镜像

仅在宿主实际刷新源时（插件市场刷新或 `onekvm-extension refresh`）选源。
`/etc/opkg/onekvm-feed.conf` 原子切换为软链接，指向镜像内默认配置，或
`/data/pkg-state/opkg/feeds/` 中的镜像配置。命令行 `opkg update` 和下载直接
使用同一活动源，不触发测速；备选配置不放入 `/etc/opkg/*.conf`。

宿主先 HTTPS GET 默认源的 `Packages.asc`；不可达或完整签名更新失败时，
并行探测镜像，按请求耗时从快到慢尝试。每次探测最多四秒，机型、系统版本、
源名称和验签策略保留。全部更新失败恢复原配置；下次宿主刷新时默认源恢复可达
便优先切回。内置源禁用或已被手动定制时不改写，自定义源也不参与自动替换。

镜像列表由 OE 的 `ONEKVM_FEED_MIRROR_ORIGINS` 按通道生成到
`/usr/share/onekvm/feed-mirrors`，并加入 `trusted-feed-prefixes`。
预览版使用 `pkg-dev.sgp.onekvm.org` / `pkg-dev.tyo.onekvm.org`，稳定版使用
`pkg.sgp.onekvm.org` / `pkg.tyo.onekvm.org`。尚未搭建的地址探测失败后跳过，
稳定版不切到开发源。

## 编译和测试

```sh
cargo build --release --locked
cargo test --locked
sh tests/test-marketplace-rpc.sh
```

清理测试需要 OE 的原生 opkg，会自动在工作区查找 x86-64 sysroot。工作区外的构建可将
`ONEKVM_OPKG_NATIVE_SYSROOT_COMPONENTS` 设为 `tmp/sysroots-components/x86_64` 目录。
可用 `cargo test --locked real_opkg -- --nocapture` 单独运行清理测试，也可设置
`ONEKVM_SKIP_REAL_OPKG=1` 显式跳过。

组件自有 OpenEmbedded 配方位于 `oe-recipes`。它同时安装 systemd
和 D-Bus 策略。旧 `onekvm-plugin-manager` 包由本包替换并提供升级兼容，其命令名仍
是指向这个 Rust 二进制的符号链接。

开发目录同步、页面刷新和恢复正式插件的拟议流程见
[插件开发者模式设计](docs/extension-developer-mode.md)。当前仅为设计草案，
其中的开发者模式命令与 API 尚未实现。

## 直接方法与动态目录

`detail <id>` 命令（Core 的 `GET /api/extensions/{id}` 也使用该接口）返回插件声明的
`permissions` 和 `kernel_modules`。`package_dependencies` 读取所属已安装软件包的
直接 `Depends` 依赖并保留版本约束；没有匹配当前插件版本的安装记录时为 `null`，未声明依赖时为空数组。
插件文件会在 A/B 系统槽切换后保留。当前槽缺少匹配记录时，宿主可从另一槽读取
与活动插件版本一致的记录；当前槽的匹配记录始终优先，包括未声明依赖的记录。
验证通过的依赖记录按软件包和插件版本保存在 `/data/pkg-state/extensions`，在后续
系统更新后仍可读取。无法写入保存目录时，已确认的依赖仍会正常返回。
可安装插件的依赖来自软件源元数据；系统插件通过 opkg 文件列表查找其注册文件所属的软件包。

API v2 manifest 可以将 `methods` 声明为数组。方法可以提供插件包内的相对
`command` 和带类型的 `args`；标记为 `"secret": true` 的参数必须是字符串，
宿主会从 JSON 请求中校验，但不会追加到进程参数。完整请求通过标准输入传给
命令。纯命令扩展不需要常驻 entrypoint，也不需要健康检查。命令方法也可以
搭配 legacy `entrypoint` 守护进程，但不要同时声明 `controller`。

manifest 中的 `kernel_modules` 由具备权限的 D-Bus 宿主在启用和恢复时加载，
纯命令环境插件也遵循此规则。管理 CLI 不自行加载模块，Core 等调用方不需要
`CAP_SYS_MODULE`。

已启用的扩展可以原子写入
`$ONEKVM_EXTENSION_DATA/directories-output.json`，动态发布运行时目录：

```json
{
  "directories": [{
    "id": "gateway-0011223344556677",
    "name": "Lab NAS",
    "kind": "virtual-media",
    "role": "gateway",
    "path": "gateways/gateway-0011223344556677",
    "location": "data",
    "writable": false
  }]
}
```

动态项会和 manifest 中的静态 `directories` 合并，只在插件启用时可见。动态项
必须使用安全相对路径和 `location: "data"`，不能与静态 ID 重复；最多 32 项，
输出文件最大 64 KiB。写入时应使用原子 rename，避免 catalog 读到不完整 JSON。可选 `name` 用于显示用户填写的目录名称
（最多 255 UTF-8 字节、不能含控制字符）；`id` 仍作为稳定标识。

## 按连接启动

入口进程型扩展可声明 `socket_activation`，用 `address_setting` 和
`port_setting` 指定配置中的监听地址和 TCP 端口。地址必须是 IPv4/IPv6
数字地址，端口为 1–65535 的整数，并声明 `network` 权限。

宿主创建同名的 `.socket` / `.service` 瞬态单元，使用 `Accept=no`。
进程通过 `LISTEN_PID` / `LISTEN_FDS` 接收 fd 3 的监听 Socket；成功的
空闲退出后，systemd 会在下次连接时重新启动进程。监听前配置和 Core
授权已经准备好，进程继续使用宿主的沙箱和资源限制。禁用、升级、配置
更改时先停止监听，再停止服务；两者都随 Core 生命周期关闭。后台把
正在监听的扩展视为可用。此声明不与 controller 或 `settings_reload: "watch"`
组合。完整字段例子见 [English README](README.md#socket-activation)。

## 扩展包清理

卸载或回滚后的支持包清理失败时，宿主会记录错误，留待下次安装或卸载重试，包括
因软件包脚本失败而仍处于待移除状态的软件包。
清理先移除使用方，再移除依赖包。达到 30 秒后，当前 opkg 移除会继续到结束，
余下的包留待下次安装或卸载清理。软件包脚本运行缓慢时，扩展包操作可能需要等待。
如果支持包脚本卡住，D-Bus 和 FFI 的状态变更请求会返回 Busy。CLI 的软件包事务会等待锁释放。
如果通过 CLI 安装时需要先刷新软件源，而刷新时锁仍被占用，就会返回 Busy。
脚本退出或管理员重启设备后，下一次安装或卸载会继续清理剩余支持包。
宿主在服务请求期间重试启动时发现的未完成扩展事务。

请在扩展安装、卸载或恢复开始前或结束后直接运行 opkg。直接运行 opkg 不经过扩展
管理器锁，可能在宿主最后一次核对身份与移除包之间更改该包。

## 许可证

GPL-3.0-only，详见 [LICENSE](LICENSE)。

插件升级事务、失败恢复、通用贡献项通知与实机验收见
[扩展生命周期](docs/extension-lifecycle.md)。
