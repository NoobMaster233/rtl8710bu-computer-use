# RTL8710BU Computer Use

把已验证的 **RTL8188GU / RTL8710BU** USB 无线网卡，改成通过 Wi-Fi 接收认证命令、通过 USB 执行键盘和鼠标输入的设备。它是供 Agent 调用的物理输入端：观察屏幕与模型决策在控制端，网卡负责执行。

## 当前成果

| 环节 | 实测状态 |
| --- | --- |
| 芯片与存储 | Cortex-M4F、UMC A-cut / ROM2、2 MiB 普通 Flash、2.4 GHz Wi-Fi |
| 设备自身联网 | 扫描、关联、DHCP、局域网通信通过 |
| Flash 自主启动 | v22 已安装；64.661 秒完整自主验收通过 |
| 无线到 USB | v22 捕获 198 个输入 USB 包，原 Linux 解码器得到 50 帧，零错误 |
| 原驱动持续运行 | v22 保留 mceusb，30 秒认证及错误包/重传检查通过 |
| Windows 原生驱动 | usbcir 正常加载，问题码 0；eHome 键盘、鼠标设备出现 |
| Windows 真实输入 | `wifi-test`、鼠标移动和左右键已实测 |
| Windows 中性释放 | 最终 v22 连续释放与实机录屏待移回 Windows |

v22 在释放后额外补发 4 次中性状态，间隔 80 毫秒。键盘和鼠标独立保留补发，新动作只替换自己通道的旧状态，直接全零报告也会补发。输入故障注入检查 1,249 例、owner 9 组、启动 10 组、Boot 22 组通过。v21 的跨通道漏释放模型已复现，v21 固件重建逐字节相同。

自主运行试验已完成联网、认证、真实 USB 捕获与正常维护退出；完整 2 MiB 存储和 93 KiB 保留内存恢复核对均通过。

输入使用 **MCE/eHome 兼容链路**。控制端采用固定 88 字节认证报文，包含会话、序号、有效期、重传去重和按键租期。设备 Wi-Fi 凭据及控制密钥由使用者自行配置。

## 源码布局

- `firmware/rtl8710bu-wifi-hid/`：控制核心、配置、启动计数、网络任务、输入适配器。
- `firmware/rtl8710bu-usb-hid/mce/`：独立编码器、单 owner 队列、运行时及测试。
- `firmware/rtl8710bu-boot/`：启动包装器、存储迁移源码及离线模型。
- `scripts/`：当前硬件的诊断、受限写入和验收工具。
- `docs/`：硬件、构建、移植和实测说明。

## 先运行离线核心检查

需要 Python 3.11+、C 编译器和 Mbed TLS 2.28.10 源码。

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python tools/check_portable.py --mbedtls /path/to/mbedtls-2.28.10
```

这条命令编译真实 C 核心，检查加密协议、配置、重放处理、租期及输入队列，不访问 USB 设备。

## 设备集成

当前移植面向实测的 **UMC A-cut / ROM2 与 2 MiB 存储布局**。固件构建还需要匹配的 Realtek SDK、无线固件和使用者自己保存的原厂 ROM/App 基线。构建过程、输入文件和固定版本见 [构建与移植](docs/BUILD_AND_PORTING.md)。

硬件脚本保留严格的映像哈希、完整存储比对与显式 `--run` 门槛。先建立自己的芯片和存储基线，再审核布局与安装计划。项目的原始设备备份、真实网络配置和厂商二进制保存在各自使用者本地。

[硬件说明](docs/HARDWARE.md) · [协议与数据流](docs/ARCHITECTURE.md) · [验证记录](docs/VALIDATION.md)

原创源码采用 MIT，第三方测试材料按各文件标记及 [第三方说明](THIRD_PARTY_NOTICES.md)处理。
