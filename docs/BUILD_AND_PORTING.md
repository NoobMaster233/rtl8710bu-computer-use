# 构建与移植

## 可直接复现的离线核心

`tools/check_portable.py` 只依赖系统 C 编译器、Python cryptography 和 Mbed TLS 源码。它运行真实 C 协议测试、配置生命周期检查、20,000 轮畸形报文检查及串行输入队列测试。

Mbed TLS 固定版本：2.28.10，提交 `2fc8413bfcb51354c8e679141b17b3f1a5942561`。上游：https://github.com/Mbed-TLS/mbedtls。

## Cortex-M4F 与设备集成

工具链：arm-none-eabi-gcc 12.2.1。Realtek SDK 固定提交 [`da1deaab5fec3bb582ab23e38c0110a332ffce03`](https://github.com/pvvx/RTL0B_SDK/commit/da1deaab5fec3bb582ab23e38c0110a332ffce03)。源码中的构建脚本采用 SDK 真实 API，并为实卡 ROM2 建立独立导入表。

当前工程的参考 SDK 构建与实卡集成构建分别保留。实卡构建入口为 `tools/build_scan.py` 的 `--owner-rpc` 分支，以及 MCE 下的 `build_runtime_probe.py --channel-neutral`（v22 分通道中性补发；`--neutral-retry` 保留 v21 构建，`--neutral-release` 保留 v20 构建） 和启动包装器 `build_stage2.py`；各脚本 `--help` 给出准确开关。

集成构建使用使用者自己持有的原厂 ROM、不可变 App、RTOS 导出和存储布局记录来校验调用。相关脚本中的私有输入路径说明了其格式；原始二进制与设备密钥不随源代码分发。原项目的研究构建记录仍有固定设备的文件名和哈希，移植时应先生成自己的审核记录。

Flash 布局：原 Boot/App 保留；网络扫描/联网代码在专门的回收区；私有配置与逐页启动记录使用独立已核布局。成功安装前后均读取完整 2 MiB，代码扇区逐页核对，包装器最后提交。安装器与激活试验分开执行，元数据只进行已审核的单 bit 切换。

本仓库发布源代码和构建逻辑；设备映像由对应的 SDK 与自身基线生成。请从离线核心开始，再处理硬件集成。
