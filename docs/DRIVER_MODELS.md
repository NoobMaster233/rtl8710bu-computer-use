# Windows 指令模型

`research/realtek-usb-wifi/mce-research/` 提供原驱动指令的离线模型源码与数值配置。运行时需自行提供与 provenance 中 SHA256 对应的 circlass.sys、hidir.sys 和原始配置；可从自己的测试系统读取。仓库不包含 Windows 驱动、PDB或完整系统 manifest。

释放回归测试先构造按键帧、end-of-stream 和中性帧，再检查驱动实际的报文队列。候选编码另经过实际校验及 HID 报告转换。模型没有修改系统驱动，也不向系统注入键鼠。
