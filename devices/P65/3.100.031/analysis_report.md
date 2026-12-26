# P65 3.100.031

[原始文件](https://github.com/AstralSightStudios/MiWearFirmwareArchives/releases/download/firmware-miwear.watch.p65-v3.100.031-8b23c927/miwear.watch.p65_v3.100.031_full_29136140.bin) · SHA-256 `29136140c15c9493b496795e4eb9beda8a9b40d010f7ae31c5fcd0d9237530a8`

解析 17,686 个文件或容器，包括 7 个 ROMFS。固件内按内容去重后有 8 个代码镜像。

| 镜像 | 类型 | 芯片 | 架构证据 | 入口候选 | 注册名 | Hook 候选 |
|---|---|---|---|---:|---:|---:|
| `vela_ap.bin` | bes-image | best1502p | Thumb · inferred | 33,185 | 443 | 203 |
| `vela_audio.bin` | bes-image | best1502p | Thumb · inferred | 5,344 | 0 | 0 |
| `vela_ota.bin` | elf | best1502p | Thumb · confirmed | 2,330 | 0 | 0 |
| `vela_resource.bin!vendor/wt/ota_boot.bin` | bes-image | best1503 | Thumb · inferred | 451 | 0 | 0 |
| `vela_resource.bin!vendor/wt/best1503_ibrt.bin` | bes-image | best1503 | Thumb · inferred | 2,373 | 0 | 0 |
| `vela_resource.bin!vendor/factory/vela_factory.bin` | bes-image | best1502p | Thumb · inferred | 13,328 | 0 | 0 |
| `vela_resource.bin!system/prebuild/vela_recovery.bin` | elf | best1502p | Thumb · confirmed | 3,804 | 0 | 0 |
| `vela_sensor.bin` | bes-image | best1502p | Thumb · inferred | 3,804 | 0 | 0 |

原生 ELF 符号 0 条。注册名有 292 条获得多项静态证据。候选均未做真机测试。

## 适配依据

见 [ABI](abi.json)、[地址映射与展开表](code.json)、[配置](build_properties.json)、[启动项](services.json)、[快应用声明](apps.json) 和 [候选证据](hook_candidates.json)。

主镜像的调用约定与对象布局未确认。应用声明只反映包所请求的能力，启动命令可能有条件。

此设备只有一个样本，参见[跨设备矩阵](../../../comparisons/cross_device/matrix.json)。
