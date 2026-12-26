# N67 3.1.190

[原始文件](https://github.com/AstralSightStudios/MiWearFirmwareArchives/releases/download/firmware-miwear.watch.n67cn-v3.1.190-5a75fc0d/miwear.watch.n67cn_v3.1.190_full_77174e6a.bin) · SHA-256 `77174e6a39987ba6820796c3a20987c02fd3853fda0b85560bd5bddfad22deb4`

解析 6,908 个文件或容器，包括 5 个 ROMFS。固件内按内容去重后有 5 个代码镜像。

| 镜像 | 类型 | 芯片 | 架构证据 | 入口候选 | 注册名 | Hook 候选 |
|---|---|---|---|---:|---:|---:|
| `segment-0` | bes-image | best1503 | Thumb · inferred | 2,081 | 0 | 0 |
| `table!data/ota/boot/vela_bl.bin!vela_bl.bin` | bes-image | best1503 | Thumb · inferred | 318 | 0 | 0 |
| `table!data/ota/boot/vela_bl2.bin!vela_bl2.bin` | bes-image | best1503 | Thumb · inferred | 1,736 | 0 | 0 |
| `table!data/ota/app/vela_ap.bin!vela_ap.bin` | bes-image | best1503 | Thumb · inferred | 26,217 | 480 | 204 |
| `table!data/ota/app/vela_factory.bin!vela_factory.bin` | bes-image | best1503 | Thumb · inferred | 8,160 | 0 | 0 |

原生 ELF 符号 0 条。注册名有 294 条获得多项静态证据。候选均未做真机测试。

## 适配依据

见 [ABI](abi.json)、[地址映射与展开表](code.json)、[配置](build_properties.json)、[启动项](services.json)、[快应用声明](apps.json) 和 [候选证据](hook_candidates.json)。

主镜像的调用约定与对象布局未确认。应用声明只反映包所请求的能力，启动命令可能有条件。

此设备只有一个样本，参见[跨设备矩阵](../../../comparisons/cross_device/matrix.json)。
