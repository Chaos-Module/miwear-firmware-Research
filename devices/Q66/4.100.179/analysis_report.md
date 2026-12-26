# Q66 4.100.179

[原始文件](https://github.com/AstralSightStudios/MiWearFirmwareArchives/releases/download/firmware-miwear.watch.q66u-v4.100.179-a88f0ed5/miwear.watch.q66u_v4.100.179_full_a93678a9.bin) · SHA-256 `a93678a9bfff68dfa36fe3ff59f8ae2c4040156c75d7559bd3fe2ab2e90ac951`

解析 11,639 个文件或容器，包括 6 个 ROMFS。固件内按内容去重后有 3 个代码镜像。

| 镜像 | 类型 | 芯片 | 架构证据 | 入口候选 | 注册名 | Hook 候选 |
|---|---|---|---|---:|---:|---:|
| `vela_ap.bin` | bes-image | best1503 | Thumb · inferred | 33,291 | 553 | 203 |
| `vela_ota.bin` | elf | best1503 | Thumb · confirmed | 2,921 | 0 | 0 |
| `vela_resource.bin!vendor/prebuild/vela_recovery.bin` | elf | best1503 | Thumb · confirmed | 4,623 | 0 | 0 |

原生 ELF 符号 0 条。注册名有 293 条获得多项静态证据。候选均未做真机测试。

## 适配依据

见 [ABI](abi.json)、[地址映射与展开表](code.json)、[配置](build_properties.json)、[启动项](services.json)、[快应用声明](apps.json) 和 [候选证据](hook_candidates.json)。

主镜像的调用约定与对象布局未确认。应用声明只反映包所请求的能力，启动命令可能有条件。

- [4.100.179 → 4.100.211](../../../comparisons/Q66/4.100.179--4.100.211/summary.json) 有 30,743 对入口匹配。
