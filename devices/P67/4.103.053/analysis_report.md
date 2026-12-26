# P67 4.103.053

[原始文件](https://github.com/AstralSightStudios/MiWearFirmwareArchives/releases/download/firmware-miwear.watch.p67tc-v4.103.053-e5c72597/miwear.watch.p67tc_v4.103.053_full_4df172ed.bin) · SHA-256 `4df172ed28cd7b9b9a558eec3d5de868691b23fe5e0e08f6cac8fc9aa3e29071`

解析 18,088 个文件或容器，包括 5 个 ROMFS。固件内按内容去重后有 4 个代码镜像。

| 镜像 | 类型 | 芯片 | 架构证据 | 入口候选 | 注册名 | Hook 候选 |
|---|---|---|---|---:|---:|---:|
| `vela_ap.bin` | bes-image | best1503 | Thumb · inferred | 34,823 | 647 | 203 |
| `vela_ota.bin` | elf | best1503 | Thumb · confirmed | 2,578 | 0 | 0 |
| `vela_resource.bin!prebuild/vela_recovery.bin` | elf | best1503 | Thumb · confirmed | 4,351 | 0 | 0 |
| `vela_resource.bin!prebuild/vela_factory.bin` | elf | best1503 | Thumb · confirmed | 10,723 | 0 | 0 |

原生 ELF 符号 0 条。注册名有 294 条获得多项静态证据。候选均未做真机测试。

## 适配依据

见 [ABI](abi.json)、[地址映射与展开表](code.json)、[配置](build_properties.json)、[启动项](services.json)、[快应用声明](apps.json) 和 [候选证据](hook_candidates.json)。

主镜像的调用约定与对象布局未确认。应用声明只反映包所请求的能力，启动命令可能有条件。

- [3.101.043 → 4.103.053](../../../comparisons/P67/3.101.043--4.103.053/summary.json) 有 21,406 对入口匹配。
- [4.103.053 → 4.103.060](../../../comparisons/P67/4.103.053--4.103.060/summary.json) 有 41,283 对入口匹配。
