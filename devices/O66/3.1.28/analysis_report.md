# O66 3.1.28

[原始文件](https://github.com/AstralSightStudios/MiWearFirmwareArchives/releases/download/firmware-miwear.watch.o66tc-v3.1.28-de5aeaa5/miwear.watch.o66tc_v3.1.28_full_03ac3e2b.bin) · SHA-256 `03ac3e2b832596ebdd6563e81c7a02bfa46161e15e31109bd1a697946142034b`

解析 7,865 个文件或容器，包括 11 个 ROMFS。固件内按内容去重后有 2 个代码镜像。

| 镜像 | 类型 | 芯片 | 架构证据 | 入口候选 | 注册名 | Hook 候选 |
|---|---|---|---|---:|---:|---:|
| `vela_ap.bin` | bes-image | best1503 | Thumb · inferred | 27,205 | 547 | 203 |
| `vela_ota.bin` | bes-image | best1503 | Thumb · inferred | 2,165 | 0 | 0 |

原生 ELF 符号 0 条。注册名有 293 条获得多项静态证据。候选均未做真机测试。

## 适配依据

见 [ABI](abi.json)、[地址映射与展开表](code.json)、[配置](build_properties.json)、[启动项](services.json)、[快应用声明](apps.json) 和 [候选证据](hook_candidates.json)。

主镜像的调用约定与对象布局未确认。应用声明只反映包所请求的能力，启动命令可能有条件。

- [3.1.28 → 3.1.33](../../../comparisons/O66/3.1.28--3.1.33/summary.json) 有 21,960 对入口匹配。
