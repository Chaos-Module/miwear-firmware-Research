# MiWear 固件适配数据库

[English](README_EN.md) · [研究报告](reports/analysis-summary.md) · [适配建议](docs/findings.md) · [数据字典](database/schema/README.md) · [局限](docs/limitations.md)

这里记录 5 个设备系列、9 个完整固件的离线静态分析。先用固件 SHA-256 锁定版本，再按模块查找名称、候选入口和跨版本匹配。仓库只分发自编工具、研究元数据与文档，不分发商业固件、资源内容或设备密钥。

**证据边界**　9 个主镜像都有 NuttX 构建标记。辅助 ELF 没有可恢复的原生符号表条目。5,001 条注册名记录来自名称和函数指针数组，其中 2,638 条有多项静态证据。1,828 个适配候选均未做真机验证。名称出现、前缀一致和二进制兼容是三个不同的判断。

## 固件范围

来源为 [MiWearFirmwareArchives](https://github.com/AstralSightStudios/MiWearFirmwareArchives)。表中仅显示摘要前 12 位，点击版本可查看完整摘要、下载地址和模块。程序应核对[完整 SHA-256、字节数与 Release 资产 ID](manifests/firmware_checksums.json)。

| 系列 | 内部代号 | 版本 | AP 构建标记 | SHA-256 前缀 |
|---|---|---|---|---|
| N67 | n67cn | [3.1.190](devices/N67/3.1.190/analysis_report.md) | best1503 | `77174e6a3998` |
| O66 | o66tc | [3.1.28](devices/O66/3.1.28/analysis_report.md) | best1503 | `03ac3e2b8325` |
| O66 | o66tc | [3.1.33](devices/O66/3.1.33/analysis_report.md) | best1503 | `1426746fd271` |
| P65 | p65 | [3.100.031](devices/P65/3.100.031/analysis_report.md) | best1502p | `29136140c15c` |
| P67 | p67tc | [3.101.043](devices/P67/3.101.043/analysis_report.md) | best1503 | `a4ce85647786` |
| P67 | p67tc | [4.103.053](devices/P67/4.103.053/analysis_report.md) | best1503 | `4df172ed28cd` |
| P67 | p67tc | [4.103.060](devices/P67/4.103.060/analysis_report.md) | best1503 | `722993fbfdef` |
| Q66 | q66u | [4.100.179](devices/Q66/4.100.179/analysis_report.md) | best1503 | `a93678a9bfff` |
| Q66 | q66u | [4.100.211](devices/Q66/4.100.211/analysis_report.md) | best1503 | `ccb3eabf9de3` |

设备系列和内部代号沿用来源清单。芯片取自主镜像的 `CHIP` 字段，未经硬件实测的商品型号保持为空。

## 查询已发布的数据

在仓库根目录运行。查询和元数据验证只用 Python 标准库，无需下载固件。默认输出完整 JSON 数组，`--limit` 可限制条数。版本必须保留前导零。

```bash
python3 tools/query.py devices
python3 tools/query.py firmwares --device Q66
python3 tools/query.py firmwares --codename p67tc
python3 tools/query.py modules --device P65 --module vela_sensor.bin
python3 tools/query.py symbols --device Q66 --version 4.100.211 --module vela_ap.bin --limit 5
python3 tools/query.py api --name get_point --format csv --output get_point.csv
python3 tools/query.py abi --device P65
python3 tools/query.py abi --device P65 --unknown float_abi
python3 tools/query.py hooks --device P67 --version 4.103.060 --category input
python3 tools/query.py hooks --id Q66-4.100.211-009c4a00
python3 tools/query.py functions --device Q66 --version 4.100.211 --id 88b17bc5b6f79429+00612a4a
python3 tools/query.py matches --device Q66 --id 88b17bc5b6f79429+00612a4a
python3 tools/query.py compare --device O66 --from 3.1.28 --to 3.1.33
python3 tools/query.py interfaces --device P67 --from 3.101.043 --to 4.103.060 --changed
python3 tools/query.py services --device P67 --version 4.103.053
python3 tools/query.py apps --device P65
```

`api` 返回有该注册标签的版本。通过 `table_id` 区分不同表内的同名项。可加 `--confidence cross_validated`、`--verified false` 或 `--unknown signature`。查询单个 ELF 的确定属性可用 `abi --confidence confirmed`。同一版里 SHA-256 完全相同的代码副本共用主记录，`code.json` 的 `aliases` 提供路径。

## 如何判断是否需要重新适配

1. 在 [固件目录](database/firmwares.json) 核对来源和摘要，找到对应 `binary` 与 `binary_sha256`。
2. 查看 `compare` 的结构和 ABI 差异，再查 `interfaces` 的同表同名记录。比较 `offset_changed` 和 `prefix_stable`，单独复核移动或指令发生变化的入口。
3. `file_offset` 从解包后的指定文件开头计数。`section_relative_offset` 相对于 ELF 节。`static_va` 可能来自 ELF，也可能来自 AP 地址映射推断，依据见 `address_basis`。`rva` 和未确认的大小、原型均为空。所有地址按字节存成十进制整数。
4. 结合目标应用的声明、属性和启动项查验设备能力。跨设备矩阵只提示名称重叠。无论匹配与否，运行时映射、参数和调用行为仍需设备端验证。

## 数据和复现

| 路径 | 内容 |
|---|---|
| [manifests](manifests) | 原始清单、固定摘要、处理状态 |
| [devices](devices) | 每版索引、构建属性、镜像布局、符号、函数、ABI、候选及报告 |
| [comparisons](comparisons) | 5 组同设备版本对、31 组横向对比、未匹配入口和模块变动 |
| [database](database) | 设备、固件、ABI 和比较目录。大表按设备版本分片 |
| [reports](reports) | 下载记录、阶段状态、工具版本、错误和覆盖率 |
| [tools](tools) · [tests](tests) | 可复现流程、命令行和测试 |

[分析方法](docs/methodology.md)包含 CRC、ZIP、ROMFS、表盘、EGMI 和 LVGL 的解析依据，以及 ARM EHABI、Thumb 直接调用和 Capstone 匹配规则。

```bash
python3 tools/validate.py
python3 -m unittest discover -s tests -v
python3 tools/build_db.py
```

第三条命令从仓库数据生成可选的 `database/miwear.sqlite`。数据库可重新构建，Git 只保存压缩分片。完整分析使用 Linux、Python 3.12、GNU binutils、curl、Git 和 gh。默认读取已固定的 Release 摘要，首次加入新链接时需要可用的 GitHub CLI 会话。

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python tools/analyze_all.py --manifest manifests/firmware_sources.json --sqlite
.venv/bin/python tools/analyze_all.py --offline
.venv/bin/python tools/validate.py --raw
```

追加版本时，在 [firmware_sources.json](manifests/firmware_sources.json) 完整列表中增加一条记录，保留旧记录。按相同命令重建并审查新摘要。新格式可能需要扩展解析器。每个样本独立运行，失败详情进入 `reports/failures.json` 或本地 `.cache/jobs/`。校验会在处理完可用样本后对不完整结果返回非零状态。用 `--jobs 1` 降低并发，`--force` 重跑解包和分析。原始文件及解包缓存仅保存在本地。

[Apache-2.0](LICENSE) 适用于本仓库自编内容。上游固件及其商标、资源权利归各自权利人。
