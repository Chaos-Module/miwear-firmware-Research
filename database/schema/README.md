# 分片与字段

查询入口为 [query.py](../../tools/query.py)。所有文本使用 UTF-8。大表以 gzip 压缩，每行一个 JSON 对象，无表头。CSV 有表头，嵌套列表或对象使用 JSON 表示，空字段表示未知。按十进制字节读取地址。版本号全程使用字符串。

## 主键与路径

| 数据源 | 查询键 | 内容 |
|---|---|---|
| `database/firmwares.json` | device、version 或 codename | 原始 URL、文件名、完整摘要、字节数、硬件标记、分片目录与计数 |
| `devices/<device>/<version>/modules.jsonl.gz` | firmware_sha256、binary | 根记录、父路径、解析方法、相对位置、SHA-256、格式、尺寸。根记录不计入解包对象数 |
| `code.json` 和 `abi.json` | binary_sha256 | 代码镜像、别名、构建字段位置、节和段、展开表、推断依据、适用的 ABI 属性 |
| `symbols.jsonl.gz` 和 `symbols.csv.gz` | firmware_sha256、binary、evidence[0].slot_offset | 实际注册名、目标入口、表签名、原始名称偏移、置信度 |
| `functions.jsonl.gz` | firmware_sha256、function_id | 推断入口位置、证据、窗口、字节和指令摘要、BL 偏移对 |
| `strings_index.jsonl.gz` | binary_sha256、file_offset | 与适配相关的零结尾标识符，经过前缀筛选，不能当作符号表 |
| `hook_candidates.json`、同名压缩 JSONL 与 CSV | hook_id | 标签、功能类别、入口、表项、依据和跨版本关系 |
| `apps.json`、`services.json`、`build_properties.json` | binary_sha256 及清单字段或行号 | 包声明、AP 启动命令、构建属性 |
| `comparisons/<device>/<from>--<to>/` | 版本对及两端 ID | 摘要、唯一接口配对、模块变化、入口匹配及未匹配集合 |

路径用 `!` 连接父文件和成员名。合成的 `segment-0`、`romfs@<hex>`、资源编号与 `decoded` 表示物理段或派生项。文件名只用于索引。用对应 SHA-256 在本地 `.cache/objects/<前两位>/<完整摘要>` 找到已提取对象。资源的 `parent_offset` 相对直接父对象，ZIP 的 `zip_header_offset` 指向本地文件头。

## 位置和证据

- `binary_sha256` 是解包后代码镜像的 SHA-256。`firmware_sha256` 是原始完整包摘要。跨版本匹配分片依赖同目录 `summary.json` 的两端摘要，CLI 自动补齐。
- `file_offset` 是指定镜像内的位置。注册名记录的该字段指向候选代码。字符串和表项自身的位置分别见 `string_offset` 和 `slot_offset`。结构表的 `stride` 指相邻记录间隔。
- `ELF_SHF_EXECINSTR` 依据 ELF 节计算静态 VA。`inferred_AP_Thumb_alias` 根据观察到的 AP 映射去掉 Thumb 状态位。`binary_file_offset` 仅声明文件位置。所有候选均无已验证的运行时地址。
- `function_id` 为镜像摘要前 16 个十六进制字符加文件偏移，完整摘要仍是核验依据。`stable_id` 用于匹配关系。`table_id` 为表成员集合与间隔的指纹，名称相同但所在表不同的项需分开处理。
- `calls` 中每对数字表示 BL 指令文件偏移及按局部线性布局解出的目标文件偏移。ELF 只保留同节目标。调用关系仅覆盖反汇编前缀，可能存在误判。`prefix_bytes` 是分析窗口长度，完整函数长度仍未知。
- `confirmed` 表示可直接从结构或字段读取。`cross_validated` 表示多项静态证据一致。`inferred` 表示映射或体系结构推断。`candidate` 需要复核。`string_only` 仅确认字符串存在。`unmatched` 表示尚未配对。未知值用 `null` 表示。空数组表示未观察到对应条目。
- `interfaces.json` 的 `added_keys` 和 `removed_keys` 以唯一表签名和标签为单位。单独比较原始标签的结果见 `summary.json` 的 `registration_labels_added` 和 `registration_labels_removed`。

## SQLite

在仓库根目录运行 `python3 tools/build_db.py`。生成的 `evidence` 表有 `kind`、`device`、`version`、`to_version`、`binary`、`name`、`id`、`confidence`、`file_offset`、`static_va` 和 `body`。原始行 JSON 保存在 `body` 中。版本对使用 `version` 表示起始版本。可从 `kind='comparisons'` 关联对应的两端 SHA-256。索引覆盖版本、模块、名称、ID 和文件偏移。

```sql
SELECT device, version, binary, file_offset, confidence
FROM api WHERE name = 'get_point' ORDER BY device, version;

SELECT id, json_extract(body, '$.runtime_verified') AS tested
FROM hooks WHERE device = 'Q66' AND version = '4.100.211' AND name = 'get_point';

SELECT kind, COUNT(*) AS rows FROM evidence GROUP BY kind;
```
