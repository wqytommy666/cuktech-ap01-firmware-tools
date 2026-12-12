# AP01 BL618 BootROM 只读取证 Runbook

适用对象：`njcuk.enstor.ap01`（BL618-BL4，NuttX，SPI Flash；容量以 probe 为准，4/8 MB 级）
前置结论来源：`cuktech-protocol-re/AP01_POGO_UART_FINDINGS.zh-CN.md` §17
配套工具：`ap01_flash_analyze.py`（离线解析 dump，不接触设备）

## 0. 为什么只剩这条路

REA 已把 0041/0055 的软件上传链路定位到指令级并排除：

- `miIO.ota` 的 `parse` 对 `signed_file==0` **无条件**返回 `-10`；
- 唯一提交启动槽的动作是 `install` 成功后的 `boardctl(0xff13)`，它会改写 BFPT；
- 下载阶段写入的槽首字节被取反标记为"未完成"，未通过 `verify`+`apply` 就不会
  被 bootloader 采用；
- `miIO.ota_install` 只是状态查询，FDS 的"签名 URL"只是 HTTP 预签名。

因此想改 0041/0055 的显示内容，只能在 **BootROM 层**直接读写 Flash：
BootROM 不经过 app 的 PEM/ECDSA 验签，能整片读出、也能整片写回。

## 1. 边界与安全规则

本阶段的唯一目标是 **只读**。下列动作在没有单独、明确确认前一律不执行：

- 擦除（`flash_uart(..., erase=True)`、sector/block erase）；
- 写入（`flash_uart()` + `FlashImage(...)`）；
- 改写 BFPT、eFuse、boot2 或任一 FW 槽；
- 用 `miIO.ota` 投递任何镜像。

硬件侧同样有不可逆风险：

- 不要把 5 V 接到 UART 引脚；只用 3.3 V 电平的 USB-UART；
- 先确认 GND，再连 TX/RX；TX 先不接，确认对方 TX 后再交叉；
- 上电前用万用表确认目标测试点与 GND、与 3.3 V 均无短路；
- BOOT 引脚在正常启动时必须恢复原电平（通常下拉），否则设备不进系统。

## 2. 需要准备

| 项目 | 说明 |
|---|---|
| USB-UART | 3.3 V 电平，支持 2 Mbps（CH340 只能到 1 Mbps，优先 CP2102N/FT232H） |
| 逻辑分析仪 | 可选但强烈建议：先只接收，确认 UART0 波特率与引脚 |
| 万用表 | 通断/电压，用于找 GND 与确认 BOOT 电平 |
| 细导线/探针 | 屏幕内部测试点通常很小，建议焊接 0.1 mm 漆包线 |
| 备份介质 | dump 至少存两份，分别放不同磁盘 |

## 3. 工具

本阶段需要一个 **明确支持读 Flash** 的 UART BootROM 工具。按可靠性：

| 工具 | 能否读 | 说明 |
|---|---|---|
| `Staars/blflashcommand`（Python） | ✅ | 有 BL618 配置，提供 `--probe` 与 `--read ADDR:LEN`，以及 `read_flash_uart()` API；本 runbook 采用它 |
| Bouffalo `BLFlashCommand`（DevCube 自带） | 视版本 | 官方 GUI/CLI；`--help` 里若有读档选项才可用，先确认再操作 |
| `bflb-mcu-tool` / `bflb-iot-tool` | ❌ | 只有写入/烧录功能，不能读 |
| `spacemeowx2/blflash`（Rust） | ✅ | 但面向 BL602，BL618 不保证可用 |

安装被采纳的工具（在 `cuktech-ap01-tools` 内，使用独立虚拟环境）：

```bash
python3 -m venv .venv-bootrom
. .venv-bootrom/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install blflashcommand
```

或用源码：`git clone https://github.com/Staars/blflashcommand`，然后
`uv sync` 或 `python3 -m pip install .`。

要点：

- 芯片名用 `bl618`（不要用 `bl618dg` 或 `bl616`；BL616/BL618 的 BootROM
  标记相同，工具里 `bl618` 只是选择正确的 loader 配置）；
- `--interface uart`；BOOT 拉高后复位进入 download 模式；
- ROM 握手固定用 `speed_uart_boot`（BL618 为 500 kbaud），`--baudrate`
  只决定之后 loader 的传输速率；2 Mbaud 不稳时降到 500000，不要改别的；
- macOS 端口形如 `/dev/cu.usbserial-XXXX` 或 `/dev/cu.SLAB_USBtoUART`；
- 该工具的 probe/read 只配置 Flash、不写 Flash、也不写 eFuse；
  eFuse 需要另找读取途径（见 §8）。

## 4. 找测试点

拆开后盖/屏蔽罩后需要找到 5 个点：

| 信号 | 判定方法 |
|---|---|
| GND | 断电，与 USB-C 外壳/PCB 大面积地通断为 0 Ω |
| UART0 TX | 上电瞬间有 115200 8N1 启动日志（先只接收） |
| UART0 RX | TX 确认后，用 USB-UART 的 TX 接上去试握手 |
| BOOT | 上电时为低，拉高后复位进入 BootROM |
| RESET | 拉低使芯片复位（或直接短接 RST 测试点） |

Pogo 五针里的 `/dev/ttyS1` 是应用层 UART1，**不是** BootROM 口，也不是 UART0
控制台；不要用它做 ISP。

推荐顺序：

1. 断电测 GND 通断；
2. 只接 GND + 逻辑分析仪/串口 RX，上电抓 115200 原始流；
3. 看到 `Boot2`/NuttX 启动日志，确认 TX 与波特率；
4. 再接 USB-UART TX 到 RX，准备握手；
5. 最后处理 BOOT 与 RESET。

## 5. 进入 / 退出 BootROM

进入（芯片在复位释放时采样 BOOT）：

1. 断电；
2. BOOT 拉高到 3.3 V；
3. 给电（或拉低 RESET 再释放）；
4. 保持 BOOT 高，运行 `blflashcommand` 握手；
5. 握手成功后可以释放 BOOT（工具已接管）。

退出：

1. 断开工具；
2. BOOT 恢复低电平（或原来的上下拉状态）；
3. 复位一次，设备应正常从 Flash 启动。

如果拉高 BOOT 后仍从 Flash 启动，常见原因：BOOT 点找错、上拉不够强、复位时序
不对、或 eFuse 关闭了 UART boot。此时停止盲试，先记录现象。

## 6. 只读命令序列

以下命令使用 §3 安装的 `blflashcommand`（Python）。所有操作都只读：`--probe`
和 `--read` 不会写 Flash，也不会写 eFuse。

### 6.1 先 probe，再用 Python API 读头部 64 KiB

```bash
blflashcommand --interface uart --chipname bl618 \
  --port /dev/cu.usbserial-XXXX --baudrate 2000000 --probe
```

`--probe` 会给出 JEDEC ID、MAC 和 boot 信息。Flash 容量从 JEDEC ID 的
capacity 字节换算（或直接读 probe 日志里的容量行）：`0x400000` = 4 MiB，
`0x800000` = 8 MiB。**以 probe 报告为准，不要套用固定容量。**

确认能握手后，用 Python API 读头部并落盘（`--read` 只适合看十几字节，不适合
几万字节的十六进制输出）：

```bash
python3 - <<'PY'
from blflashcommand import read_flash_uart
port = "/dev/cu.usbserial-XXXX"
res = read_flash_uart(
    0, 0x10000, chip="bl618", port=port, baudrate=2000000, include_probe=True
)
print("jedec", res.probe.jedec_id, "mac", res.probe.mac_address)
print(res.probe.log)  # 这里会打印 JEDEC/容量/loader 信息
open("artifacts/ap01-flash-head.bin", "wb").write(res.data)
d = res.data
print("size", len(d), "first4", d[0:4])
for base in (0xE000, 0xF000):
    print(hex(base), d[base:base+4], "crc@+0xC", d[base+0xC:base+0x10].hex())
assert len(d) >= 0x10000, "short read"
assert d[0xE000:0xE004] == b"BFPT", d[0xE000:0xE004]
assert d[0xF000:0xF004] == b"BFPT", d[0xF000:0xF004]
print("head looks like an AP01 flash")
PY
```

> `ProbeResult` 只暴露 `jedec_id`/`mac_address`/`log`，**没有现成的字节容量字段**；
> 容量从 `res.probe.log` 里的 JEDEC 行读取，或按 JEDEC capacity 字节换算，不要猜。

两份 BFPT magic 同时成立，才能说明"读到的确实是 AP01 的 Flash，且地址换算没有偏移"。
`0x0` 通常是 Boot2 的 `BFNP` 头，但不同批次可能不同，所以这里只打印、不做硬断言。
任一 BFPT 断言失败都不要继续全片读取，先排查地址/容量/芯片型号。

### 6.2 读全片

先按 probe 日志报告的容量确定 `size`（4 MiB=`0x400000`，8 MiB=`0x800000`），
再一次读完：

```bash
python3 - <<'PY'
from blflashcommand import read_flash_uart
port = "/dev/cu.usbserial-XXXX"
size = 0x800000  # 用 probe 报告的容量替换
dump = read_flash_uart(0, size, chip="bl618", port=port, baudrate=2000000)
open("artifacts/ap01-full.bin", "wb").write(dump.data)
print("wrote", len(dump.data), "bytes")
PY
```

如果容量不确定，可按 1 MiB 分块读，连续两块全 `0xFF` 时停止（仍建议最终用
probe 报告的容量复核）：

```bash
python3 - <<'PY'
from blflashcommand import read_flash_uart
port = "/dev/cu.usbserial-XXXX"
parts, ff = [], 0
for i in range(32):  # 最多按 32 MiB 探测，通常远小于此
    start = i * 0x100000
    r = read_flash_uart(start, 0x100000, chip="bl618", port=port, baudrate=2000000)
    if r.data.count(0xFF) == len(r.data):
        ff += 1
        if ff >= 2:
            break
    else:
        ff = 0
    parts.append(r.data)
open("artifacts/ap01-full.bin", "wb").write(b"".join(parts))
print("wrote", sum(len(p) for p in parts), "bytes")
PY
```

> 若一次读整片在 2 Mbaud 下不稳定，就先降到 500000 重试，或分块多次调用
> `read_flash_uart(start, 0x100000, ...)` 再拼接。不要用 `0xFF` 填充占位，
> 否则后续分区校验会误判。

### 6.3 复读校验

至少再完整读一遍，比较两个 dump 的 SHA-256。不一致就重读，直到两次一致。
只有一致的 dump 才能作为写入基线：

```bash
shasum -a 256 artifacts/ap01-full.bin
```

## 7. 立即解析 dump

```bash
python3 ap01_flash_analyze.py artifacts/ap01-full.bin
```

工具会输出：

- 两份 BFPT 的 magic / version / entryCnt / age / header CRC / entries CRC 状态；
- 当前生效的表（有效 CRC 中 age 最大的一份）；
- 分区表；
- FW 活动槽地址；
- 每个 FW 槽的 BFNP 头 CRC、镜像长度、镜像 SHA-256、已知版本匹配；
- 若某个槽首字节为 `0xBD`（`~'B'`），判定为未完成的 OTA 并告警。

确认三件事后再谈写入：

1. 两份 BFPT 至少一份 `crc ok`，且分区不越界；
2. `Active FW slot` 的地址与 `ro.boot.current_slot` 的预期一致；
3. 两个 FW 槽都能被识别（例如 A 槽 `1.0.2_0041`、B 槽 `1.0.2_0031`）。

任一槽显示 `UNFINISHED slot` 都说明该槽曾被写入但未通过 `apply()`，不要把它当作
可启动镜像使用。

辅助用法：

```bash
# 期望当前启动的是 0041，否则退出码 1
python3 ap01_flash_analyze.py artifacts/ap01-full.bin --expect-active 0041
# 机器可读输出
python3 ap01_flash_analyze.py artifacts/ap01-full.bin --json > artifacts/ap01-full.json
```

## 8. eFuse 与安全启动

`reference/efuse_bootheader_cfg.conf` 是 SDK 的**模板**（全 0），**不是**设备
实际烧录值，不能拿来判断安全启动是否开启。

需要在只读阶段确认的位（定义见 `reference/bflb_port_boot2.h`）：

| 位 | 含义 | 影响 |
|---|---|---|
| `sign_cfg`（sw_usage_0 bit 7） | Flash 镜像安全启动 | 为 1 时 boot2/app 镜像必须带有效签名 |
| `ef_sboot_en` | 安全启动总开关 | 为 1 时 BootROM/boot2 校验链生效 |
| `uartboot_disable`（bit 4） | 关闭 UART 下载 | 为 1 时只能走 USB/SDIO 或 JTAG |
| `bootrom_protect`（bit 0） | 保护 BootROM | 为 1 时通常无法再改启动配置 |
| `jtag_cfg`（bit 11:9） | JTAG 使能 | 决定是否能硬件调试 |
| `sf_pin_cfg`（bit 19:14） | SPI 引脚复用 | 影响外部读写 Flash |

获取方式按可靠性排序：

1. 用支持 eFuse 读取的 Bouffalo 工具（DevCube 的 eFuse 页 / 对应 CLI）直接读并保存；
2. 通过 UART0 控制台进入 NuttX NSH，用固件自带的 `/dev/efuse` 读取
   （app 内有 `/dev/efuse` 和 `Failed to read efuse`，但 **没有** 找到现成
   `efuse` NSH 命令，需要先确认命令表）；
3. 若都不可用，只能进入 §9 的**写入阶段**（需单独明确确认）做一次可回滚实验：
   先在非活动槽原样回写与 dump 相同的字节并回读校验，重启确认仍正常启动。
   这只验证写通链路，**不能**证明 boot2 是否校验签名。

> `blflashcommand` 的 probe/read 不读取 eFuse；不要把它当成 eFuse 工具。

安全启动开启并不等于不能改：如果 boot2 只校验 boot2 自身而 app 校验在 app 层
（REA 已证明 app 层校验在 `miIO.ota` 路径上），直接改写非活动槽并切 BFPT 仍可能
启动。这一点必须用"可回滚的槽实验"验证，而不是静态猜测。

## 9. 写入门槛（需单独确认）

只有同时满足以下条件，才进入写入阶段，且每次写入前都要再次确认：

- [ ] 整片 dump 两次读取 SHA-256 一致，且已异地备份；
- [ ] `ap01_flash_analyze.py` 能解析出两份 BFPT（header CRC 与 entries CRC 均 ok）、
      active slot、两槽版本，且没有任何槽被标记 `UNFINISHED`；
- [ ] 已确认目标槽是**非活动槽**，且其 `length` 足够容纳新镜像；
- [ ] 已确认 boot2 的回滚行为（README：最新镜像异常时回退旧槽）；
- [ ] 已准备好恢复路径：能再次进入 BootROM，且有原始 dump；
- [ ] 已明确告知用户：写入后可能无法启动、需要再次拆机恢复。

首选的第一次写入应当是 **原样回写非活动槽**（内容不变），用来验证：

- 写入/擦除/校验链路可用；
- BFPT 不被意外修改；
- 重启后仍从原槽启动。

这次"无变化写入"通过后，才考虑写入真正修改过的镜像。

## 10. 恢复策略

任何写入前先固定以下恢复流程：

1. 断电，BOOT 拉高，复位进入 BootROM；
2. 用 `blflashcommand` 的写入 API 回写完整备份（这会擦写，必须已获得明确确认）：

   ```python
   from blflashcommand import FlashImage, flash_uart
   flash_uart(
       [FlashImage("artifacts/ap01-full.bin", 0)],
       chip="bl618", port="/dev/cu.usbserial-XXXX", baudrate=2000000,
       verify=True, reset_after=True,
   )
   ```
3. 断电，BOOT 恢复低电平，复位；
4. 串口确认启动日志，`GET /screen.gif` 恢复。

如果整片回写后仍不启动，检查：

- Flash 容量/型号是否与 dump 一致（换过 Flash 的机器不能直接用旧 dump）；
- 是否写到了错误的起始地址；
- BFPT 两份是否都被正确写回（`0xE000` 与 `0xF000`）。

## 11. 已知未知项

- AP01 的 eFuse 实际值未知（模板文件不能代表设备）；
- BootROM 是否校验 boot2 镜像、boot2 是否校验 app 镜像，尚未用实测确认；
- Flash 实际容量与型号未知，分块读取会给出答案；
- 0041/0055 的 BFPT 布局是否与 README 的通用 4 MB 示例一致未知，
  必须由 dump 解析结果决定，不能套用示例地址；
- 是否有第二块 Flash / 外置 PSRAM 未知。

## 12. 附录：本工具使用的结构

### BFPT（每份 16 + 36 × entryCnt + 4 字节）

table 头（16 字节）：

| 偏移 | 类型 | 字段 |
|---|---|---|
| 0x00 | u32 | magic `0x54504642`（`BFPT`） |
| 0x04 | u16 | version |
| 0x06 | u16 | entryCnt（≤ 16） |
| 0x08 | u32 | age |
| 0x0C | u32 | header CRC-32，覆盖 `[0x00, 0x0C)` |

entry（36 字节）：

| 偏移 | 类型 | 字段 |
|---|---|---|
| 0x00 | u8 | type |
| 0x01 | u8 | device |
| 0x02 | u8 | active_index |
| 0x03 | char[9] | name |
| 0x0C | u32 | address[0] |
| 0x10 | u32 | address[1] |
| 0x14 | u32 | length[0] |
| 0x18 | u32 | length[1] |
| 0x1C | u32 | reserved（boot2 未使用） |
| 0x20 | u32 | age |

紧随 entry 数组之后（`0x10 + 36 × entryCnt`）还有一个 4 字节 entries CRC-32，
覆盖整段 entries。因此最大表长 `= 16 + 16 × 36 + 4 = 596` 字节，正是 boot2
一次读取的长度。写入路径会：`age++` → 重算 header CRC 存 `+0x0C` → 重算 entries
CRC 存到 entries 末尾。

> app 内部结构在 Flash 表前还多一个 `valid` 字节（加 3 字节对齐），所以内存里
> 看到的是 `4 + 596 = 600` 字节；写入 Flash 时仍从 `magic` 开始。

### BFNP bootheader（256 字节）

| 偏移 | 类型 | 字段 |
|---|---|---|
| 0x00 | char[4] | `BFNP`（CPU0）/ `BFAP`（CPU1） |
| 0x04 | u32 | revision |
| 0x08 | u32 | flash cfg magic `FCFG` |
| 0x64 | u32 | clk cfg magic `PCFG` |
| 0x78 | u32 | basic flags（sign/encrypt/no_segment/crc_ignore/hash_ignore） |
| 0x7C | u32 | group_image_offset（通常 `0x1000`） |
| 0x80 | u32 | aes_region_len |
| 0x84 | u32 | image length |
| 0x88 | u8[32] | image SHA-256（hash_ignore=0 时有效） |
| 0xFC | u32 | header CRC-32，覆盖 `[0x00, 0xFC)` |

镜像起点 = bootheader 地址 + `group_image_offset`；镜像长度 = `image length`。
AP01 的 `1.0.2_0031/0041/0055` 三个包都设置了 `crc_ignore=1`、`hash_ignore=1`，
所以只能校验 header CRC，镜像完整性靠 dump 复读与 SHA-256 比对。
