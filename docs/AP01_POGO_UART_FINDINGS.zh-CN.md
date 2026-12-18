# AP01 五触点 UART 协议：固件级逆向记录

> 固件：`ap01-1.0.2_0031.bin`（SHA-256 `8a721fc8…e5c1cb`）
> 平台：Bouffalo BL618 / BL616，RISC-V32 little-endian，NuttX
> 分析路径：REA v7.0.0（CLI/MCP）+ Ghidra provider，辅以 GNU `riscv64-elf-objdump` 与 Capstone
> 本文只记录**能从固件直接读到**的事实；推断项单独标注 `[推断]`。
> 约束：不得把本文偏移复用到其它 build；`1.0.2_0041` 明确不支持。

---

## 0. 地址映射与镜像

- 文件是 Bouffalo 的 `BFNP` / `FCFG` 头，不是 ELF。
- 代码段线性映射：`VA = 0x9ffff000 + file_offset`。
  - `file_offset 0x1000` → `VA 0xa0000000`（入口代码）。
  - `file_offset 0x1b828c` → `VA 0xa01b828c` = 字符串 `/dev/ttyS1`。
- 为让 REA/Ghidra 按 RISC-V 解析，可包一层最小 ELF32（`EM_RISCV=243`）：
  - 一个 `PT_LOAD`：`p_offset=0`，`p_vaddr=p_paddr=0x9ffff000`，`p_filesz=p_memsz=len(fw)`。
  - `e_entry=0xa0000000`。
  - 见同目录 `ap01-1.0.2_0031.elf`（由脚本从 `artifacts/ap01-1.0.2_0031.bin` 生成）。
  - `file` 结果：`ELF 32-bit LSB executable, UCB RISC-V, soft-float ABI`。

关键模块字符串（`VA`）：

| 字符串 | VA |
|---|---|
| `PogoPinMng/UartComm.c` | `0xa01c6aac` |
| `PogoPinMng/PogoPinMng.c` | `0xa01c69cc` |
| `PogoPinMng/EsUnitProtocol.c` | `0xa01ebc94` |
| `PogoPinMng/UsbIfaceMng.c` | `0xa01ea664` |
| `PogoPinMng/UsbIfaceOta.c` | `0xa01ec594` |
| `PogoPinMng/UiIFaceMng.c` | `0xa01e9a10` |
| `PogoPinMng/MiIotMng.c` | `0xa01c702c` |
| `/dev/ttyS1` | `0xa01b828c` |

---

## 1. 线格式（已确认）

```text
A5  +  ESCAPE( [interface, command, length, payload…, crc_lo, crc_hi] )  +  5A
```

- `A5`：帧开始；`5A`：帧结束；`AA`：转义前缀。逻辑数据里的 `A5` / `AA` / `5A` 前面加 `AA`。
- 逻辑体为 `[interface:u8, command:u8, length:u8, payload:bytes[length], crc:u16_le]`。
- CRC 覆盖 `[interface, command, length, payload…]` 全部字节，不含 2 字节 CRC。
- CRC 算法：**CRC-16/CCITT(XMODEM)**，`poly=0x1021`，`init=0x0000`，不反射，`xorout=0`；线上低字节在前。

### 1.1 CRC 的固件证据

- 固件内 CRC 表位于 `VA 0xa0488db0`，前 8 个 16-bit 表项：

```text
0000 1021 2042 3063 4084 50a5 60c6 70e7
```

即标准 CRC-16/XMODEM 查表。
- 接收解析在 `VA 0xa00efc62` 调用（`a0=0` 初值，`a1=buffer`，`a2=len-2`），返回值与帧尾 2 字节比较。
- 用已知启动帧交叉验证：

```text
A5 00 D1 00 16 26 5A
   ^iface=00 ^cmd=D1 ^len=00 ^crc=0x2616(LE 16 26)
```

对 `00 D1 00` 计算 CRC-16/XMODEM 得 `0x2616`，与线上完全一致。

---

## 2. 接收状态机（`UartComm.c`，已确认）

解析函数约在 `VA 0xa00afd54`–`0xa00afe50`。上下文（`ctx`）关键偏移：

| 偏移 | 含义 |
|---|---|
| `ctx+0x2f` | 当前已收逻辑字节数 / 写索引 |
| `ctx+0x30` | 帧状态（0 空闲，1 已见 `A5`，2 收帧中，3 完成） |
| `ctx+0x31` | 转义标志（见到 `AA` 置 1） |

行为：

1. 空闲时见 `0xA5`：清 `ctx+0x2f`，状态置 1。
2. 见 `0xAA`：置转义标志；下一个字节按原值收入，不参与控制判断。
3. 收帧中见 `0x5A`：结束。
   - 若逻辑长度 `n <= 4` 直接丢弃（最短合法帧为空 payload 的 5 字节）。
   - 用 `ctx` 缓冲区前 `n-2` 字节算 CRC，与最后 2 字节 `(hi<<8)|lo` 比较。
4. CRC 通过后：把逻辑体的 `[command, length, payload…]` 拷到描述符区（`VA 0x62fcb3dc` 附近，`+0x32` 起），然后调用注册回调：

```c
callback(command, length, payload_ptr);
```

回调指针存放在 RAM `0x62fcb9b0`，在 `UartComm` 初始化时写入 `0xa00b47ea`。

> 这说明「命令分发」发生在 `0xa00b47ea`，而不是 UartComm 层。

---

## 3. 命令分发器（`VA 0xa00b47ea`，已确认结构）

签名：

```c
void dispatch(uint8_t command, uint8_t length, const uint8_t *payload);
```

入口 `switch (command)` 的 case 集合（来自反汇编比较链）：

```text
0x23 0x24 0x50 0x51 0x52 0x55 0x56 0x57 0x58 0x59 0x5B 0x5E
0x60 0x61 0x62 0x63 0x64 0x65 0x66 0x67 0x68
0xD1
```

每个 case 的跳转目标（`VA`）：

| 命令 | 处理体 VA | 观察到的行为（置信度） |
|---|---|---|
| `0x23` | `0xa00b4a9a` | 把全局 `0x62fca7ec` 置 2，并调用 `0xa00aa798`、`0xa00ab544`；连接/模式事件 `[中]` |
| `0x24` | `0xa00b4ab6` | 若 `0x62fcb9c3==1` 调 `0xa00b0f8a`，否则调 `0xa018cff8`；事务完成/ACK `[中]` |
| `0x50` | `0xa00b4dee` | 以 `len = (*(u8*)0x62fcb709)<<3 & 0xF8` 向 `0x62fcaa04` 发请求并遍历列表 `[中]` |
| `0x51` | `0xa00b561a` | 同上，请求缓冲 `0x62fcaa0c` `[中]` |
| `0x52` | `0xa00b4886` | **Get Remote Dev Info**：payload[0]=index，magic=`0x2b010112`，解析 20 字节设备信息 + 子记录 `[高]` |
| `0x55` | `0xa00b4b30` | 向 `0x62fca7f0` 发 24 字节请求；解析 `u16@+2` 的 `0x0A01/0x0A02` 类型，并读 `u16@+16 / +18` `[中]` |
| `0x56` | `0xa00b5b3e` | 要求 `length==13`；payload[0]=index；遍历链表（步长 424），记录 12 字节 `[中]` |
| `0x57` | `0xa00b5ab0` | 向 `0x62fcb9e0` 发 6 字节请求；读取 `+2`，按 `0x62fcb708` 状态机处理 `[中]` |
| `0x58` | `0xa00b49d6` | 向 `0x62fcb9d8` 发 4 字节请求；检查指针非空后置 `0x62fc4cbd=0` `[中]` |
| `0x59` | `0xa00b59b4` | 向 `0x62fcaa08` 发请求；遍历列表，步长 424，比较 `0x2000` 标志 `[中]` |
| `0x5B` | `0xa00b5bfa` | 处理 3 字节，写 `0x62fc4d14`；与 `0x62fcb709`、`0x62fcb6fd-2` 比较 `[中]` |
| `0x5E` | `0xa00b5c5e` | 向 `0x62fcb700` 发 3 字节请求；更新设备 `+9/+10/+11` 字段并置变更掩码 `[中]` |
| `0x60` | `0xa00b4a10` | 调 `0xa01a9842(0x62fcb9de,1)`；若 `0x62fcb70c==3` 调 `0xa00ab520` `[中]` |
| `0x61`–`0x68` | `0xa00b5f26` | 调 `0xa01a9842(0x62fcb9de,1)`；`0x62` 额外把 `0x62fcb6fe=100` 并回一帧（`0x261`）`[中]` |
| `0xD1` | `0xa00b4a3e` | **版本响应**：向 `0x62fcb3d4` 发 7 字节请求；日志 `Get Version Type=0x%02x`；解析版本/校验和/MAC `[高]` |

> `[高]` = 直接读到结构/字段；`[中]` = 读到调用与常量，语义为推断命名。

---

## 4. `0x52`：远端设备信息（已确认字段偏移）

`0xa00b4886` 起：

```c
uint8_t idx = payload[0];
item = lookup_item(idx);              // 0xa00aa9dc
memcpy(&hdr, payload + 1, 8);         // 8 字节头
// 日志: "Usb Iface %d Get Remote Dev Info Len = %d, Head=0x%08x, Type=%d, BB=0x%02x, CCDD=0x%04x"
if (*(uint32_t*)&hdr != 0x2b010112) fail;
dst = item->ptr_at_40;                // lw s2,40(s5)
memcpy(dst, payload + 5, 20);         // 20 字节设备信息
item->state = 0x4000;                 // sw 0x4000,0(s5)
```

### 4.1 主结构（20 字节，偏移由日志参数实参直接对应）

日志格式串：`Soc=%d,Type=%d,ver=%d,AN=%d,CN=%d,H=%d,W=%d,Cap=%d,DN=%d,WN=%d,MIP=%d,MOP=%d,MuxN=%d,PID=%d`
（`VA 0xa01ed284`，日志行号 652）

| 偏移 | 宽度 | 字段 |
|---|---|---|
| `+0` | u16 | `Soc` |
| `+2` | u8 | `Type` |
| `+3` | u8 | `ver` |
| `+4` | u8 | `AN` |
| `+5` | u8 | `CN` |
| `+6` | u8 | `H` |
| `+7` | u8 | `W` |
| `+8` | u16 | `Cap` |
| `+10` | u8 | `DN` |
| `+11` | u8 | `WN` |
| `+12` | u16 | `MIP` |
| `+14` | u16 | `MOP` |
| `+16` | u8 | （未打印，保留） |
| `+17` | u8 | `MuxN` |
| `+18` | u16 | `PID` |

> 偏移与日志参数顺序一一对应，来自 `0xa00b492e`–`0xa00b4988` 的实参装载。

### 4.2 两族 `0x52` 响应（magic 区分）

`0x52` 的 payload 实际有两族，靠 `payload[1..4]` 的 32-bit head 区分：

| head（小端 bytes） | 含义 | 数据起点 |
|---|---|---|
| `0x2B010112`（`12 01 01 2B`） | 主设备信息，20 字节 | `payload+5` |
| `0x2B010114`（`14 01 01 2B`） | 类型化子记录，12/24 字节 | `payload+5`，类型 = `payload[8]` |

- 比较点在 `0xa00b48f8`（`0x2B010112`）与 `0xa00b5cfc`（`0x2B010112+276 = 0x2B010114`）。
- 类型化子记录的类型字节位于记录 `+3`，也就是 `payload[8]`；分发 `switch` 在 `0xa00b5d00`。

### 4.3 类型化子记录（已确认偏移）

所有多字节字段为小端；`u16` 用 `lhu`，`i8` 用 `lb`，其余 `lbu`。

**类型 1：温度/状态（12 字节，槽位 `item+48`，日志 `0xa01ed2e0`）**

| 偏移 | 宽度 | 字段 |
|---|---|---|
| `+0` | u16 | `TVol` |
| `+2` | u8 | `TS` |
| `+3` | u8 | `Type`（= 子记录类型，固定 `1`） |
| `+4` | i8 | `MinT` |
| `+5` | i8 | `MaxT` |
| `+6` | u16 | `TC` |
| `+8` | u16 | `Soc` |
| `+10` | u16 | `RT` |

**类型 2：电池串（24 字节，槽位 `item+52`，日志 `0xa01ed31c`）**

| 偏移 | 宽度 | 字段 |
|---|---|---|
| `+0` | u16 | `BC` |
| `+2` | u8 | `BN` |
| `+3` | u8 | `Type`（固定 `2`） |
| `+4,+6,+8,+10,+12` | u16 ×5 | `V1..V5` |

**类型 3：电压/电流（24 字节，槽位 `item+44`，日志 `0xa01ed350`）**

| 偏移 | 宽度 | 字段 |
|---|---|---|
| `+0` | u16 | `EN` |
| `+2` | u16 | `PB`（bit3..0 同时作 `PE = PB & 0x0F`） |
| `+3` | u8 | `Type`（固定 `3`，与 `PB` 高字节重叠） |
| `+4,+8,+12,+16,+20` | u16 ×5 | `V1..V5` |
| `+6,+10,+14,+18,+22` | u8 ×5 | `C1..C5` |

**类型 6：端口协议表（24 字节，槽位 `item+56`，日志 `0xa01ed3a8`）**

| 偏移 | 宽度 | 字段 |
|---|---|---|
| `+0` | — | 未打印（保留） |
| `+2` | u16 | `PB`（bit3..0 同时作 `PE = PB & 0x0F`） |
| `+3` | u8 | `Type`（固定 `6`，与 `PB` 高字节重叠） |
| `+4,+6,+8,+10,+12` | u16 ×5 | `P1..P5` |

> 类型 3/6 的 `Type` 与 `PB` 高字节重叠，是固件用 `lhu` 读 `PB`、再用 `lbu` 读 `+3` 的直接结果；
> 解析时应把 `+2` 当作“低字节端口号/bitmap + 高字节类型”的 16-bit 复合字段。
> 其它类型值（0/4/5）走 `0xa00b5d1a` 的公共失败/未知分支。

---

## 5. `0xD1`：版本响应（已确认动作）

`0xa00b4a3e` 起：

1. 以 `a1=7` 向缓冲 `0x62fcb3d4` 调用发送 API `0xa018d08e`。
2. 日志 `Get Version Type= 0x%02x`（`0xa01ecea4`）。
3. 读 `u8@0`：
   - 若为 `0`：读 `u16@+1`（低字节 `+1`、高字节 `+2`），要求 `>= 0x0103`；再读 `u16@+3` 与 `+5` 等做校验/特征比较。
   - 若为 `3`：构造 `sh 0x55, …` 并调用 `0xa018d314`（发送原始帧）。

> 与启动帧 `A5 00 D1 00 …` 对应：AP01 主动发 `D1` 请求，再解析底座返回的版本结构。

相关日志字符串：
- `Ver: 0x%04X`（`0xa01ecf64`）
- `CheckSum: 0x%s`（`0xa01ecf70`）
- `MacAddr: %02X.%02X.%02X.%02X.%02X.%02X`（`0xa01ecf80`）
- `Pogo Temp:%d. UsbC Temp:%d`（`0xa01ecfa8`）

---

## 6. 发送 / 事务 API（已确认位置）

- `VA 0xa018d08e`：事务入口。
  - 选择通道表 `0x62fc440`（通道记录步长 `0x30`：`0x440/0x470/0x4a0/0x4d0`）。
  - 调用底层发送/等待函数。
  - 完成后按 `cmd+0x20` 通知已注册回调（`0x62fcb9b0`）。
- `VA 0xa018d314`：发送一个已构造的帧（`a0` 指向帧缓冲）。
- `VA 0xa018d298`：发送完成/流程推进。

> 这些是 AP01 侧「请求-响应」框架；具体命令行由各 case 的全局请求缓冲给出，命令字节位于缓冲首字节。

---

## 7. 与底座/屏幕数据模型的关系

- 该协议本质是**充电底座状态上报**：端口协议信息、温度、电池、电压/电流、扩展状态、自定义模式、AnXin 模式等。
- 其它相关日志串（用于后续归类）：
  - `Total Power = %d`（`0xa01ed128`）
  - `Total Update = 0x%04x`（`0xa01ed13c`）
  - `Iface %d AnXin Mode %d To %d`（`0xa01ed0b8`）
  - `IFace %d:Update = 0x%08x, chgDevType = %d`（`0xa01ed164`）
  - `Index = %d,ProtocolDisStatus = %d`（`0xa01ed190`）
  - `Index = %d,ExtendStatus = %d`（`0xa01ed1b4`）
  - `UiIFaceMngBmsChange = %d, DCap=%d,FCap=%d,RCap=%d`（`0xa01ed1d4`）
  - `Total Custom Mode Update = 0x%04x`（`0xa01ed208`）

---

## 8. 镜像、CRC 与可修改性（BFNP）

文件头是 Bouffalo 的 `BFNP` 启动头；`0x1000` 起才是写入 flash 的负载：

- `BFNP` @ `0x00`（`0x504E4642`），revision @ `0x04 = 1`。
- `FCFG` @ `0x08`（flash 配置），`PCFG` @ `0x64`。
- `0x84 = 0x006764F0`：镜像长度字段（与文件负载大小接近）。
- `0xB0 = 0xA0000000`：入口地址，与 `file 0x1000 → VA 0xa0000000` 一致。
- `0xFC = 0x3CD13B95`：**启动头 CRC32**。已实测：
  `zlib.crc32(bin[0x00:0xFC]) == 0x3CD13B95`，即标准 CRC-32
  （poly `0x04C11DB7`，init/xorout `0xFFFFFFFF`），覆盖 `0x00..0xFB`。
- `0x90..0xAF` 为全零（BL602 布局里这段是 8×u32 镜像 hash；此镜像未填）。
- `0x88 = 0xDEADBEEF` 为占位/魔术。

对“能否改固件”的意义：

1. 只改 `0x1000` 之后的代码/数据，**不会**破坏 `0xFC` 的头 CRC；
   改头（入口、长度等）必须重算 `0xFC`。
2. 头里的镜像 hash 区为 0，说明至少这个包没有随包携带 payload hash；
   是否启用安全启动/签名取决于芯片 eFuse（`ef_sboot_en` / `sign_cfg`），
   **不能仅凭镜像判断**。
3. 真正刷写需要 BL616 boot ROM 的 UART ISP（`BLFlashCommand` /
   `bflb_iot_tool`）或调试口；Pogo 的 `/dev/ttyS1` 是应用 UART1，
   不是 bootloader 口。

### 8.1 I2C 相关

- Pogo 链路不是 I2C：固件明确打开 `/dev/ttyS1`，`115200 8N1`，使用
  `A5/AA/5A` 帧。
- 全镜像中 `i2c` 只出现在外设时钟/电源名表
  （`dma0_ch0… i2c0 i2c1 i2s0 timer0 rtc aes trng pka emac0`），
  没有 `/dev/i2c`，也没有 I2C 传输命令。
- 若目标是底座内部充电 IC / EEPROM 的 I2C，需要拆底座、在 SCL/SDA 上
  抓包并做地址扫描；AP01 固件里没有这部分。

### 8.2 待补 / 未知

1. ~~`BC/BN/EN` 两个 24 字节记录的精确字段偏移~~ 已在 §4.3 确认。
2. `0x50/0x51/0x59` 三个「列表遍历」命令各自的条目结构（步长 424 的链表 / `0x62fcaa00` 全局）。
3. 请求缓冲（`0x62fcaa04/0x62fcaa0c/0x62fcaa08` 等）首字节的命令含义——RAM 初值不在文件镜像里，需运行时抓包或静态初始化点。
4. `0x23/0x24` 的连接状态机语义（事件 vs ACK）。
5. 转义/长度边界：`length` 上限、`0xAA` 连续转义的容错行为（代码看是「转义位单次生效」）。

---

## 9. 复现命令

```bash
# 反汇编（Capstone，正确解 RVC）
.venv/bin/python cuktech-protocol-re/rdis.py 0xa00afd54 0xa00afea8

# 生成 REA/Ghidra 可接受的 RISC-V ELF
# 注意：必须带 .riscv.attributes 的 Tag_RISCV_arch；
# 否则 REA 会以 architecture_unsupported 拒绝（已实测）。
python3 cuktech-protocol-re/make_elf.py

# 验证属性段
riscv64-elf-readelf -A cuktech-protocol-re/ap01-1.0.2_0031.elf
# 期望：Tag_RISCV_arch: "rv32i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0"

# REA（需要 Ghidra >= 12.2 与 GHIDRA_INSTALL_DIR）
npx -y -p node@24.23.0 -p rea-agents@7.0.0 rea \
  decompile cuktech-protocol-re/ap01-1.0.2_0031.elf 0xa00b4886 --provider ghidra

# 在 Ghidra 装好前，可先用 instructions 验证 target 是否被接受；
# 当前结果：provider_unavailable（只差 Ghidra），不再是 architecture_unsupported。
npx -y -p node@24.23.0 -p rea-agents@7.0.0 rea \
  instructions cuktech-protocol-re/ap01-1.0.2_0031.elf 0xa00b4886
```

---

## 10. 结论

- 线格式、CRC、转义、接收状态机、回调签名**已由固件直接证实**，并与既有 `ap01_pogo_uart.py` 解码器一致。
- 命令分发集合已恢复；`0x52`（远端设备信息）与 `0xD1`（版本响应）字段已可落地。
- 其余命令为「请求-响应 + 列表更新」框架，语义已定位到具体函数与日志，但完整结构体仍需 REA/Ghidra 反编译补齐。

---

## 11. OTA 安装/验签与 MCU 旁路（REA 复核，`1.0.2_0055`）

对 `0xa006fc54`（install）、`0xa006bb32`（parse）、`0xa006fab8`（verify）、
`0xa006c932`（tag/version 检查）重新反编译后确认：

- **app 路径**：`parse` 读到 `signed_file == 0` 直接返回 `-10`
  （`unsigned app firmware rejected for security`），因此 `miIO.ota` 的 app
  通道不可能送入未签名固件。
- `install` 本身是 `if (signed_file != 0 && verify() != 0) return;`，
  即 `signed_file == 0` 时会**跳过验签**；但 `install` 只经 `parse` 进入，
  所以这个"跳过"在 app 通道里不可达。
- `verify` 用固件内硬编码的 Mijia Root CA 做**证书链验签**，要求 leaf
  `O=xiaomi`，再用 leaf 公钥对载荷做 ECDSA P-256 验签；证书与签名位于
  `[original_length, total)` 的 PEM 块（详见第 15 节）。OTA tag（magic
  `0xa01d255c`）只承载 version / model / pdid 等元数据，供 `version_check`
  使用，**不是**签名本身。改包即失效且无法重签。
- **函数表** `0xa01c18e4` 起同时列出 app 与 MCU 处理器。`0xa006c14c` /
  `0xa006c702` / `0xa006c80a` / `0xa006fdc6` 属于 **MCU OTA**
  （日志 `ota_mcu`、`mcu_ota_count`，8 字节魔数 `0x584c4655` = "UFLX"）。
- MCU 路径只校验 CRC；`0xa006fdc6` 在 `*(char*)(param_2+0x18) == 0` 时
  **跳过签名**（`fw_signature_verified_error` 分支）。但目标是次级 MCU
  （`ot_config`、`mcu_auto_ota_ability`），不是运行屏幕的主应用，不能用于
  替换 app 固件。
- `apply`（`0xa00a09c6`）只做尾部 CRC 比对（`arch_ota` 层），不是签名。

**结论**：反编译能定位"门"和"旁路"的位置，但 app 固件的签名是密码学门禁，
软件层没有可伪造的路径；未签名旁路只存在于 MCU 通道。真正替换 app 固件仍需
BL616 boot ROM ISP（且受 eFuse 安全启动约束），或在 app OTA 解析/验签里找到
可利用的内存破坏漏洞。

---

## 12. OTA manifest 解析中的验签前堆溢出（REA 复核，`1.0.2_0055`）

这是目前找到的**唯一真实软件漏洞**，位于 OTA manifest 的解析阶段，
**发生在任何签名检查之前**。

### 12.1 上下文与分配

- `0xa0063b9e`（OTA 初始化/注册）`malloc(0x23a0)` 得到 OTA 管理器上下文
  `ctx`；任务链表头在 `ctx+0x1b90`。
- 同一函数把 `0xa01c18e4` 起的 7 个函数指针（`parse`、`install` 等）注册为
  `"ota_app"` 任务；另注册 `"ota_mcu"`。
- `0xa011b3b2`（任务注册）为每个 OTA 任务 `malloc(0x2e0)` 分配**任务对象**，
  并挂到 `ctx+0x1b90` 的链表。任务对象布局（由 `parse` 的偏移反推，恰好填满
  `0x2e0`）：
  - `task+0x08`：`ctx+0x1b90`
  - `task+0x30`：vtable（7 个函数指针，`parse` = `ops[0]`）
  - `task+0x4c`：`&ota_info`
  - `task+0x68`：硬编码证书字符串（`MIIE...`）指针
  - `task+0x6c`：`partial_enable`；`task+0x6e`：`cert_verify`
  - `task+0x70`：`app_hostip`（0x40）
  - `task+0xb0`：`app_url`（0x100）
  - `task+0x1b0`：`app_hostip_list` 槽位（每槽 0x40，直到 `task+0x2e0`）
- `miIO.ota` → `FUN_ram_a0115016(ctx+0x1b90, …)` 遍历该链表，把 **task**
  传给 `parse`。因此 `parse` 的 `param_1` 是 `0x2e0` 的任务对象，**不是**
  `0x23a0` 的 ctx；上一版把两者混为一谈，越界阈值需据此更正。

### 12.2 缺陷（app 与 MCU 双份）

`parse`（`0xa006bb32`）与 MCU 版（`0xa006c14c`）都有同一段：

```c
FUN_ram_a0024906(param_1 + 0x1b0, 0, 0x40);   // 只初始化 3 个槽
FUN_ram_a0024906(param_1 + 0x1f0, 0, 0x40);
FUN_ram_a0024906(param_1 + 0x230, 0, 0x40);
...
puVar7 = param_1 + 0x1ef;
for (pcVar5 = 0; (int)pcVar5 < *(int *)(iVar2 + 0xc); pcVar5++) {  // 数组元素数，无上限
    ...
    if (首字节在 '1'..'9') {
        FUN_ram_a01ba23e(puVar7 - 0x3f, &pcStack_70, 0x3f);  // strncpy 0x3f
        *puVar7 = 0;
    }
    puVar7 += 0x40;   // 每个元素前进 0x40，从不检查 3 槽上限
}
```

- `iVar2 + 0xc` 是 jsmn token 的 `size`，即 `app_hostip_list` / `mcu_hostip_list`
  数组的**子元素个数**，完全由 JSON 决定。
- 单次拷贝是定长 `strncpy(..., 0x3f)`，**但循环次数无界**。
- 溢出阈值：`(0x2e0 - 0x1b0) / 0x40 ≈ 4.75`。第 **4** 个元素（0-based）写到
  `task+0x2b0` 时越过 `task+0x2e0` 约 0x10 字节；第 **5** 个元素起完全落在
  task 之外。循环上限仍是 jsmn token 数（约 450），理论上可继续写约
  `0x40 × N` 字节，实际受相邻堆块与崩溃约束。
- 元素内容经 JSON 字符串转义（`FUN_ram_a00616ca` 处理 `\n \r \t \\ \" \/`
  等），首字节需为 `'1'..'9'`；因此可控字节集有限，但足以构成越界写。

### 12.3 可达性

- 这段在 `parse` 中位于 `signed_file` 检查与 `verify` **之前**，无需有效签名。
- `parse` 的入参是 OTA manifest JSON（含 `app_url` / `app_hostip_list` /
  `signed_file` / `cert_verify` 等），由 `miIO.ota` 给出的 URL 下载。
  自建 OTA 服务器即可完全控制该 JSON，因此对"想刷自己固件"的使用者可达。

### 12.4 能力边界（重要）

- **已确证**：验签前的堆越界写，可稳定触发崩溃（DoS），并可能破坏相邻的
  任务对象（vtable、证书指针、链表指针）。
- **未确证**：直接绕过签名。越界数据是 JSON 字符串，`strncpy` 的字节集
  （可打印 ASCII + 少量转义控制符）**无法拼出合法 32 位代码地址**
  （如 `apply` = `0xa00a09c6`，含 `0xc6/0xa0`）。要把它变成 RCE 或验签绕过，
  需要堆布局/grooming 与动态调试，属于漏洞利用开发，不是现成开关。
- 因此本节结论与第 11 节一致：**密码学门禁本身成立**；这个溢出是额外的
  软件攻击面，但不能据此宣称"已能上传自定义固件"。

### 12.5 复现要点（仅静态，未对设备执行）

1. 构造 manifest：`app_url` 合法，`app_hostip_list` 放若干形如 `"1.1.1.1"` 的
   字符串元素（首字节须为 `'1'..'9'`），`signed_file: true`。
2. `parse` 在 hostip 循环处越界写 `task+0x1b0 + i*0x40`。
3. 观察点：`i=4` 起越过 `0x2e0`；`i≥5` 完全写入相邻堆块（很可能是另一个
   `0x2e0` 任务，或 `0xa0061dc8` 分配的 `0x650` jsmn token 数组）。
4. **实际投递前必须获得用户明确同意**，并准备串口/ISP 恢复手段（有变砖风险）。

---

## 13. `miIO.ota` / `miIO.ota_install` 调用链与全局 `ota_info`

- `miIO.ota`（handler `0xa011b124`）→ `FUN_ram_a0115016(ctx+0x1b90, 0, json, len)`
  → 对每个 OTA 任务调用 `ops[0] = parse(task, &ota_info, 0, json, len)`；
  成功后 `FUN_ram_a011a0f2(ctx+0x1b90)` 推进状态机（下载 / 安装）。
- `miIO.ota_install`（handler `0xa011608a`）→ `0xa01b297c` / `0xa01b259e` /
  `0xa01b2d96(ctx+0x1b90)`，用于查询 / 驱动安装状态（`0xa01b259e` 返回状态串：
  idle/downloading/downloaded/installing/installed/failed）。
- `ota_info` 是全局 `0x62fca55c`，大小 `0x164`：
  - `+0x0c`：`signed_file`（**布尔标志**，`parse`/`install` 都按字节读）
  - `+0x10`：`original_length`（固件载荷长度，签名块从这里开始）
  - `+0x14`：总长度（载荷 + 签名块，通常取实际下载长度）
  - `+0x160`：`auto_enable`；`+0x161`：`force`
- `install` 的 `arch = &ota_info + 4`，顺序为：
  `prepare(0xa006c886) → version_check(arch,0,force) →
   if(signed_file && verify()) return → apply(arch,0,original_length)（CRC）→
   置状态 5/6 → ot_config auto_recovery`。
- 关键：`signed_file != 0` 时 `verify` **无条件执行**；`signed_file == 0` 才跳过，
  但 `parse` 在 0041/0055 上对 `signed_file == 0` 直接返回 `-10`，所以跳过分支
  在 app 通道不可达。

---

## 14. 版本 TLV 与 `miIO.ota.downgrade` 强制降级

- `version_check`（`0xa006c932`）：`arch+8 == 0` 直接返回 0；否则从
  `length-0x220` 起扫描 magic `0xa01d255c`，解析 TLV（version / sign algo /
  model / pdid 等），要求 `(flag & 0xfe) == 0`、model 为 `njcuk.enstor.ap01`。
- 降级比较在 `0xa006ce1c–0xa006ce38`：对版本元组做字典序比较；新版本低于当前
  版本且未强制时返回 `-13`，`install` 打印 `downgrade_disabled__ota`。
- 强制位来自 `version_check` 的第 3 个参数 `a2`，`install` 传入
  `*(ctx+0x1bc4)`（`ctx = *(task+8)`）。`version_check` 在 `a2 > 0` 时允许降级。
- **`miIO.ota.downgrade`**（方法表 `0xa0610fbc`，handler `0xa011736a`）解析
  `params`（整数）并写入 `ctx+0x1a9c`（即 `ctx+0x1bc4` 的强制位），随后回包。
  因此 `{"params": 1}` 可武装降级；之后 `miIO.ota` 携带**已签名**的旧版包即可
  绕过版本比较。
- 但这仍要求旧版包本身**带 Xiaomi 签名**。字符串对比证实：
  - `0031.elf` 已有完整 `fw sign verify` / `pems verify` / `verify root cert`
    代码，但**没有** `unsigned app firmware rejected for security`；
  - `0041.elf` / `0055.elf` 才出现该拒绝串。
  即"未签名 app 直接拒绝"是 0041 引入的；0031 只在 `signed_file != 0` 时才
  验签（现有 `signed_file: false` 的 0031 自定义包能装，即实证）。
- 因此关键在于：**能否拿到一个带 Xiaomi 签名的 0031 包**。仓库内的
  `ap01-1.0.2_0031.bin` 只是无签名 recovery 镜像（尾部 `0xRECOVERYDAG`，
  不是 OTA tag / PEM 签名块），不能直接重放。若 Xiaomi 从未签发 0031 包，
  该旁路不可用；若曾签发（0031 已具备验签代码，存在这种可能），则可
  `ota.downgrade` → 装签名 0031 → 再装未签名自定义包。

---

## 15. 为什么不能自签证书（`verify` 的证书链）

- `verify`（`0xa006fab8`）从 `[original_length, total)` 读取 PEM 证书块，
  找到 `-----END CERTIFICATE-----`，调用 `FUN_ram_a01a0324`。
- `FUN_ram_a01a0324` 先用硬编码根证书
  （`s______BEGIN_CERTIFICATE______MIIB_…`，`0xa01cf528`，长度 `0x235`）初始化
  信任锚，再用 `FUN_ram_a01a707e` 对文件内证书逐级做**证书链验签**，要求最终
  链到该根；随后检查 leaf 的 `O=xiaomi`，最后用 leaf 公钥
  （`FUN_ram_a00967cc`，ECDSA P-256）对载荷验签。
- 因此自带自签证书 + 自签签名**不能通过**。`cert_verify` 的
  `verify/optional/none` 只影响流程/日志，`verify` 本身没有"跳过"分支；
  `cert_verify:none` 不是旁路。

---

## 16. 可行性判定与剩余路径

**判定**：在 0041/0055 上，经 `miIO.ota` 的 **`install` 通道**安装自定义 app
固件在密码学上被阻断：

- 不能伪造签名（根证书 + 链验签 + ECDSA P-256）。
- 不能用 `cert_verify:none` 跳过验签（`verify` 无此分支）。
- 不能用 `signed_file:0` 跳过验签（`parse` 直接 `-10`）。
- `ota.downgrade` 只绕过版本比较，不绕过验签；要利用它必须先取得一个
  **带 Xiaomi 签名的 0031 包**（仓库内 0031 仅为无签名 recovery 镜像）。

但"写槽"和"提交"是两条独立通道：`miIO.ota` 在 `verify` 之前就把数据写进槽，
`miIO.recovery` 只对槽内容做 CRC32 校验就提交（§18）。所以"0041 完全写不进去"
不成立；成立的是"`install` 通道不接受未签名镜像"。

**仍可能的路**（按验证程度排序）：

1. **`miIO.ota` 写槽 + `miIO.recovery` 提交**（第 18 节）：下载落盘发生在
   `verify` 之前，`miIO.recovery` 只对 `ro.boot.update_slot` 分区做 CRC32
   校验就调用 `boardctl(0xff13)` 切槽。**不需要签名，也不需要改 0041 的
   bin**。第三方已在两台 0041 真机上把官方 0031 降回去（首字节预反转）。
   这是目前唯一有真机成功记录的纯软件路径。
2. **验签前堆溢出 → RCE**（第 12 节）：`app_hostip_list` 无界循环可覆盖相邻
   堆对象（另一个 `0x2e0` 任务或 `0x650` jsmn token 数组）。若能劫持
   vtable / 回调，可在内存中把 `verify` 返回值改 0，或直接调用写槽函数。
   难点：JSON 字节集（UTF-8 + 少量转义）难以拼出 `0xa0…` 指针，需要堆布局
   grooming 与动态调试，属于漏洞利用开发。第 1 条成立后，本条的优先级下降。
3. ~~**download-only 写入 update_slot 后由 bootloader 提交**~~ — **已推翻**，
   见第 17 节：切换启动槽由 app 调用 `boardctl(0xff13)` 改写 BFPT 完成，
   bootloader 不会在重启时"自动提交"未完成的槽。但 `miIO.recovery` 是
   另一条提交入口，见第 18 节。
4. **硬件 ISP**：BL618 boot ROM UART 下载 + eFuse 安全启动状态未知；若安全启动
   未启用，可直接写自定义固件；若启用，则只能 dump、不能改。硬件仍是唯一
   能回答"boot2 是否校验镜像"的手段。

**建议**：① 先用第 18 节的路径做**官方 0031 降级**（有真机先例、可回原厂）；
② 降级成功后按 0031 的未签名路径装自定义 loader；③ 若要留在 0041 并改
0041 自身 app，先接受"boot2 可能拒启"的未知风险；④ 硬件 BootROM 仍值得做，
用于 dump 出 BFPT/槽长和 boot2，把"能不能启动自定义镜像"从推断变成证据。
任何实际投递前需明确同意，并准备恢复手段。

---

## 17. 启动槽提交机制与 RPC 面（REA 复核，`1.0.2_0055`；推翻 download-only 假设）

### 17.1 `miIO.ota_install` 不是安装触发器

RPC 方法表在 `0xa0610e00` 起，每项形如
`{argc, short_name, full_name, handler}`。相关项：

| 方法 | handler | 说明 |
|---|---|---|
| `miIO.ota` | `0xa011b124` | 解析 + 下载 + 安装（唯一固件上传入口） |
| `miIO.ota_install` | `0xa011608a` | **状态查询**，不是"立即安装" |
| `miIO.ota.downgrade` | `0xa011736a` | 仅写 force 标志 |
| `miIO.recovery` | `0xa006b8fe` | 走 `0xa0065ac0`，不写自定义镜像 |
| `miIO.get_ota_state` / `get_ota_progress` | `0xa0118d66` / `0xa0118f06` | 只读状态 |

`0xa011608a` 实际逻辑：

```c
iVar1 = *(int *)(argv + 4);
FUN_ram_a01b297c();                 // 构造回包
FUN_ram_a01b259e(ctx);              // 发布 ota_state
FUN_ram_a01b2d96(ctx + ...);        // 发布 ota_progress
return 0;
```

`0xa01b259e` 只是把 `FUN_ram_a0118d14()` 的状态映射为
`"idle"/"downloading"/"downloaded"/"installing"/"installed"/"failed"`
并通过 `0xa011c268(ctx, "ota_state", ...)` 发布。**没有任何写槽或安装动作。**

### 17.2 真正的提交点是 `boardctl(0xff13)`

`install`（`0xa006fc54`）成功路径：

```c
if (version_check(arch,0,force) == 0) {
    if (signed_file && verify(arch,0) != 0) return err;   // 验签失败：不 apply
    if (apply(arch,0,original_length) != 0) return err;   // CRC 失败：不提交
    FUN_ram_a01193d8(task);                               // 通知已安装
    FUN_ram_a01bd33c(arch);                               // close/同步槽 fd
    if (boardctl(0xff13, 0) != 0) { ...; return 0; }      // ★ 改写 BFPT 切换启动槽
    FUN_ram_a01bd2d0(arch);
    ...
}
```

`boardctl(0xff13, NULL)` 的参数 `NULL` 表示使用 `ro.boot.update_slot`。
NSH 命令 `swtichboot <image path>`（`0xa0033cee`）走同一个命令：

```c
a1 = argv[1];                 // image path
a0 = 0xff13;
boardctl(0xff13, a1);
```

`0xff13` 的处理函数 `0xa005711e` 证实它就是**分区表选择**：

- 读 `ro.boot.update_slot`（`0xa01c78a4`）作为目标名；
- 在 BFPT 表项里按名匹配（表项含 `/dev/fw1`、`/dev/fw2`，`0xa01c7adc`）；
- 修改 active index / age 后，把 **596 字节 BFPT** 写回闪存
  （`0xE000`/`0xF000` 两份冗余表）。

因此"槽是否被采用"完全由 app 改写 BFPT 决定，**不是 bootloader 在重启时
扫描 pending 槽**。下载阶段写入的数据只要没经过 `apply()` + `boardctl(0xff13)`，
就不会被启动。

### 17.3 download-only 为什么必然失败

- 写入 `0xa00a0910` 在 `offset==0 && slot->type==1` 时把首字节取反，作为
  "未完成"标记；
- 只有 `apply()` 回读 CRC 成功后，才把正确首字节写回 offset 0；
- `apply()` 只在 `version_check==0` 且（`signed_file==0` 或 `verify==0`）时执行；
- `verify` 失败 → `install` 直接 `return`，既不改首字节，也不调用
  `boardctl(0xff13)`。

所以在 0041/0055 上：`parse` 拒绝 `signed_file=0` → 无法跳过验签；
即使强行让 `verify` 失败并把字节写进槽，槽首字节仍是反的、BFPT 未改，
重启不会启动它。

### 17.4 三个版本的提交调用点

| 版本 | `swtichboot` | 第二条提交点 | `install` 内提交 |
|---|---|---|---|
| `0031` | `0xa0033c6a` | `0xa00642d8`（OTA 完成线程） | `0xa0069152` |
| `0041` | `0xa0033d18` | `0xa006a2d6`（`miIO.recovery` 内） | `0xa0074e24` |
| `0055` | `0xa0033d18` | `0xa0065e98`（`miIO.recovery` 调用的 `0xa0065ac0` 内） | `0xa006fd48` |

0041/0055 的中间这个提交点**不经过 `install`/`apply`**，是 `miIO.recovery`
在对目标槽做 CRC 校验后直接调用 `boardctl(0xff13)`；这正是第 18 节的降级路径。

0031 的未签名安装能成功，是因为 `signed_file==0` → 跳过 `verify` → `apply`
通过 → `boardctl(0xff13)` 提交；0041/0055 只是把"`signed_file==0` 直接拒绝"
加在了 `parse`，提交机制本身未变。

### 17.5 FDS 上传不等于固件签名

`upload_to_xiaomi()` 返回的"签名 URL"是 Xiaomi FDS 的 **HTTP 预签名**
（`home/genpresignedurl` + `home/getfileurl` 的 query 签名），只保护下载
授权，**不产生固件内的 PEM/ECDSA 信封**。仓库 `AGENTS.md` 亦明确记录
"FDS transport does not bypass firmware signing"，与 REA 结论一致。

### 17.6 结论

在 0041/0055 上，**`miIO.ota` 单通道**没有可用的自定义固件上传路径：

- 唯一写槽入口 `miIO.ota` 在 `parse` 阶段拒绝未签名；
- `install` 内的提交点 `boardctl(0xff13)` 只在 `apply()` 成功后执行；
- `miIO.ota_install` 只是状态查询；
- FDS URL 签名与固件签名无关。

但 `miIO.ota` 只负责**写槽**，提交并不只有 `install` 一条路：`miIO.recovery`
会独立地对目标槽做 CRC32 校验并提交。因此"写 + 提交"的组合是可行的，
见第 18 节。实际可行路径变为：**(a) `miIO.ota` 写槽 + `miIO.recovery` 提交**
（已有真机降级记录）、**(b) BL618 BootROM 硬件读写**、**(c) 验签前堆溢出 RCE**、
**(d) 找到 Xiaomi 签发的 0031 OTA 包做强制降级**。

---

## 18. `miIO.recovery` 只校验 CRC：写入先于验签的可提交路径（REA 复核，`1.0.2_0041`）

### 18.1 结论

0041 的 `parse` 拒绝 `signed_file=0` 并不能阻断写入。**下载/落盘发生在
`install → verify` 之前**：`verify` 失败只会让 `install` 提前返回，不会回滚
已经写进槽的字节。随后 `miIO.recovery` 会对 `ro.boot.update_slot` 指向的
分区做**纯 CRC32 校验**，通过就调用 `boardctl(0xff13)` 切槽。整条链路没有
签名检查。

因此：

- 官方 0031（首字节预反转）→ 落盘后 = 逐字节原版 0031 → recovery CRC 通过
  → 切槽 → 0041 变成 0031。
- **不需要改 0041 的 bin，也不需要 Xiaomi 签名。**
- 第三方 workbench 用这条路线在 0041 真机上成功降级两次，其脚本行为与我们
  复核的寄存器级逻辑一致。

### 18.2 写入器的首字节取反（已复核）

真正做取反的是 OTA 写入器 `0xa00b5122(fdctx, offset, buf, len)`：

```c
lseek(fdctx[0], offset, 0);
if (offset == 0 && fdctx[1] == 1)
    *buf = ~*buf;            // 0x42 → 0xBD
write(fdctx[0], buf, len);
```

`0xa00b4f54(fdctx, size)` 打开 `ro.boot.update_slot` 指向的设备并设置
`fdctx[1] = 1`，所以写非活动槽时首字节会被取反。CRC 回读
`0xa00b51d8(fdctx, 0, len)` 在读回时对首字节**再做一次取反**，因此它校验的
仍是"原始镜像"的尾部 CRC。

> 更正：早期笔记把取反点记成 `0xa00a0a5a..0xa00a0a6a`，实际反汇编那是
> PogoPinMng 的 location-id 函数；取反在 `0xa00b5122` 的写路径里。

预反转传输文件让"取反"变成"还原"：wire 首字节 `0xBD` → 落盘 `0x42`，
其余字节不变。这样即使 install 的 `apply()` 从未执行，槽里的镜像仍是逐字节
原版，`miIO.recovery` 的 CRC 也能通过。

### 18.3 `miIO.recovery` 的实际逻辑（`0xa0069efe`，0041）

```
if (!(param_2 & 1)) return -1;                  // module bit：app=1
slot = getenv("ro.boot.update_slot");           // 0xa01c104c
if (!slot) return -1;
fd = open(slot, ...);                           // 0xa003f4f6
len2 = read(fd, 0, 2);                          // 读分区/镜像信息
在整段分区中搜索 ASCII 串 "0x5245434f56455259544147"（22 字节）
必须命中 2 次；取第 2 次（rodata 里还有一份同名字符串）
marker_end = hit + 22
size_be    = be32(fd, marker_end + 10);         // == hit + 32
require(size_be == hit + 40);                   // == 文件总长
stored     = le32(fd, marker_end + 14);         // == hit + 36
calc       = crc32(fd[0 : hit + 36]);           // 0xa0052edc
require(stored == calc);
boardctl(0xff13, 0);                            // 0xa0055a14 → 改 BFPT 切槽
```

> 偏移以“字面量起点”为基准，已用三个官方 bin 实测：22 字节字面量，随后
> `01 00 04 00` + 6 个 0，再 **大端** u32 总长、**小端** u32 CRC32。

`0xa0052edc` 用 `0xa01bffb8` 的 256 项查表；逐项比对过，就是反射多项式
`0xEDB88320` 的标准 CRC32 表（与 zlib 兼容）。这条路径**没有签名、
没有版本比较、没有 `signed_file` 检查**。

### 18.4 官方 bin 的尾部 40 字节

三个官方 bin 都以同一结构结尾（`len` = 文件长度）：

| 位置 | 内容 |
|---|---|
| `len-40 .. len-18` | ASCII `0x5245434f56455259544147`（22 字节） |
| `len-18 .. len-14` | `01 00 04 00` |
| `len-14 .. len-8` | `00 00 00 00 00 00`（6 字节） |
| `len-8 .. len-4` | **大端** u32 = 文件总长 |
| `len-4 .. len` | **小端** u32 = `crc32(file[0 : len-4])` |

实测：

| 版本 | 尾标记偏移 | 长度字段 | CRC | 校验 |
|---|---|---|---|---|
| 0031 | `0x67d400` | `0x67d428` | `0x7ffd605b` | 通过 |
| 0041 | `0x674c00` | `0x674c28` | `0x47fb9315` | 通过 |
| 0055 | `0x618000` | `0x618028` | `0x8f330919` | 通过 |

这解释了为什么官方恢复镜像能被 `miIO.recovery` 直接提交：它们本来就是
"recovery 格式"（尾部带长度 + CRC），不是"签名信封格式"。

### 18.5 第三方真机证据

`github.com/interli3/cuktech-ap01-workbench` 的 0041→0031 流程（其文档称
两台真机成功，其中一台有完整时间线）：

1. `ota.downgrade {"downgrade": 1}` —— 只写 force，绕过版本比较；
2. `miIO.ota`，参数含 `signed_file: true`、`original_length: 6804520`、
   `file_md5: <预反转文件的 MD5>`、`app_url: https://<PC>:443/...`；
3. 等完整下载 + OTA 空闲；
4. `miIO.recovery {"module": "app"}` —— 只发一次。

他们发的传输文件就是官方 0031 首字节 `0x42 → 0xBD`，其余字节完全不变。
核对：`原厂_0031.bin` 整文件 SHA-256 `8a721fc8…`，预反转文件 `828adbb3…`，
两者只差第 0 字节，尾部 CRC 仍是 `0x7ffd605b`；设备落盘时首字节被翻回
`0x42`，CRC 自然对上。

> `signed_file: true` 是为了过 `parse`；`verify` 仍会失败，但失败发生在
> **落盘之后**，不影响 recovery 的 CRC 校验。workbench 的
> `cert_verify: optional` 不是旁路（`verify` 没有这个分支），只是多余参数。

### 18.6 对"破解 0041 bin 后写入"的含义

0041 的 bin 本身不需要破解——写入路径本来就不校验签名。要写**自定义镜像**，
需要做的是"造一个能过 CRC 的镜像"，不是"绕过验签"：

1. 以 0031 loader 为基线（或改 0041 自身 app，例如把 `parse` 的
   `signed_file==0 → -10` 去掉），保持总长度不变或确保 ≤ 槽长；
2. 重算 BFNP 头 CRC：`crc32(header[0:252])` 写回 `header[0xfc]`；
3. 重算尾部 40 字节：`BE32(总长) + LE32(crc32(前 len-4 字节))`；
4. 传输前把第 0 字节取反（`0x42 → 0xBD`），MD5 按取反后的文件算；
5. `miIO.ota` 用 `signed_file: true` 发送；下载完成后
   `miIO.recovery {"module":"app"}` 提交。

**仍未验证的关键点**：boot2 是否对 app 镜像做签名/hash 校验。
现有证据倾向于"不做"：

- 0031 设备能启动第三方改过的 0031 loader（workbench 的成品就是改过的镜像）；
- 0041 的 boot2 能启动官方 0031（说明没有防回滚）；
- 本批镜像的 BFNP 头里 `crc_ignore=1`、`hash_ignore=1`，boot2 很可能连镜像
  hash 都跳过，只看头 CRC。

但 `miIO.recovery` 只保证"传输内容 CRC 对"，**不保证镜像可启动**。提交坏镜像
会让设备启动失败，软件层没有回滚入口（除非另一个槽仍可启动，或走硬件）。
第一次自定义镜像实验应先用"官方 0031 降级"验证整条链路，再换自定义镜像；
或先做 BootROM dump，确认槽长、BFPT 与 boot2 行为。

### 18.7 0055 已逐行核对（与 0041 同构）

0055 的入口结构比 0041 多一层，但语义完全一致：

- 处理器 `miIO.recovery = 0xa006b8fe`：解析 `params`，取 `module`（最长 5 字节），
  与 `app` / `inc` / `both` 比较，映射为 `1` / `2` / `3`；再检查
  `recovery_para` 的 disable 位与"OTA 未就绪"；通过后调用
  `FUN_ram_a0065ac0(0, module)`。
- 提交函数 `0xa0065ac0`：
  1. `getenv("ro.boot.update_slot")` → `open(...,3,0x1ff)`；
  2. 每 0x400 字节扫描 ASCII 串 `0x5245434f56455259544147`（24 字符）；
  3. **必须命中 2 次**，以第 2 次为准；
  4. 读 `magic_end+8`（= `magic+32`）的 **大端** u32 长度，要求
     `== magic_end+16`（= `magic+40`，即文件总长）；
  5. 读 `magic_end+12`（= `magic+36`）的 4 字节 **小端** CRC，
     对 `[0, magic+36)` 用 `0xa0052edc`（与 0041 同一个 zlib 反射多项式实现）
     计算 CRC32 并比较；
  6. 通过后 `FUN_ram_a0055a14(0xff13, 0)` 切槽。
  - **无签名、无版本比较。** `module` 的位检查 `param_2 & 1`：`app=1` ✓，
    `inc=2` ✗（会被拒），`both=3` ✓。所以 `{"module":"app"}` 可用。
- `miIO.ota` 安装门 `install = 0xa006fc54`：
  `version_check=0xa006c932` → 若 `signed_file` 则 `fw_sign_verify=0xa006fab8`，
  失败直接 return（不 `apply`、不 `boardctl`）→ 否则
  `apply = 0xa00a09c6` → `boardctl(0xff13)`。
- `apply = 0xa00a09c6` 是"首字节反转"机制的最终证明：它读槽、**在内存里把第 0
  字节取反**后计算 CRC（说明**落盘时第 0 字节是反的 `0xBD`**），CRC 通过后
  **把原始第 0 字节 `0x42` 写回** offset 0。也就是说正常签名流程里，下载器先
  写反转标记，`apply` 再还原。

**对 direct 路线的推论（0055）**：验签失败 → `apply` 不执行 → flash 里第 0 字节
停在 `0xBD`；而 `miIO.recovery` 的提交函数读**原始 flash**、不反转，CRC 必然
失败。因此 0055 与 0041 一样，**wire 必须预反转首字节**，让下载器的"反转"
变成"还原"，flash 才是原图、recovery CRC 才过。

> 交叉验证：三个官方 bin 的尾部 CRC 都是对"首字节 = `0x42` 的原图"算的
> （`inspect` 全部 `crc_ok: True`）。若下载后 flash 首字节不是 `0x42`，
> `apply` 对 `0xBD` 再取反正好得到 `0x42` —— 反证落盘首字节确为 `0xBD`。

大小边界：0055 的 direct 路线应基于 **0055 自身**（6,389,800 B）改图，
不要塞 0031（6,804,520 B，大 414,720 B，可能超槽）。"降级到 0031"只适用于
槽容量够的机型；0055 不建议降级。

### 18.8 与 §17 的关系

§17.3 的"verify 失败 → 不改首字节、不调用 boardctl"只描述了 `install` 内部
路径，对 `miIO.ota` 单通道成立；遗漏的是 `miIO.recovery` 这条**独立提交入口**。
§17.6 的"纯软件没有可用路径"已按此修正。

### 18.9 安装门的精确位置与可执行交付

本次把 `install` 的验签门也逐行确认了（0041）：

- `install = 0xa0074d30`；
- `param_2+0xc` 是 `signed_file`；
- 当它为真时调用 `fw_sign_verify = 0xa0074b94`，只有返回 0 才继续；
- `fw_sign_verify` 搜索 `-----END CERTIFICATE-----`，并调用
  `0xa0199e66(...)`（mbedTLS）做证书/签名校验。

因此正确的表述是：

- **`install` 通道确实被签名阻断**（`signed_file:false` 被 `parse` 以 -10
  拒绝；`signed_file:true` 又必须过 `fw_sign_verify`）；
- **下载通道不被签名保护**：`0xa00b5122` 在下载阶段就把镜像写进
  `/dev/ota`，`install` 的验签失败只让它提前返回；
- **`miIO.recovery` 是第二条提交入口**，只查尾部长度 + CRC32。

可执行交付：

- `cuktech-ap01-tools/ap01_flash_custom.py` —— 镜像检查 / 尾部刷新 /
  首字节预反转 / `miIO.ota` + `miIO.recovery` 编排；默认 dry-run；
  `--local-rpc` 走局域网 MiIO，不依赖小米云。
- `cuktech-ap01-tools/ap01_ota_serve.py` —— LAN HTTPS 服务 wire 镜像
  （Range/HEAD/ETag + 尾部 CRC 自检），打印现成下发命令。
- `cuktech-ap01-tools/reference/AP01_DIRECT_FLASH.zh-CN.md` —— 三条路线
  （0031 unsigned 直装、0041/0055 免降级直写、降级到 0031）的完整命令、
  证据、风险与验收清单。
- 0055 已逐行核对（§18.7）：`miIO.recovery 0xa006b8fe` → 提交
  `0xa0065ac0`（扫 magic ×2、大端长度 + 小端 CRC32）→
  `boardctl(0xff13) 0xa0055a14`；`apply 0xa00a09c6` 证明落盘首字节为
  `0xBD`，故 wire 需预反转。

自检点：`ap01_flash_custom.py prepare` 处理官方 0031 后的 wire SHA-256 应为
`828adbb3ba6087765e9888f40c42177104b4a327088d8e9a2847a35ee61b48de`，
MD5 应为 `5b6e53f94fd19b4d458785885620e412`（与 workbench 公布值一致）。

### 18.10 ⚠️ 2026-12-13 实测更正：链路成立，但没有下载入口

上面 §18.1–§18.9 的寄存器级结论经复核仍然成立，**但漏掉了一个前置条件：
必须有人先把镜像写进 staging 槽**。2026-12 在 0031 真机上的实测结果：

| 调用 | 结果 |
| --- | --- |
| 局域网 `miIO.ota {}`（含重启后、多次） | 恒 `-30020 service not available.` |
| 局域网 `ota.downgrade` | 同上 `-30020` |
| 云端 `home/rpc/{did}` + `miIO.info` / `get_ota_state` / `get_ota_progress` | `code:0`，正常 |
| 云端 `miIO.ota`（空参数 + 官方 CDN 形状 / `otafs.mi.com` / FDS 用户桶 / 本地 HTTP） | 全部 `{"code":-1,"message":"ota bucket not permit"}` |

固件侧证据：**三个版本的 `miIO.ota` handler 入口是同一段判定**

```asm
# 0031 0xa01125ca / 0041 0xa011590e / 0055 0xa011b13c
lw   a5,24(a0)     # a0 = 本次 RPC 的会话对象
andi a5,a5,2
bnez a5,<正常流程>
# 失败：日志 + 返回 -30020
```

- 失败日志 `"[%s] %s: ota is from local, droped..."`
  （0031 `0xa0529f64`，0055 `0xa05a472c`）；
- 返回 `-30020` 的立即数出现在 `0xffff8abc`（`lui 0xffff9` + `addi -1348`）；
- 全固件只有两处把该 bit 置 1，都在云连接/握手状态机里：`0xa0147cb2`、
  `0xa01552e6`。局域网 UDP 会话永远拿不到。

云端侧：`ota bucket not permit` **不存在于任何固件镜像**，空参数也报同一句
→ 云侧在转发前按设备 OTA bucket 策略拒绝，与 URL 内容无关。

补充：`miIO.recovery`（0031 `0xa00680ec`）不下载，只提交已落盘镜像，且另有
两道门——KV `ot_config/recovery_para`（首字节 0 则 `"recovery disable"`）与
`0xa0063f00` 的 module 检查（`inc`=2 直接被拒）。`miIO.ota_install`
（`0xa010d4c6`）同样只投递 worker，不接收文件。

**结论修正**：§18 描述的“写入先于验签 + recovery 只查 CRC”是真实存在的
可提交路径，但它的**第一步（下载落盘）在当前固件里没有可用入口**。
硬件 BootROM ISP 是当前唯一未被封死的物理入口；pogo `UsbIfaceOta` 工厂
协议经逐函数核对**不是** AP01 自身刷写入口（见 §18.11）。在拿到新的
下载入口之前，0031/0041/0055 都无法免降级写入自定义镜像。

---

### 18.11 pogo `UsbIfaceOta` 的方向：AP01 → 远端设备，不是 AP01 自身刷写（0031，已逐函数核对）

§18.10 之后剩下的候选是 pogo 五触点上的 `UsbIfaceOta` 工厂升级协议。
把 0031 的 `UsbIfaceMng` 分发器、`UsbIfaceOta` 状态机和嵌入数据全部对完，
方向可以定论：**这是 AP01 作为主机，把 AP01 固件内置的 FIT/bup 升级包
推给 pogo 连接的另一颗远端设备（电源/底座 MCU）**；PC 即使伪装成远端
设备，也只能让 AP01 把包发出来，**没有一条路径把数据写进 AP01 自己的
flash**。

> 先澄清命名：这条链路走的是 `/dev/ttyS1` UART1（115200 8N1，`A5/AA/5A`
> 帧、CRC-16/XMODEM，见 §1），`UsbIface*` 只是协议层名字，不是物理 USB。
> 0031 的 `miIO.ota` / 云端入口都已封死（§18.10），这是最后一条待排除的
> 软件通道。

#### 18.11.1 决定性证据：升级数据源是 AP01 固件内嵌的表

AP01 自己的 0031 镜像里就带着三份打包数据（只存在于本 build 的地址）：

| 名称 | VA | 头 18 字节 | 头 +4 / 头 +14 | 表项起点 |
| --- | --- | --- | --- | --- |
| FIT | `0xa01c818c` | `46 49 54 01 00 c0 00 00 09 01 e7 4d e4 48 00 0c 00 00` | u32 `0xc000` / u16 `0xc00`（3072） | `0xa01c819e`（`+18`；`+0xc000` 后到 `0xa01d419e`，再 2B 对齐到 `0xa01d41a0`） |
| bup #1 | `0xa01d41a0` | `62 75 70 01 84 a6 00 00 07 03 54 be b0 b7 70 0a 00 00` | u32 `0xa684` / u16 `0xa70`（2672） | `0xa01d41b2`（`+18`） |
| bup #2 | `0xa01ee9cc` | `62 75 70 01 44 86 00 00 00 01 58 23 ab 9a 68 08 00 00` | u32 `0x8644` / u16 `0x868`（2152） | `0xa01ee9de`（`+18`） |

- 取项代码按 `表基址 + 18 + 16*idx` 读 16B 表项（bup 的 `idx` 再 `+384`，见下）。
- FIT 的 `+4` 恰好等于 `0xc00 × 16`；两份 bup 的 `+4` 与 `+14 × 16` 不完全相等
  （尾部/额外字段未逐一拆），但表项按 16B 递增、由 `+14` 作上界是代码里
  直接可见的。
- `0xa00affd6`（`UsbIfaceGetProgramItemByIdx`，见 §18.11.2）从这三张内嵌表里
  取第 `idx` 项，填 16B 描述符 `0x62fcb9b8 = { u16 idx; u16 len; u8 *data }`，
  并把 `idx+1` 存回 `0x62fcb9c0`。**数据方向是“读 AP01 自己的固件内容”。**
- 选表逻辑（`0xa00affd6` 内）：
  - `0x62fcb9cd == 1` → 始终选 FIT `0xa01c818c`，`idx` 原样使用；
  - 否则若 `0x62fcb570 == 2` → 选 bup #2 `0xa01ee9cc`，`idx` 存为 `idx+384`；
  - 否则 → 选 bup #1 `0xa01d41a0`，`idx` 存为 `idx+384`。
  - `0x62fcb570` 是 `0x55` 响应解析出的目标类型：`lhu 2(0x62fca7f0)` 为
    `0x10001` → `1`，为 `0x10000` → `2`，其它 → `0`。

#### 18.11.2 发包 API 与 `0xD0`–`0xD5` 状态机

发送侧：

- `0xa018d314` 发送一帧，参数指向 `{ u8 cmd; u8 len; u8 pad[2]; const u8 *payload }`。
  实际帧暂存在 `0x62fcb3dc`（`+0` valid、`+3` cmd、`+4` len、`+5..` payload，
  最长 45B），valid 置位后由 `0xa00efd34` 推出去。
- `0xa018d08e(buf, len, out)` 是“等指定长度响应”辅助：通过 `0x62fc4cb8`
  响应/周期表登记，收到后按 `cmd` 回调 `0x62fcb9b0`。
- OTA 专用发送函数：
  - `0xa00b0f8a`（`UsbIfaceOtaStart`）状态 2 时发 `0xD0`，`len=0x10`，
    载荷为 `0x62fcb9cd==1 ? 0xa01ee99c : 0xa01ee9ac`（bup #2 头前的
    16B 常量）。
  - `0xa00b030a` 发 `0xD2`，`len=18`（2B 索引 + 16B 表项数据）。
  - `0xa00b02d2` 发 `0xD3`，`len=2`（2B 索引）。

响应状态机 `0xa00b109a`（`UsbIfaceOtaProceRespCmd`，在
`UsbIfaceOtaStart` 里被注册到 `0x62fcb9b0`）：

| 响应 cmd | 处理体 | 前置状态 | 动作（零结果 = 成功，非零 = 失败） |
| --- | --- | --- | --- |
| `0x23` | `0xa00b11b2` | — | `0x62fca7ec ≠ 2` 则置 2，并调 `0xa00b03ba(1)` |
| `0x24` | `0xa00b11cc` | — | 调 `0xa018cff8` |
| `0xD0` | `0xa00b11d2` | `2` | `byte[0]==0` → `0xa00aff76(3)`、`idx=0`、`0xa00affd6()`；取到项且状态仍 3 → `0xa00b030a()` 发 `0xD2`；取完为 0 → 失败码 5；`byte[0]!=0` → 失败码 4 |
| `0xD1` | `0xa00b1306` | `5` | 要求 7B；响应 `le16(payload+5)` 须等于 `0x62fca762`；成功 → `0xa00aff76(7)`，状态 7 发 `0xD5`（`len=0`）；不等 → 失败码 8 |
| `0xD2` | `0xa00b1220` | `3` | `byte[0]==0` → `0xa00affd6()` 取下一项；还有项且状态仍 3 → 重发 `0xD2`；取完（返回 0）→ `0xa00aff76(6)`，状态 6 发 `0xD4`（`len=0`）；`byte[0]!=0` → 失败码 6 |
| `0xD3` | `0xa00b1128` | `4` | 要求 34B 响应；把响应头/内容与当前 16B 描述符经 `0xa00500fe` 比对；不一致打 `"Cmp Content Error, Len = %d"` / `"Cmp Addr Error, Dst = 0x%x Src= 0x%x"` 后转失败码 7；一致 → `0xa00affd6()` 取下一项，还有项 → 发下一个 `0xD3`；取完 → `0xa00aff76(5)`、`idx=0`、发 `0xD1`（`len=0`） |
| `0xD4` | `0xa00b127e` | `6` | `byte[0]!=0` → 失败码 9。`byte[0]==0` 时：若 `0x62fcb9cd==1`（FIT 阶段结束）且 `0x62fcb9cc` bit0 置位 → 清 bit1（`&= ~2`）、`0x62fcb9c8=25`、保留 bit0，重新调 `0xa00b0f8a`（改选 bup 表进入第二阶段）；bit0 未置位 → `0xa00b0364` 复位。若 `0x62fcb9cd!=1`（bup 的 D2 阶段结束）→ `0xa00aff76(4)`、`idx=0`、`0xa00affd6()`；取到项 → 发 `0xD3` 开始校验遍；取完 → 失败码 5 |
| `0xD5` | `0xa00b139c` | `7` | `byte[0]==0` → `0xa00b0364` 复位（回调回 `0xa00b47ea`、`0x62fcb6fc=2`、`0x62fca7ec=0`、`0x62fca808=1`，投递任务 `0xa00b01aa`）；`byte[0]!=0` → 失败码 10 |

日志字符串可核对：`"UsbIfaceOta Status %d To %d"` `0xa01ec578`、
`"UsbIfaceGetProgramItemByIdx Index = %d Count = %d"` `0xa01ec5b0`、
`"UsbIfaceOtaProceRespCmd cmdID = 0x%02x"` `0xa01ec810`、
`"Not Need OTA"` `0xa01ec800`、`"UsbIfaceOTACheckMCUOtaFlag"` `0xa01ec87c`。

#### 18.11.3 门控位 `0x62fcb9cc` 只由远端 BaseInfo 置位

- 写 `0x62fcb9cc` 的只有 `0xa00afefe(a0)` 一处（`sb a0, 0x62fcb9cc`）：
  它同时把 `0x62fcb9c8` 设为 `(a0==1 ? 50 : 100)`，再写入 `a0`。
- `0xa00afefe` 全固件只有 **2 个 caller，都在 `0x55`（85, BaseInfo）响应
  处理器 `0xa00b4b30` 内**：
  - `0xa00b4b18`：`u16@16 | u16@18` 非零的正常 BaseInfo → `0xa00afefe(1)`；
  - `0xa00b4b7c`：`u16@16 | u16@18 == 0` 的零 BaseInfo → `0xa00afefe(2)`，
    随后 `0xa00ab76c(10,1)`、`0xa00aa756(2)`（复位/重试）。
- 这两个 bit 的用途（`0xa00b0f8a`）：bit1（值 2）→ `0x62fcb9cd=1`，选 FIT
  （`0xa01c818c`）；bit0（值 1）→ `0x62fcb9cd=0`，选 bup
  （`0xa01d41a0`/`0xa01ee9cc`）。
- 即：**只有 AP01 主动发出 `0x55` 请求、并收到远端设备回填的 24B BaseInfo
  之后，状态机才可能进入 OTA。** 这个字节不可由 PC 侧 UART 帧直接写入。
- `0x55` 日志：`"UsbIfaceBaseInfoInit Size = %d Vid = 0x%04x, Number = %d"`
  `0xa01ecec0`；解析出的 iface 数量存 `0x62fcb709`，按 `424*n` 分配
  `0x62fcaa00` 链表，随后经 `0xa018d43c` 启动周期请求表。

#### 18.11.4 `UsbIfaceOtaStart` (`0xa00b0f8a`) 的全部 caller（5 处）

| Caller VA | 场景 | 说明 |
| --- | --- | --- |
| `0xa00b12d4` | `0xD4` 响应处理器 `0xa00b127e` 内 | 收到远端 `0xD4` 成功后的重入（FIT/bup 第二轮） |
| `0xa00b4ac4` | `0x24` 响应处理器 `0xa00b4ab6` 内 | 仅 `0x62fcb9c3 == 1` 时触发 |
| `0xa00bc896` | LVGL `lv_power_ui` 按键事件（键值 70） | 本地 UI 按键，经 `0xa00f5518(...,70,0)` |
| `0xa00f9c36` | LVGL `lv_ui_setting_dtl8` 按键事件 | 本地 UI 按键，同上 |
| `0xa00f9c56` | LVGL `lv_ui_setting_dtl8` 另一按键分支 | 本地 UI 按键，同上 |

五处全部依赖 `0x62fcb9cc` 已被 `0x55` 置位；UI 两处附近可见
`"ota success and delete\n"` `0xa04ca824`、`"ui setting dtl8: key enter\n"`
`0xa04ca83c`。**没有任何一处由 UART 原始帧直接调用。**

#### 18.11.5 响应分发器 `0xa00b47ea` 的完整地址矩阵（0031）

入口 `0xa00b47ea(cmd, len, payload)` 是 pogo/UsbIface 收到帧后的分发器
（`cmd` 为帧里的命令字节）。逐项核对结果：

| cmd | 处理体 VA | 行为摘要（是否触及 AP01 flash） |
| --- | --- | --- |
| `0x23` (35) | `0xa00b4a9a` | 置 `0x62fca7ec=2`，清 `0x62fcb570=0`，调 `0xa00aa798`/`0xa00ab544` — 否 |
| `0x24` (36) | `0xa00b4ab6` | `0x62fcb9c3==1` 时调 `0xa00b0f8a`，否则 `0xa018cff8` — 否（走 OTA 状态机也是对外推包） |
| `0x50` (80) | `0xa00b4dee` | `UiIFaceMng` 功率/端口 UI 信息刷新，读写 `0x62fcaa00/04/08/0c`、`0x62fcbb38` — 否 |
| `0x51` (81) | `0xa00b561a` | 等 `iface_count*8` 字节响应，写 424B 链表字段，末尾 `0xa018d43c` — 否 |
| `0x52` (82) | `0xa00b4886` | Get Remote Dev Info：校验 `head=0x2b010112`、比对 20B、置对象状态 4 — 否 |
| `0x55` (85) | `0xa00b4b30` | 解析 24B BaseInfo，**唯一置 `0x62fcb9cc` 处**，分配 iface 链表并启动周期表 — 否（不写 flash） |
| `0x56` (86) | `0xa00b5b3e` | 等 13B 响应，按 iface index 更新 12B 记录 — 否 |
| `0x57` (87) | `0xa00b5ab0` | 等 6B 响应，写 `0x62fcb70c` 并按状态调 `0xa00ab520`/`0xa018d298`/`0xa018d568`/`0xa018d5d8` — 否 |
| `0x58` (88) | `0xa00b49d6` | 等 4B 响应到 `0x62fcb9d8`，清 `0x62fc4cbd=0` — 否 |
| `0x59` (89) | `0xa00b59b4` | 等响应后置字段，条件发 `0x5B` — 否 |
| `0x5B` (91) | `0xa00b5bfa` | 比对 3B，按 index 调 `0xa00ab888`/`0xa018d13c` — 否 |
| `0x5C` (94) | `0xa00b5c5e` | 等 3B 响应，更新 UI 字段 `+9/+10/+11` — 否 |
| `0x60` (96) | `0xa00b4a14` | `a01a9842` 清 1 字节；`0x62fcb70c==3` 时调 `0xa00ab520` — 否 |
| `0x68` (104) | `0xa00b5f26` | `a01a9842` 清 1 字节；`0x62fcb6fe != 100` 则置 100 并经 `0xa018d314` 发 cmd 0x261 — 否 |
| `0xD1` (209) | `0xa00b4a36` | 等 7B 响应到 `0x62fcb3d4`，日志，首字节为 3 时经 `0xa018d314` 发 `0x55` — 否 |
| 其它 | `0xa00b484c` / `0xa00b5d1a` / `0xa00b5d24` | 公共返回 / `a00ab7de` / `a01aaac0` 回收路径 — 否 |

- 整张表没有任何调用进入 AP01 flash 写入函数、镜像校验或 `boardctl` 切槽。
- `0xD0`–`0xD5` 的响应不经过 `0xa00b47ea`；它们在 `0x62fcb9b0` 指向
  `0xa00b109a` 时由 OTA 状态机消费（§18.11.2），同样只读内嵌表 + 发帧。
- 分发器尾部 `0xa00b5d1a`（`0xa00ab7de` 失败回收）与 `0xa00b5d24`
  （`0xa01aaac0`）只是缓冲区/信号量回收，与 flash 无关。

#### 18.11.6 结论

- `UsbIfaceOta` 是 **AP01 → 远端设备**（充电器/底座 MCU）的单向升级：
  数据源是 AP01 固件内嵌的 FIT/bup 表，协议由 AP01 发 `0xD0` 启动，
  逐项发 `0xD2`，远端回结果/校验，最后 `0xD4`/`0xD5` 收尾。
- 反向（PC 冒充远端设备经 pogo 给 AP01 刷固件）**不成立**：没有接收
  镜像并写 AP01 flash 的分支；伪装远端最多能驱动 AP01 把内嵌包全部发出来。
- 因此 pogo 这条路**不能**作为 0041/0055 免降级写自定义镜像的入口；
  §18.10 的结论不变，当前唯一未被封死的写入手段是 **硬件 BootROM ISP**
  （见 `reference/AP01_BOOTROM_READONLY_RUNBOOK.md`）。
