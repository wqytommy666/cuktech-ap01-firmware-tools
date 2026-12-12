# AP01 离线通信、UART 与启动链静态研究

研究对象：`artifacts/ap01-1.0.2_0031.bin`

- 文件大小：`6,804,520` bytes
- SHA-256：`8a721fc8ef25458d415b2460e4a251e0503a82f7743fdff85b12612190e5c1cb`
- 本文地址换算：`VA = file_offset + 0x9ffff000`
- 这是 AP01 应用/恢复镜像，不等同于设备整片 Flash dump；文中的镜像文件偏移不能直接当作 Flash 分区地址。

## 结论

1. 五触点中存在 AP01 应用使用的 **UART1，115200 8N1**。
2. Pogo 使用短二进制 ES-unit 协议，可传底座、端口、功率、SOC、模式等数据，但没有文字、位图或文件上传命令。
3. 因而可离线制作“底座模拟器”，借现有充电 UI 显示经过映射的额度数值；无法借此改成 Claude/Codex 自定义画面。
4. 任意文字/像素需要至少完成一次屏幕固件或资源分区修改。最可靠的离线路径是内部 **UART0 + BOOT + RESET** 进入 BL618 BootROM，先读整片 Flash，再决定修改活动固件槽还是 `/resource`。
5. 固件含 NuttX NSH 与槽切换命令，但 NSH 在 UART0 控制台且启动脚本会自动退出。Pogo UART1 不是这个控制台。

## Pogo UART

### 串口证据

| 项目 | 文件偏移 / VA |
|---|---|
| `/dev/ttyS1` | file `0x1b928c` |
| `PogoPinMng/UartComm.c` | file `0x1c7aac` |
| 打开 ttyS1 | VA `0xa0070b36..0xa0070b46` |
| `TCGETS` / `TCSETS` | VA `0xa00710e6` / `0xa007115e` |
| speed 常量 `0x1002` | VA `0xa0071126..0xa007112c` |

NuttX `termios.h` 中 `B115200 = 0010002`（八进制），即 `0x1002`。

`/dev/console` 与 `/dev/ttyS0` 使用同一 serial private structure，而 `/dev/ttyS1` 使用另一结构；注册代码位于 VA `0xa0029590..0xa00295dc`。所以 Pogo UART1 与 UART0 控制台不是同一个字符设备。

现有电压表结果只能说明 P2/P3 是高电平候选，不能单凭静态电压确定 TX、RX、GND。下一步应先用逻辑分析仪只接收：

1. 断电测量触点到 USB-C GND/PCB 地的连续性，确定唯一信号地。
2. 逻辑分析仪使用可承受 5 V 的高阻输入，同时观察 P2/P3。
3. `115200, 8N1, LSB first`，抓上电和插拔底座的原始数据。
4. 预期看到未转义的帧边界 `A5 ... 5A`。

在 TX/RX/GND 没有通过抓包确认前，不连接 USB-UART 的 TX 或 5V 引脚。

## ES-unit 帧协议

### 解码后的格式

```text
A5 | PREFIX/STATUS | CMD | LEN | PAYLOAD[LEN] | CRC_LO | CRC_HI | 5A
```

- `A5`：起始符。
- `5A`：结束符。
- `PREFIX/STATUS`：屏幕发出的请求为 `00`；底座回复中的该字节被 AP01 解析器跳过，正常成功回复预期为 `00`，其他值应以实际抓包为准。
- `CMD`：命令字。
- `LEN`：payload 长度。
- 解码 body 最长 47 bytes，所以 payload 上限为 42 bytes。

### 字节填充

body 和 CRC 中出现以下保留字节时，在线路上原样加 `AA` 前缀，不做 XOR：

```text
A5 -> AA A5
5A -> AA 5A
AA -> AA AA
```

`AA` 不是固定的第二个帧字节。接收状态机证据位于 VA `0xa00afdb8..0xa00afeae`；发送 builder 的三个保留字节比较位于 VA `0xa01a0c1a..0xa01a0c36`。

### CRC

- 算法：CRC-16/XMODEM
- polynomial：`0x1021`
- initial：`0x0000`
- 覆盖：解码后的 `PREFIX/STATUS + CMD + LEN + PAYLOAD`
- 不覆盖：`A5`、`5A` 和 CRC 自身
- 存储：little-endian，即 `CRC_LO CRC_HI`
- CRC 字节也参与上述 byte stuffing

CRC 函数位于 VA `0xa00efc62..0xa00efc98`，表位于 file `0x489db0`；解析比较位于 VA `0xa00afe0a..0xa00afe1c`；发送 builder 位于 VA `0xa01a0b5c..0xa01a0c60`。

已知向量：

```text
CMD=24, PAYLOAD=01 02 03
decoded CRC input = 00 24 03 01 02 03
CRC = 0x7b5f
wire = a5 00 24 03 01 02 03 5f 7b 5a
```

项目中的 `pogo_uart_tool.py` 已按此规则解码、重同步、转义和构帧。

## 已识别的消息类型

主响应分派函数位于 VA `0xa00b47ea`。静态确认的命令如下：

| CMD | 固件语义 / 可观察字段 |
|---|---|
| `0x50` | 整机状态、总功率、总更新掩码、温度、工厂状态 |
| `0x51` | 端口状态、端口更新掩码、充电设备类型 |
| `0x52` | 远端设备信息、SOC、能力/版本/容量等 |
| `0x55` | 底座接口和端口拓扑初始化 |
| `0x56` | BMS 容量变化：设计/满充/剩余容量 |
| `0x59` | 协议显示状态、扩展状态 |
| `0x5e` | 自定义功率模式及各端口功率/电压/电流数据 |
| `0xd1` | 版本信息 |

`0x57`、`0x58`、`0x5b`、`0x60`、`0x61..0x68` 也存在分支，但还需抓包差分才能可靠命名。`0x23/0x24` 还被协议层用作连接/收到有效帧的内部通知，不应直接当成已确认的 UI 数据命令。

相关日志字符串集中在 file `0x1ed128..0x1ee350`，包括：

- `Total Power = %d`
- `Total Update = 0x%04x`
- `IFace %d:Update = ...`
- `UiIFaceMngBmsChange ...`
- `Total Custom Mode Update = ...`
- `ProtocolDisStatus` / `ExtendStatus`

### 不刷屏幕固件时能做什么

可制作 MCU/电脑串口“底座模拟器”或串联中间人：

1. 抓取真实底座的完整启动会话。
2. 对旋钮、插拔端口、不同功率逐项抓包，按 CMD、LEN 和变化字节做差分。
3. 重放 `0x55` 初始化，再周期性发送 `0x50/0x51/0x56/0x59/0x5e`。
4. 把 Claude/Codex 剩余额度映射成现有 UI 的功率、SOC 或自定义端口功率。

这只能复用固有标签、图标和数字控件。协议中未发现 UTF-8 文本、位图缓冲、GIF、资源 URL 或文件传输入口，所以任意像素仍需修改屏幕端软件。

## UART0、NSH 与槽切换

固件含 `NuttShell (NSH)`、`nsh>` 和大量 NSH 命令，包括 `hexdump`、`dmesg`、`mb/mh/mw`、`mount`、`reboot` 和拼写如此的 `swtichboot`。

内置 `/etc/init.d/rcS` 内容为：

```sh
set +e
ifup wlan0
miio_client &
mible_mesh_common_bt &
lvgl_ui_main &
echo "NSH auto exit."
exit
```

`swtichboot <image path>` 的 handler 位于 VA `0xa0033c40`，核心行为是：

```c
boardctl(0xff13, argv[1]);
```

OTA 完成路径本身已经在 VA `0xa006914e..0xa006915a` 调用：

```c
boardctl(0xff13, NULL);
```

`NULL` 时槽名来自 `ro.boot.update_slot`（file `0x1be018`）。因此“再手工切一次槽”或“只提高 OTA 版本”不是当前盲测的关键；需要先读出两个固件槽和资源分区，判断是 Boot2 回滚、活动槽未变，还是运行时素材来自单独 `/resource`。

## 分区与完整 Flash dump

应用中的 BL616/618 分区代码读取两份冗余 BFPT：

- Flash `0xE000`：partition table 0
- Flash `0xF000`：partition table 1
- 每份读 `596` bytes
- magic：`0x54504642`（`BFPT`）

设备节点字符串包括 `/dev/fw1`、`/dev/fw2`、`/dev/ota`、`/dev/resource`。完整 dump 后应先解析两份 BFPT 的 CRC、age 和 active index，再按设备自己的表取出各分区，不套用通用 4M 示例布局。

## BL618 BootROM 离线读取

Bouffalo 官方 Flash Cube 文档对 BL616/618 的步骤是：BOOT 拉高后 reset，进入 UART boot download；BOOT 拉低后 reset，恢复从 Flash 启动。官方 `bl618dg` loader 配置使用：

```ini
interface = uart
speed_uart_boot = 500000
speed_uart_load = 2000000
load_function = 2
```

屏幕内部需要找到：

- UART0 TX
- UART0 RX
- GND
- BOOT
- RESET

先做小范围只读握手和头部备份。注意：`bflb-mcu-tool`/`bflb-iot-tool`
只能写、不能读；本仓库采用 `Staars/blflashcommand`（Python，支持 BL618 的
`--probe` / `--read` 与 `read_flash_uart()`）：

```bash
blflashcommand --interface uart --chipname bl618 \
  --port /dev/cu.usbserial-XXXX --baudrate 2000000 --probe

# 只读 16 字节做冒烟检查；整片用 read_flash_uart() 落盘
blflashcommand --interface uart --chipname bl618 \
  --port /dev/cu.usbserial-XXXX --baudrate 2000000 --read 0x0:16 --probe
```

确认 JEDEC ID/实际容量后，再读取整片 Flash。写入前至少保存：整片 dump、`0xE000/0xF000` 两份 BFPT、两个 FW 槽、resource 分区和哈希。完整只读步骤见
[AP01_BOOTROM_READONLY_RUNBOOK.md](AP01_BOOTROM_READONLY_RUNBOOK.md)。

官方资料：<https://github.com/bouffalolab/bouffalo_sdk>

## 下一轮最小实验

1. P2/P3 双通道、RX-only、115200 抓包，确认哪条是屏幕 TX、哪条是底座 TX，并保存 `.bin` 原始流。
2. 用 `pogo_uart_tool.py listen` 解码；首批重点统计 prefix/status、CMD、LEN。
3. 对空载、C1 插入、C2 插入、旋钮换页、不同功率各抓一段，建立差分表。
4. 若目标只是离线数字展示，先做 0x50/0x51 重放原型。
5. 若目标是 Claude/Codex 自定义文字和画面，直接转向拆屏寻找 UART0/BOOT/RESET，完成 BootROM 全片只读备份。具体步骤见
   [AP01_BOOTROM_READONLY_RUNBOOK.md](AP01_BOOTROM_READONLY_RUNBOOK.md)，dump 用
   `ap01_flash_analyze.py` 解析（BFPT 双副本 + BFNP 槽校验），确认无误前不写入任何字节。
