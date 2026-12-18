# AP01 自定义镜像：免降级直写 / 降级 操作手册

本文把“能不能不降级就写自定义镜像”落成可执行步骤，并把每条结论对应的
REA 证据写清楚。所有写设备的命令默认都是 dry-run，只有显式加 `--execute`
才会真正下发。

> ## ⚠️ 2026-12-13 实测更正（先读这一段）
>
> 本文早期版本的「0031 已验证」「0041/0055 免降级直写成立」**已被实测推翻**：
>
> 1. **局域网 `miIO.ota` 在 0031 / 0041 / 0055 三个版本里都被固件主动丢弃。**
>    handler 入口是同一段判定：
>    `lw a5,24(a0) ; andi a5,a5,2 ; bnez a5,<正常流程>`，不通过就打印
>    `"[%s] %s: ota is from local, droped..."` 并返回
>    `-30020 service not available.`。
>    全固件只有两处会置这个 bit（`0xa0147cb2`、`0xa01552e6`），都在
>    **云连接/握手**状态机里，局域网会话拿不到。地址见 §1.6。
> 2. **云端 `home/rpc/{did}` 的 `miIO.ota` 对任何 URL 都拒绝**：官方 CDN 形状
>    (`cdn.cnbj1.fds.api.mi-img.com/miio.firmware/...`)、`otafs.mi.com`、
>    FDS 用户桶、本地 HTTP、甚至**空参数**，全部返回
>    `{"code": -1, "message": "ota bucket not permit", "result": null}`。
>    同一 did 的 `miIO.info` / `get_ota_state` / `get_ota_progress` 都正常，
>    说明是云侧在**转发给设备之前**按设备的 OTA bucket 策略拒绝
>    （该字符串不存在于任何固件）。
> 3. 结论：**「下载落盘」这一步在本机拿不到入口**，而 `miIO.recovery` 只是
>    *提交*已落盘镜像、自身不下载。因此路线 A / B 目前都**不可执行**。
>
> 本文仍然有效、可执行的部分是：**镜像构建与尾部/CRC 校验**（§2.1、§3.2、
> §5）、以及**降级路线 C**（前提是你已有一个合法签名的 0031 包）。
> 真正能写自定义镜像的路径见 §6.1。

相关工具：

- `ap01_flash_custom.py` —— 本文新增：镜像检查、尾部刷新、首字节预反转、
  `miIO.ota` / `miIO.recovery` 编排。
- `ap01_custom_ota.py` —— 生成自定义 GIF 镜像（已刷新 40 字节
  `RECOVERYTAG` 尾部）。
- `mi_cloud.py` —— 小米云 RPC（`miIO.ota`、`miIO.recovery` 等）。
- `reference/AP01_POGO_UART_FINDINGS.zh-CN.md` §18 —— BootROM/UART 只读取证。

---

## 0. 一句话结论

| 设备当前版本 | 推荐路线 | 现在能执行吗？ | 原因 |
| --- | --- | --- | --- |
| `1.0.2_0031` | A. unsigned 直装 | **不能** | 局域网 `miIO.ota` 被固件丢弃（-30020）；云侧拒绝自定义 URL |
| `1.0.2_0041` / `0055` | B. 下载落盘 + recovery 切槽 | **不能** | 下载阶段同样只能由云端触发，云侧拒绝；recovery 只能提交、不能下载 |
| `0041` / `0055` | C. 降级到 0031 | 取决于你手上有没有合法签名包 | 降级走同一条 `miIO.ota`，同样需要云端放行 |
| 任意版本 | D. 硬件（UART/USB BootROM ISP） | **能** | 不经固件校验，直接写 flash；见 §6.1 |

> 关键点（静态分析成立、但入口不通）：0041/0055 的 `miIO.ota` **下载阶段**会先把
> 镜像流式写进非活动槽，**安装阶段**才验签；`miIO.recovery` 是独立提交入口，
> 只校验尾部长度 + CRC32。问题是“下载”这个动作本身被限定为云通道，
> 本地 RPC 在 handler 第一行就被丢弃（§1.6），云侧又拒绝自定义 URL。
> 所以「免降级直写」的设计思路成立，**但缺少一个可用的下载入口**。

---

## 1. REA 证据（0041 / 0055）

以下地址均来自 `ap01-1.0.2_0041.elf`，`VA = 0x9ffff000 + (file_offset - 0x1000)`。

### 1.1 `miIO.ota` 的解析函数拒绝“无签名”

`parse = 0xa006f5ce`：

```c
FUN_ram_a01976d4(&ctx, 0, "signed_file", ctx + 0xc);
if (*(char *)(ctx + 0xc) == 0) {
    iVar2 = -10;                 // "unsigned app firmware rejected"
    ...
}
```

对应字符串：`unsigned app firmware rejected`。`0031` 的固件里 **没有** 这条
字符串，所以 0031 接受 `signed_file:false`；0041/0055 不接受。

### 1.2 下载阶段直接写 `/dev/ota`

写入器 `0xa00b5122(fdctx, offset, buf, len)`：

```c
lseek(fdctx[0], offset, 0);
if (offset == 0 && fdctx[1] == 1)
    *buf = ~*buf;                // 首字节取反
write(fdctx[0], buf, len);
```

打开器 `0xa00b4f54(fdctx, size)` 打开 `ro.boot.update_slot` 指向的设备，并
设置 `fdctx[1] = 1`。也就是说 **0041/0055 写非活动槽时会把首字节取反**。

CRC 回读函数 `0xa00b51d8(fdctx, offset, len)` 在读回时对首字节再做一次取反，
因此它校验的仍是“原始镜像”的尾部 CRC。

### 1.3 安装阶段才验签

`install = 0xa0074d30`：

```c
if (*(char *)(param_2 + 0xc) != 0) {          // signed_file == true
    iVar1 = FUN_ram_a0074b94(fdctx, 0);       // fw_sign_verify
    if (iVar1 != 0) return iVar1;             // 验签失败：直接返回
}
FUN_ram_a00b51d8(fdctx, 0, original_length);  // CRC 校验
...
FUN_ram_a0055a14(0xff13, 0);                  // 切槽
```

`verify = 0xa0074b94` 里能看到：

- 搜索 `-----END CERTIFICATE-----`；
- 调用 mbedTLS 的 `FUN_ram_a0199e66(...)` 做真实证书/签名校验。

所以：**`signed_file:true` + 未签名自定义镜像，install 一定失败，且不会
执行 `boardctl(0xff13)`。**

### 1.4 recovery 只校验长度 + CRC32

`miIO.recovery = 0xa0069efe`：

1. 打开 `ro.boot.update_slot` 指向的槽；
2. 扫描尾部字面量 `0x5245434f56455259544147`；
3. 读 `marker + 32` 的 **大端** 总长度，要求等于 `marker + 40`；
4. 读 `marker + 36` 的 **小端** CRC32，对前 `marker + 36` 字节计算
   `FUN_ram_a0052edc`（反射多项式 `0xEDB88320`，初值 0、无最终异或）；
5. 通过后 `FUN_ram_a0055a14(0xff13, 0)` 切槽。

**没有签名、没有版本比较。** 官方 0031/0041/0055 的尾部都符合这个格式
（`ap01_flash_custom.py inspect` 可直接验证）。

### 1.5 boot2 不会因为头 CRC/hash 拒绝

三个官方镜像的 BFNP flags 都是 `0x72cf0100`：

- `sign_type = 0`
- `crc_ignore = 1`
- `hash_ignore = 1`

也就是说 bootheader 自己声明“忽略 CRC / hash”。这大幅降低了“boot2 拒绝
改过的镜像”的概率。唯一未证实的是 eFuse 安全启动（属于独立熔丝，消费级
设备通常未开；若开了，官方镜像也不会是 `sign_type=0`）。

### 1.6 0031 / 0041 / 0055 都禁止「局域网 OTA」

0031 固件里确实没有 `unsigned app firmware rejected`，也不做 0041 的
`fw_tag_verify`——但它在更前面就把请求丢掉了。

三个版本的 `miIO.ota` handler 入口是同一段判定：

```asm
# 0031 0xa01125ca / 0041 0xa011590e / 0055 0xa011b13c
lw   a5,24(a0)        # a0 = 本次 RPC 的会话对象
andi a5,a5,2
bnez a5,<正常流程>    # bit1 置位才继续
# 失败分支：打印日志 + 回 -30020
lui  s1,0xffff9
addi s1,s1,-1348      # 0xffff8abc == -30020
```

- 失败日志：`"[%s] %s: ota is from local, droped..."`
  （0031 `0xa0529f64`，0055 `0xa05a472c`；0041 同段代码）。
- 错误体：`"service not available."`（0031 `0xa01c43ec`，0055 `0xa01cfa4c`）。
- **只有两处**会把该 bit 置 1，且都在云连接/握手状态机里：
  `0xa0147cb2`（对 `(a0+128)+24` 做 `(v & ~1) | 2`）和 `0xa01552e6`
  （`ori a5,a5,2 ; sw a5,24(s1)`）。局域网 UDP 会话走不到这两处。

实测（0031 真机）：`miIO.ota {}`、`ota.downgrade` 恒返回
`{'code': -30020, 'message': 'service not available.'}`，重启后依旧；
`miIO.get_ota_state` / `get_ota_progress` / `miIO.info` 全部正常。

### 1.7 云端同样不放行自定义 URL

同一 did（`2197218725`，`njcuk.enstor.ap01`）经 `home/rpc/{did}`：

| method | 结果 |
| --- | --- |
| `miIO.info` | `code: 0`，真实设备数据 |
| `miIO.get_ota_state` | `["idle"]` |
| `miIO.get_ota_progress` | `[101]` |
| `miIO.ota {}`（空参数） | `{"code": -1, "message": "ota bucket not permit"}` |
| `miIO.ota` + `cdn.cnbj1.fds.api.mi-img.com/miio.firmware/...` | 同上 |
| `miIO.ota` + `otafs.mi.com/miinote/ota/...` | 同上 |
| `miIO.ota` + FDS 用户桶 / `http://192.168.x.y:port/...` | 同上 |

`ota bucket not permit` 不存在于任何固件字符串中，且空参数也报同一句，
说明云侧在**转发前**按设备 OTA bucket 策略拒绝，与 URL 内容无关。

### 1.8 `miIO.recovery` 不是下载器

0031 的 `miIO.recovery`（`0xa00680ec`）流程：

1. 读 KV `ot_config/recovery_para`（4 字节），首字节为 0 → 打印
   `"recovery disable"` 并跳过；
2. 若正在 OTA → `"in ota, not ready to recovery"`；
3. 过 `0xa0063f00(dev, module)` 门（`module` 为偶数，如 `inc`，直接被拒）；
4. 打印 `UPDATE_FIRMWARE_PATH: %s, recovery_module: %x`，投递安装 worker。

0041/0055 的对应函数只校验尾部长度 + CRC32（§1.4）。
**它从头到尾只读已经写好的槽，不接收 URL、不下载。**

`miIO.ota_install`（0031 `0xa010d4c6`）同理：只投递安装 worker，不接收文件。

---

## 2. 路线 A：0031 设备，unsigned 直装（当前无法下发）

适用：`miIO.info` 的 `fw_ver == 1.0.2_0031`。

> **入口不可用**：0031 的 `miIO.ota` 在 handler 第一行就把局域网请求丢弃
> （§1.6 实测 `-30020`），云端也拒绝自定义 URL（§1.7）。
> 本节只保留“生成镜像 + 校验”部分，下发命令在入口恢复前不会成功。

### 2.1 生成自定义镜像

```bash
cd /Users/wqytommy/NAS/wqytommy_nas/15_Codex/cuktech-ap01-tools
.venv/bin/python ap01_custom_ota.py \
  artifacts/ap01-1.0.2_0031.bin \
  --gif artifacts/quota-dashboard.gif \
  --output artifacts/ap01-1.0.2_0031-custom.bin
```

`ap01_custom_ota.py` 会替换 5 个 320x240 GIF 槽，并刷新尾部 40 字节
`RECOVERYTAG` 的长度/CRC。

### 2.2 下发

```bash
# 先 dry-run：只准备 wire 镜像、打印参数，不碰设备
.venv/bin/python ap01_flash_custom.py run \
  artifacts/ap01-1.0.2_0031-custom.bin \
  --strategy unsigned \
  -o artifacts/ap01-1.0.2_0031-custom.wire.bin

# 真写：--upload 走小米 FDS（需要账号里有网关），或 --url 指向本地 OTA
.venv/bin/python ap01_flash_custom.py run \
  artifacts/ap01-1.0.2_0031-custom.bin \
  --strategy unsigned \
  --upload --execute
```

预期：`miIO.ota` 返回 `ok`，`state` 走 `downloading → downloaded →
installing → installed`，设备重启，`life` 下降。0031 的 unsigned 安装会自己
切槽，不需要再发 `miIO.recovery`。

> ⚠️ 上面是**设计意图**，不是实测结果。2026-12 在 0031 真机上，
> 这一步恒返回 `-30020 service not available.`（原因见 §1.6/§1.7）。
> 在入口打通之前，`--execute` 只会得到同样的错误，不会写入任何东西。

> 注意：`unsigned` 路线 **不预反转首字节**。`ap01_flash_custom.py run
> --strategy unsigned` 默认就是 `first_byte=0x42`。

---

## 3. 路线 B：0041/0055，下载落盘 + recovery 切槽（设计成立，入口不通）

适用：`fw_ver == 1.0.2_0041` 或 `0055`，且不想先降级。

> **前置条件（本机不满足）**：必须有一个**能被云端放行**的 `miIO.ota`
> 下载入口。静态分析证明下载确实发生在验签之前，但三个版本的 handler
> 都只接受云通道请求（§1.6），而云侧对自定义 URL 一律
> `ota bucket not permit`（§1.7）。所以下面第 2 步目前无路可走。

### 3.1 原理

1. 用 `signed_file:true` 通过 `parse`（否则 -10）；
2. 下载阶段把整镜像流式写进非活动槽（写入器会在 offset 0 取反首字节）；
3. install 阶段 `fw_sign_verify` 失败（预期），但槽里已有完整镜像；
4. `miIO.recovery{"module":"app"}` 只查长度 + CRC32，然后切槽。

因为写入器会取反首字节，**下发的 wire 镜像必须先把首字节预反转**，这样
flash 里落的是原始镜像，recovery 的 CRC 才能对上。

### 3.2 生成 wire 镜像

```bash
cd /Users/wqytommy/NAS/wqytommy_nas/15_Codex/cuktech-ap01-tools

# 1) 用官方 0041 作为底包，替换 GIF（或你自己的镜像）
.venv/bin/python ap01_custom_ota.py \
  ../cuktech-ap01-screen-kit/artifacts/ap01-1.0.2_0041.bin \
  --gif artifacts/quota-dashboard.gif \
  --output artifacts/ap01-1.0.2_0041-custom.bin

# 2) 检查尾部
.venv/bin/python ap01_flash_custom.py inspect artifacts/ap01-1.0.2_0041-custom.bin

# 3) 生成 wire（刷新尾部 + 首字节 0x42 -> 0xBD）
.venv/bin/python ap01_flash_custom.py prepare \
  artifacts/ap01-1.0.2_0041-custom.bin \
  -o artifacts/ap01-1.0.2_0041-custom.wire.bin
```

`inspect` 应看到：

```
trailer_ok: True
length_ok:  True
crc_ok:     True
first_byte: 0x42
```

`prepare` 后 wire 的 `first_byte` 应为 `0xBD`，其余字节与源镜像完全一致。

### 3.3 下发

```bash
# dry-run：打印将发送的 miIO.ota 参数
.venv/bin/python ap01_flash_custom.py run \
  artifacts/ap01-1.0.2_0041-custom.bin \
  --strategy direct \
  --url 'https://<你的 OTA 地址>/ap01-1.0.2_0041-custom.wire.bin'

# 真写
.venv/bin/python ap01_flash_custom.py run \
  artifacts/ap01-1.0.2_0041-custom.bin \
  --strategy direct \
  --url 'https://<你的 OTA 地址>/ap01-1.0.2_0041-custom.wire.bin' \
  --execute
```

内部发送的参数（与第三方 workbench 已验证的降级脚本一致）：

```json
{
  "app_url": "...",
  "file_md5": "<wire 的 md5>",
  "proc": "dnld install",
  "mode": "normal",
  "signed_file": true,
  "original_length": 6769704,
  "install": "1",
  "app_force": 1,
  "cert_verify": "optional"
}
```

然后：

```json
{"method": "miIO.recovery", "params": {"module": "app"}}
```

### 3.4 预期现象与判读

- `miIO.ota` 会返回 `ok`；
- 下载可能走到 `progress=100`，随后 install 因签名失败报错（`ota_error`
  可能出现 `-10` 或签名相关文本）；
- **这是预期**：只要下载完成，槽里就有镜像；
- `miIO.recovery` 返回 `ok` 后会重启；
- 重启后 `miIO.info` 的 `life` 应下降（说明真的重启了），屏幕应显示新图。

如果 `miIO.recovery` 没成功，通常是：

1. 下载还没完成（等一会儿再发一次 recovery 是安全的，CRC 不过不会切槽）；
2. wire 镜像尾部 CRC 不对（回到 `prepare` 重新生成）；
3. 首字节没有预反转（确认 `first_byte == 0xBD`）。

### 3.5 传输方式

**方式一：小米 FDS（`--upload`）**

需要账号里有一个具备 FDS 配置的网关（`lumi.gateway.*` /
`xiaomi.gateway.*`）。`upload_to_xiaomi()` 会把下载域名换成 AP01 官方兼容的
`iot-ota-cdn.io.mi.com`。这是 `ap01_custom_ota.py` 已经验证过的传输链路。

**方式二：本地 HTTPS + 本地 MiIO（完全不用米家云）**

本仓库新增两个工具，把这条路打包好：

- `ap01_ota_serve.py` —— 在 LAN 上起 HTTPS，服务 wire 镜像（支持 Range /
  HEAD / ETag），校验尾部 CRC，并打印现成的下发命令；
- `ap01_flash_custom.py ... --local-rpc` —— 用 `ap01_local_rpc.py` 的局域网
  MiIO 广播（token 存 macOS Keychain）发送 `miIO.ota` / `miIO.recovery`，
  不需要米家云凭据。

```bash
# 终端 A：起 HTTPS 服务（没有证书时可用 --self-signed 生成临时自签）
.venv/bin/python ap01_ota_serve.py artifacts/ap01-1.0.2_0041-custom.wire.bin \
  --cert /path/to/cert.pem --key /path/to/key.pem --port 443
# 它会打印：https://192.168.x.y:443/ap01-1.0.2_0041-custom.wire.bin

# 终端 B：先 dry-run，再真正下发
.venv/bin/python ap01_flash_custom.py run artifacts/ap01-1.0.2_0041-custom.bin \
  --strategy direct --local-rpc \
  --url 'https://192.168.x.y:443/ap01-1.0.2_0041-custom.wire.bin' --execute
```

> 前提：先跑过 `.venv/bin/python ap01_local_rpc.py bootstrap`（联网一次，把
> AP01 的 MiIO token/DID 存进 Keychain），之后只用局域网。
>
> AP01 会做 TLS 校验；本地服务需要它信任的证书。`cert_verify:"optional"`
> 只是让 OTA 逻辑接受“可选校验”，不代表 TLS 层一定放行自签证书。`--self-signed`
> 仅供实验；最稳妥的仍是 FDS + `iot-ota-cdn.io.mi.com`，或用设备信任的私有 CA。
>
> 第三方 workbench 的 `ota_https_serve.py` 是同类实现，可作对照。

---

## 4. 路线 C：降级到 0031（依赖官方签名包 + 云端放行）

适用：路线 B 失败，或你手上有官方签名的 0031 包、并且它能通过云侧 OTA
策略（降级同样走 `miIO.ota`，同样受 §1.6/§1.7 两道门限制）。

```bash
cd /Users/wqytommy/NAS/wqytommy_nas/15_Codex/cuktech-ap01-tools

# dry-run
.venv/bin/python ap01_flash_custom.py run \
  artifacts/ap01-1.0.2_0031.bin \
  --strategy downgrade \
  --url 'https://<你的 OTA 地址>/ap01-1.0.2_0031.wire.bin'

# 真写
.venv/bin/python ap01_flash_custom.py run \
  artifacts/ap01-1.0.2_0031.bin \
  --strategy downgrade \
  --url 'https://<你的 OTA 地址>/ap01-1.0.2_0031.wire.bin' \
  --execute
```

内部顺序：

1. `ota.downgrade {"downgrade": 1}`
2. `miIO.ota`（0031 官方签名，`signed_file:true`、`original_length`、
   `app_force:1`、`cert_verify:"optional"`）
3. `miIO.recovery {"module":"app"}`

0031 是官方签名镜像，install 的验签能过，所以这条路线比 B 更稳。降级完成后
设备就是 0031，之后用路线 A 写任意自定义镜像。

> `ap01_flash_custom.py run --strategy downgrade` 会把 0031 的 wire 首字节
> 预反转成 `0xBD`，并计算对应的 md5。这个 wire 的 SHA-256 与第三方
> workbench 公布的 `828adbb3...` 完全一致，可作为自检点。

---

## 5. 镜像准备细节

### 5.1 尾部 40 字节格式

| 偏移 | 长度 | 内容 |
| --- | --- | --- |
| `marker + 0` | 22 | ASCII `0x5245434f56455259544147` |
| `marker + 22` | 4 | `01 00 04 00` |
| `marker + 26` | 6 | 0 |
| `marker + 32` | 4 | **大端** 总文件长度 |
| `marker + 36` | 4 | **小端** CRC32（前 `marker+36` 字节） |

`refresh_recovery_trailer()` 会自动重算最后 8 字节。

### 5.2 首字节规则

首字节要不要预反转，取决于**正在运行的固件**（谁在执行这次 OTA 写入），
不取决于你要写进去的镜像版本：

- **设备正在跑 0031，`--strategy unsigned`**：不取反（`first_byte=0x42`）。
  这是已经真机验证过的 `ap01_custom_ota.py` 行为。
- **设备正在跑 0041/0055，`--strategy direct` / `downgrade`**：wire 预反转
  （`first_byte=0xBD`），0041/0055 的写入器在 offset 0 再翻回 `0x42`，
  flash 里是原镜像。所以“降级到 0031”虽然写入的是 0031 镜像，但因为**执行
  写入的是 0041**，仍要预反转——这正是 workbench 做的事。
- 如果 flash 里看到 `0xBD 46 4E 50`（`BD FNP`），说明是一次未完成的写入
  （`ap01_flash_analyze.py` 会把它标成 `unfinished_marker`）。

> `ap01_flash_custom.py prepare` 默认就预反转；写 0031 unsigned 镜像时请用
> `run --strategy unsigned`（它会自动关掉预反转），不要单独用 `prepare`。

### 5.3 BFNP 头 CRC

只改 GIF 资源时，BFNP 头（前 256 字节）不变，不需要动头 CRC。若你改了
head 里的字段，需要重算 `zlib.crc32(header[0:252])` 写回 `header[0xfc]`。
`ap01_flash_analyze.py parse_bootheader()` 可校验。

---

## 6. 风险、回滚与边界

### 6.1 真正的边界：先解决「下载入口」

2026-12 之前的版本把“boot2 是否接受改过的镜像”当成唯一未证点，**这个判断
是错的**：更大的问题是**根本没有可用的下载入口**。

按可执行性排序：

1. **UART/USB BootROM ISP（确定性最高）**
   BL618 的 boot ROM 协议（`bflb_iot_tool` / `BLFlashCommand`）不经过应用固件，
   可整片读/写 8 MB flash。BFNP flags `0x72cf0100`（`sign_type=0`,
   `crc_ignore=1`, `hash_ignore=1`）说明没有强制签名；只要 eFuse 安全启动没开，
   就能直接写自有镜像。
2. **pogo 工厂 OTA（已排除）**
   0031 的 `PogoPinMng/UsbIfaceOta.c` 已逐函数核对：`0xa00b0f8a`
   （`UsbIfaceOtaStart`）由 AP01 主动发 `0xD0`，用固件内嵌的 FIT
   （`0xa01c818c`）/ bup（`0xa01d41a0`、`0xa01ee9cc`）表经 `0xD2` 推给
   pogo 连接的远端设备（充电器/底座 MCU）；分发器与 `0xD0`–`0xD5`
   状态机没有任何写 AP01 flash 的分支，PC 冒充远端也不能把镜像写进 AP01。
   完整地址矩阵见
   [docs/AP01_POGO_UART_FINDINGS.zh-CN.md](../docs/AP01_POGO_UART_FINDINGS.zh-CN.md)
   §18.11。
3. **云端 OTA（不可控）**
   需要 Xiaomi 侧放行 OTA bucket，无法自行上传；空参数也返回
   `ota bucket not permit`（§1.7）。

即使入口打通，`boot2` 是否接受改过的镜像仍需一次性实验（eFuse 是最坏情况）。

### 6.2 回滚

- 路线 B 失败但设备还能进系统：重发官方 0041/0031 镜像（`--strategy
  direct` 或 `downgrade`）。
- 设备变砖/停在 bootloader：走 Pogo UART / BootROM 只读 runbook
  （`reference/AP01_BOOTROM_READONLY_RUNBOOK.md`），先只读 dump 取证，再决定
  是否写 Flash。
- 不要删除事务/日志文件来“重试”；每次只发一次 `miIO.ota`。

### 6.3 不要做的事

- 不要在 0055 上直接写 0031（槽大小/布局未核实，可能塞不下）。
- 不要在下载没完成时反复发 `miIO.ota`；只重复 `miIO.recovery` 是安全的。
- 不要把 `signed_file:false` 发给 0041/0055（parse 直接 -10）。
- 不要把未预反转的 wire 用于 0041/0055 的 direct/recovery 路线。

---

## 7. 验收清单

```bash
# 版本 / 在线状态
.venv/bin/python - <<'PY'
from mi_cloud import MiCloud
c = MiCloud(); d = c.ap01()
print(d.get("fw_ver"), d.get("isOnline"), d.get("localip"))
PY
```

**动手之前先确认入口存在**（2026-12 的 0031 直接卡在这里）：

```bash
.venv/bin/python ap01_local_rpc.py call miIO.ota '{}'
```

- 返回 `{'code': -30020, 'message': 'service not available.'}` → 局域网入口
  被固件丢弃（§1.6），**不要继续**，任何下发都不会生效；
- 返回 `['ok']` 或进入 `downloading` → 才继续下面的验收。

写入真正发生后的判读：

- `miIO.info` 的 `life` 在恢复后下降 → 真的重启了；
- 屏幕旋钮切到虚拟形象页 → 看到自定义图；
- `miIO.get_ota_state` 回到 `idle`；
- 若出现 `ota_error`，记录原文再判断是“签名失败（预期）”还是“CRC/传输
  失败（需要重做 wire）”。

---

## 8. 地址速查

### 8.0 0031（`ap01-1.0.2_0031.elf`，2026-12 本轮实测的固件）

| 功能 | 地址 |
| --- | --- |
| `miIO.ota` handler | `0xa01125b2` |
| **局域网丢弃判定**（`lw a5,24(a0); andi a5,a5,2`） | `0xa01125ca` |
| 丢弃日志 `ota is from local, droped...` | `0xa0529f64` |
| `-30020` 立即数（`lui 0xffff9 + addi -1348`） | `0xa0112608` |
| 置「云通道」bit（2 处） | `0xa0147cb2`、`0xa01552e6` |
| `miIO.ota_install`（只投递 worker） | `0xa010d4c6` |
| `miIO.recovery`（只提交已落盘镜像） | `0xa00680ec` |
| recovery 的 KV 门 `ot_config/recovery_para` | `0xa005cb06` 调用点 `0xa0068218` |
| recovery 的 OTA 全局门 | `0xa0063f00` 调用点 `0xa0068270` |
| `miIO.restore`（同样有局域网丢弃判定） | `0xa0067a98` |
| HTTPS 下载前置（要求 `proto=="https"`，否则 `disable http ota.`） | `0xa011144c` |
| `miIO` 方法表（26 条 × 20 字节） | `0xa067624c` |

### 8.1 0041（`ap01-1.0.2_0041.elf`）

| 功能 | 地址 |
| --- | --- |
| `miIO.ota` handler | `0xa01158f6` |
| **局域网丢弃判定** | `0xa011590e` |
| `parse`（拒绝 unsigned） | `0xa006f5ce` |
| `install`（验签门） | `0xa0074d30` |
| `fw_sign_verify`（PEM/mbedTLS） | `0xa0074b94` |
| `fw_tag_verify` | `0xa00703ce` |
| 下载写入器（首字节取反） | `0xa00b5122` |
| 打开 `ro.boot.update_slot` | `0xa00b4f54` |
| CRC 回读 | `0xa00b51d8` |
| `miIO.recovery`（只查 CRC） | `0xa0069efe` |
| `boardctl(0xff13)`（recovery 内） | `0xa006a2d6` |

### 8.2 0055（`ap01-1.0.2_0055.elf`，本次逐行核对）

| 功能 | 地址 |
| --- | --- |
| `miIO.ota` handler | `0xa011b124` |
| **局域网丢弃判定** | `0xa011b13c` |
| `miIO.recovery` 处理器 | `0xa006b8fe` |
| 提交函数（扫 magic + CRC + 切槽） | `0xa0065ac0` |
| `install`（验签门） | `0xa006fc54` |
| `version_check` | `0xa006c932` |
| `fw_sign_verify` | `0xa006fab8` |
| `apply`（还原首字节） | `0xa00a09c6` |
| CRC32 | `0xa0052edc`（与 0041 同一个地址/实现） |
| `boardctl(0xff13)` 封装 | `0xa0055a14` |

结论：0055 的 recovery/commit 与 0041 语义一致——只查 `RECOVERYTAG` 尾部
（大端总长 + 小端 CRC32），**不验签、不比版本**；首字节同样需要预反转。
0055 的 direct 路线请用 0055 自身镜像改图，不要塞 0031（大 414,720 B）。

---

## 9. macOS 凭据问题

`MiCloud()` 读取：

```
~/Library/Group Containers/group.com.xiaomi.mihome/Library/Preferences/group.com.xiaomi.mihome.plist
```

如果报 `PermissionError: [Errno 1] Operation not permitted`，是 macOS TCC
限制。给终端 / OpenCode 授予“完全磁盘访问权限”，或改用 `--url` 走本地 OTA
服务（不需要米家凭据，但仍需要能下发 `miIO.ota` 的通道）。
