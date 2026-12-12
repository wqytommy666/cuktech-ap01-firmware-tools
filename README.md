# CUKTECH AP01 firmware tools

Experimental tooling to write **custom firmware / screens** onto the CUKTECH
10 power station's detachable AP01 display (BL618, NuttX, LVGL). It covers the
**no-downgrade "direct write"** path for firmware `1.0.2_0041` / `0055`, plus a
proven "downgrade to 0031" fallback.

> **This is research tooling. Writing firmware can brick the display.** Read
> [reference/AP01_DIRECT_FLASH.zh-CN.md](reference/AP01_DIRECT_FLASH.zh-CN.md)
> first, start with an **official** image (not a modified one), and only proceed
> with a device you can afford to lose or recover over UART/BootROM.

---

## What is proven

- `1.0.2_0041` / `0055` `miIO.ota` **downloads** the image into the inactive
  slot before the install-time signature check. The install then fails the
  signature check (expected) but **does not erase** the slot.
- `miIO.recovery` is a **separate commit path** that only checks the trailing
  length + CRC32 (`RECOVERYTAG`) and calls `boardctl(0xff13)`. It does **not**
  verify a signature or compare versions.
- Therefore you can stage an unsigned custom image and commit it with
  `miIO.recovery` — **without downgrading and without cracking the 0041 bin.**

The reverse-engineering evidence (addresses, decompilation) is in
[docs/AP01_POGO_UART_FINDINGS.zh-CN.md](docs/AP01_POGO_UART_FINDINGS.zh-CN.md)
(§18 for 0041, §18.7 for 0055).

## Three routes

| Device firmware | Route | Downgrade? | Notes |
| --- | --- | --- | --- |
| `1.0.2_0031` | `--strategy unsigned` | no | 0031 accepts unsigned install; **no** first-byte pre-invert |
| `1.0.2_0041` / `0055` | `--strategy direct` | **no** | stage + `miIO.recovery`; **pre-invert wire first byte** |
| `0041` / `0055` fallback | `--strategy downgrade` | yes | official 0031 (signed) installs cleanly, then use `unsigned` |

The first-byte inversion depends on the **running** firmware: 0041/0055's OTA
writer flips byte 0 as an "unfinished" marker and only restores it on a
successful `apply()`. Since `direct` skips `apply()`, the wire must be
**pre-inverted** so flash ends up byte-identical to the original.

## Install

Requires Python 3.9+.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
```

## Quick start (0041 / 0055, no downgrade)

The **vendor base images are not shipped in this repo.** Use your own matching
`1.0.2_0041` / `0055` image as the base (e.g. from your device's OTA cache or a
trusted mirror), then:

```bash
# 1) replace the screen GIFs / patch your app in the base image
python ap01_custom_ota.py base_0041.bin --gif my-screen.gif -o custom.bin

# 2) check the trailer (length + CRC32 must be valid)
python ap01_flash_custom.py inspect custom.bin

# 3) build the wire file: refresh trailer + pre-invert byte 0 (0x42 -> 0xBD)
python ap01_flash_custom.py prepare custom.bin -o custom.wire.bin

# 4a) transport A — local HTTPS + LAN MiIO (no Xiaomi cloud)
python ap01_local_rpc.py bootstrap          # one-time, needs cloud once
python ap01_ota_serve.py custom.wire.bin --cert cert.pem --key key.pem
python ap01_flash_custom.py run custom.bin --strategy direct \
    --local-rpc --url 'https://<lan-ip>:443/custom.wire.bin' --execute

# 4b) transport B — Xiaomi FDS
python ap01_flash_custom.py run custom.bin --strategy direct --upload --execute
```

Always run once **without** `--execute` first (it is a dry-run) and read the
printed `miIO.ota` parameters.

> TLS: the AP01 validates certificates, so a self-signed cert
> (`ap01_ota_serve.py --self-signed`) will most likely be rejected. The reliable
> path is FDS, or a certificate the device trusts.

## Offline tests

These run with no device and no vendor images (image-dependent tests skip):

```bash
python -m unittest test_ap01_flash_custom test_ap01_ota_serve test_ap01_flash_analyze -v
```

Self-check: `ap01_flash_custom.py prepare` on the official 0031 image must
produce SHA-256 `828adbb3ba6087765e9888f40c42177104b4a327088d8e9a2847a35ee61b48de`
(matches the public workbench's wire file).

## Reporting test results

When you test on a real 0041/0055 device, please open an issue with:

- `hw_ver` and `fw_ver` (from `miIO.info`)
- device model / batch
- which route and transport you used (`direct` + `local-rpc` / `--upload`)
- the `miIO.ota` result and the final `miIO.get_ota_state` / progress
- whether `miIO.recovery` returned `ok`
- did `life` decrease after reboot, and did the custom screen appear?
- any `ota_error` text

## Safety / rollback

- Do a real write on an **official** image first, then a custom one.
- Keep a known-good image URL ready to reflash.
- If the device stops booting, see
  [reference/AP01_BOOTROM_READONLY_RUNBOOK.md](reference/AP01_BOOTROM_READONLY_RUNBOOK.md)
  (read-only dump first; do not blind-write).
- `miIO.recovery` only guarantees the CRC matches, **not** that the image boots.

## License / disclaimer

No license is granted for the vendor firmware (not included here). As-is, no
warranty, use at your own risk. Add a `LICENSE` if you want to license the
tooling itself.
