---
name: AP01 firmware test report
about: Report a real-device result for the 0041/0055 direct-write (or downgrade) route
title: "[test] <fw_ver> <route> <ok/bricked>"
labels: test-report
---

## Device

- hw_ver:
- fw_ver (from `miIO.info`):
- model / batch:
- MAC / last-IP (optional, redact if you want):

## Route attempted

- [ ] `--strategy direct` (no downgrade)
- [ ] `--strategy downgrade` (to 0031)
- [ ] `--strategy unsigned` (device already 0031)
- Transport: [ ] `--local-rpc` + `ap01_ota_serve.py`  [ ] `--upload` (FDS)
- Image: [ ] official  [ ] custom (describe change)

## Result

- `miIO.ota` reply:
- `miIO.get_ota_state` / progress during download:
- expected signature failure on install? (yes/no, and text):
- `miIO.recovery` reply (`ok` / error):
- `life` decreased after reboot? (yes/no):
- custom screen appeared? (yes/no):
- `ota_error` text, if any:

## Logs

<details>
<summary>paste redacted logs here</summary>

```
(do not paste tokens/passwords)
```

</details>

## Anything else
