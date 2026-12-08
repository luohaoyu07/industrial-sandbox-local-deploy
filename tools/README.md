# tools

三个脚本，均为标准库，无第三方依赖。Python 3.8 及以上。

| 脚本 | 用途 | 会不会改动数据 |
|---|---|---|
| `scan_sensitive.py` | 扫描目录里残留的内网地址、域名、设备标识、口令、密钥 | 只读 |
| `verify_signature.py` | 读取应用包内证书指纹，比对是否与期望一致 | 只读，不涉及私钥 |
| `redact.py` | 批量把内网地址、域名、设备标识替换成占位符 | 就地修改，先复制再跑 |

## 未发布：`tcp_frame_sample.py`

机械臂实时反馈帧的只读采样脚本未发布。该脚本在模拟数据上验证过解析逻辑（整倍数、非整倍数、不规则、小分片四种分片场景均能完整解析），但未在真实设备上运行，因此不作为可复用工具提供。

真实设备每 8ms 推送一帧，流密度与模拟测试差异较大，模拟环境无法覆盖。相关协议结构见 `docs/04-现场设备与协议速查.md`。

## scan_sensitive.py

发布前自检。命中任何规则时退出码为 1，可直接接进流水线。

```
python scan_sensitive.py ../docs
python scan_sensitive.py . --json
```

规则表在文件顶部 `RULES`，按需增删。脚本只报命中路径与规则名，不打印命中内容本身。

## verify_signature.py

```
python verify_signature.py --hap app.hap
python verify_signature.py --hap app.hap --expect-fingerprint <64位十六进制>
```

指纹取叶子证书（输出里的第 0 张）。用整个证书文件的哈希去比对会得到不同结果。
本脚本不做签名与重签，也不读取任何私钥。

## redact.py

```
python redact.py ../docs --dry-run
python redact.py ../docs --map 某域名=<VENDOR_CLOUD> --map 某账号=<USER>
```

默认规则处理内网地址与设备标识；域名与账号因项目而异，用 `--map` 显式指定。
口令与密钥不靠替换处理，应在扫描阶段直接删除。
