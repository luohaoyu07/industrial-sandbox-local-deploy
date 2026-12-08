# tools

四个脚本，均为标准库，无第三方依赖。Python 3.8 及以上。

| 脚本 | 用途 | 会不会改动数据 |
|---|---|---|
| `scan_sensitive.py` | 扫描目录里残留的内网地址、域名、设备标识、口令、密钥 | 只读 |
| `tcp_frame_sample.py` | 只读接收设备的实时反馈帧，解析指定偏移的字段并记录变化 | 只读，不发任何指令 |
| `verify_signature.py` | 读取应用包内证书指纹，比对是否与期望一致 | 只读，不涉及私钥 |
| `redact.py` | 批量把内网地址、域名、设备标识替换成占位符 | 就地修改，先复制再跑 |

## scan_sensitive.py

发布前自检。命中任何规则时退出码为 1，可直接接进流水线。

```
python scan_sensitive.py ../docs
python scan_sensitive.py . --json
```

规则表在文件顶部 `RULES`，按需增删。脚本只报命中路径与规则名，不打印命中内容本身。

## tcp_frame_sample.py

确认设备是否真的在运动。

```
python tcp_frame_sample.py --host <设备地址> --port 30004 --seconds 150 --out sample.csv
```

- 按固定帧长切分，用帧头判断对齐，未对齐帧跳过。
- 字段值超出量程时判为未对齐并丢弃，避免写入脏数据。
- 仅在值变化时写一行，便于直接看轨迹。
- 只读取反馈端口，对设备没有控制作用。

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
