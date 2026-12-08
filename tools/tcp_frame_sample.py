"""TCP 实时反馈帧采样：只读接收，不发送任何指令。

用途：确认设备是否真的在运动。只读反馈端口不会对设备产生控制作用。

用法：
    python tcp_frame_sample.py --host <设备地址> --port 30004 --seconds 150 \
        --out sample.csv [--offsets 192,200,208,216] [--frame-size 1440]

输出 CSV：t_sec 与各字段值。仅在字段值发生变化时写一行，便于看运动轨迹。

注意：
- 反馈帧按固定帧长切分，单次接收可能含多帧或不完整帧，要用帧头判断对齐。
  跨 recv 的残留字节必须保留并与下一次读取拼接，否则固定步长切分会在流式分片时错位。
- 未对齐的帧解出来会是远超量程的数值，写入前按量程过滤。
- 默认读取 1440 字节的帧，关节角字段位于指定偏移，类型为 little-endian double。
"""
import argparse
import csv
import socket
import struct
import sys
import time

DEFAULT_OFFSETS = [192, 200, 208, 216]
DEFAULT_FRAME = 1440
FRAME_MAGIC = b"\xa0\x05\x00\x00"  # 帧长 1440 的小端表示，用于判断对齐
VALUE_LIMIT = 360.0  # 关节角量程上限，用于过滤未对齐帧


def parse_offsets(text):
    return [int(x) for x in text.split(",") if x.strip()]


def sample(host, port, seconds, out_path, offsets, frame_size):
    rows = 0
    last = None
    sock = socket.create_connection((host, port), timeout=5)
    try:
        sock.settimeout(0.25)
        start = time.time()
        with open(out_path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["t_sec"] + [f"f{o}" for o in offsets])
            pending = b""  # 跨 recv 的残留：流式读取的字节数不保证是帧长整数倍
            while time.time() - start < seconds:
                try:
                    chunk = sock.recv(frame_size * 2)
                except socket.timeout:
                    continue
                pending += chunk
                while len(pending) >= frame_size:
                    frame, pending = pending[:frame_size], pending[frame_size:]
                    if not frame.startswith(FRAME_MAGIC):
                        continue  # 未对齐帧，跳过
                    values = [struct.unpack_from("<d", frame, o)[0] for o in offsets]
                    if any(abs(v) > VALUE_LIMIT for v in values):
                        continue  # 越界数值，判为未对齐
                    values = [round(v, 3) for v in values]
                    if values != last:
                        writer.writerow([round(time.time() - start, 2)] + values)
                        fh.flush()
                        rows += 1
                        last = values
    finally:
        sock.close()
    return rows


def main():
    ap = argparse.ArgumentParser(description="TCP 实时反馈帧只读采样")
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=30004)
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--out", default="sample.csv")
    ap.add_argument("--offsets", default=",".join(str(o) for o in DEFAULT_OFFSETS))
    ap.add_argument("--frame-size", type=int, default=DEFAULT_FRAME)
    args = ap.parse_args()

    try:
        rows = sample(args.host, args.port, args.seconds, args.out,
                      parse_offsets(args.offsets), args.frame_size)
    except OSError as exc:
        print("连接失败：", exc)
        sys.exit(1)
    print(f"写入 {rows} 行 -> {args.out}")


if __name__ == "__main__":
    main()
