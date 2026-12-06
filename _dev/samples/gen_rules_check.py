# -*- coding: utf-8 -*-
"""合成规则验证样本：六种流量各对应一条行为规则，验证分区不重不漏。"""
import struct, socket, os

OUT = r"C:\Users\wo\Desktop\项目\TrafficPro-H加强\_dev\samples\rules-check.pcap"
os.makedirs(os.path.dirname(OUT), exist_ok=True)
BASE = 1795900000

def ip_cksum(h):
    s = 0
    for i in range(0, len(h), 2):
        s += (h[i] << 8) + h[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def pkt(t, src, dst, sport, dport, payload, seq):
    eth = b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb' + struct.pack('!H', 0x0800)
    tot = 20 + 20 + len(payload)
    ip = struct.pack('!BBHHHBBH', 0x45, 0, tot, seq & 0xFFFF, 0x4000, 64, 6, 0)
    ip += socket.inet_aton(src) + socket.inet_aton(dst)
    ip = ip[:10] + struct.pack('!H', ip_cksum(ip)) + ip[12:]
    tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, 1, 0x50, 0x18, 65535, 0, 0)
    frame = eth + ip + tcp + payload
    sec = int(t); usec = int(round((t - sec) * 1e6))
    return struct.pack('<IIII', sec, usec, len(frame), len(frame)) + frame

def req(method, uri, body, host):
    head = f"{method} {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (compatible; rules-check/1.0)\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    return head.encode() + body

def resp(code, reason, body):
    head = f"HTTP/1.1 {code} {reason}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    return head.encode() + body

records = []
def flow(src, dst, sport, t0, n, gap_fn, method, uri, body_fn, code_fn, rbody_fn):
    t = t0
    for i in range(n):
        sp = sport + i
        body = body_fn(i)
        records.append((t, pkt(t, src, dst, sp, 80, req(method, uri, body, dst), 1000 + i * 2)))
        rt = t + 0.01
        code, reason = code_fn(i)
        records.append((rt, pkt(rt, dst, src, 80, sp, resp(code, reason, rbody_fn(i)), 5000 + i * 2)))
        t += gap_fn(i)

# A 扫描/爆破：250 次 /login，90% 401，0.05s 间隔 -> 高频盲试
flow('10.0.0.9', '10.0.0.1', 40001, BASE, 250, lambda i: 0.05, 'POST', '/login',
     lambda i: f'user=admin&pass=guess{i:04d}'.encode(),
     lambda i: (401, 'Unauthorized') if i % 10 else (200, 'OK'),
     lambda i: b'{"ok":false}' if i % 10 else b'{"ok":true}')
# D 撞库成功：220 次 /login 全 200 -> 高频单接口滥用
flow('10.0.0.19', '10.0.0.1', 40002, BASE + 500, 220, lambda i: 0.05, 'POST', '/login',
     lambda i: f'user=admin&pass=hit{i:04d}'.encode(),
     lambda i: (200, 'OK'), lambda i: b'{"ok":true}')
# B 大包外传：15 次 8KB /upload，30s 间隔 -> 持续大包外传
flow('10.0.0.8', '10.0.0.2', 40003, BASE + 1000, 15, lambda i: 30, 'POST', '/upload',
     lambda i: b'X' * 8192, lambda i: (200, 'OK'), lambda i: b'')
# C 抖动心跳：32 次间隔 [40,60,80,60] 循环，定长响应 -> 抖动心跳
flow('10.0.0.7', '10.0.0.3', 40004, BASE + 2000, 32, lambda i: [40, 60, 80, 60][i % 4], 'GET', '/api/beacon',
     lambda i: b'', lambda i: (200, 'OK'), lambda i: b'A' * 128)
# E 定长响应不规则节奏：25 次间隔 [10,25,40,55,70] 循环 -> 定长响应（节奏不规则回连）
flow('10.0.0.6', '10.0.0.4', 40005, BASE + 5000, 25, lambda i: [10, 25, 40, 55, 70][i % 5], 'GET', '/status',
     lambda i: b'', lambda i: (200, 'OK'), lambda i: b'B' * 64)
# F 干净心跳对照：20 次固定 60s -> 仅周期心跳
flow('10.0.0.5', '10.0.0.6', 40006, BASE + 8000, 20, lambda i: 60, 'GET', '/ping',
     lambda i: b'', lambda i: (200, 'OK'), lambda i: b'C' * 32)
# G 小包累计外传：600 次 2KB /sync，0.5s 间隔 -> 上行主导
flow('10.0.0.18', '10.0.0.2', 41001, BASE + 12000, 600, lambda i: 0.5, 'POST', '/sync',
     lambda i: b'Y' * 2048, lambda i: (200, 'OK'), lambda i: b'ok')
# H 载荷下载：100 次 60KB /payload，5s 间隔 -> 下行主导
flow('10.0.0.17', '10.0.0.9', 42001, BASE + 16000, 100, lambda i: 5, 'GET', '/payload',
     lambda i: b'', lambda i: (200, 'OK'), lambda i: b'Z' * 60000)

records.sort(key=lambda r: r[0])
with open(OUT, 'wb') as f:
    f.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 4194304, 1))
    for _, rec in records:
        f.write(rec)
print("written:", OUT, os.path.getsize(OUT), "bytes,", len(records), "packets")
