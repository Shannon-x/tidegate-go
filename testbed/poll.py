#!/usr/bin/env python3
"""每秒读取一次 tidegate 的 /status，写成 CSV。用法：poll.py <admin地址> <输出文件> <秒数>"""
import json, sys, time, urllib.request

admin, out, duration = sys.argv[1], sys.argv[2], float(sys.argv[3])
start = time.time()
with open(out, "w") as f:
    f.write("t,pressure,controller_pressure,verdict,cause,blocked,rtt_ms,baseline_ms,infl_ms,loss,"
            "resi_mbps,dc_mbps,flows,evicted,bulk_frac,general_frac,ceiling_mbps\n")
    while time.time() - start < duration:
        t = time.time() - start
        try:
            with urllib.request.urlopen(f"http://{admin}/status", timeout=1) as r:
                s = json.load(r)["status"]
            frac = {c["name"]: c["resi_fraction"] for c in s.get("classes") or []}
            p = s["probe"]
            f.write(f"{t:.0f},{s['pressure']:.2f},{s['controller_pressure']:.2f},{s['verdict']},"
                    f"{s.get('cause','')},{s.get('blocked','')},{p['rtt_ms']:.1f},{p['baseline_ms']:.1f},"
                    f"{p['infl_ms']:.1f},{p['loss']:.3f},{s['resi_mbps']:.2f},{s['dc_mbps']:.2f},"
                    f"{s['active_flows']},{s['counters']['evicted']},{frac.get('bulk',0):.2f},"
                    f"{frac.get('general',0):.2f},{s['controller']['ceiling_mbps']:.1f}\n")
            f.flush()
        except Exception as e:  # tidegate 还没起来或正在退出
            pass
        time.sleep(max(0, 1 - ((time.time() - start) % 1)))
