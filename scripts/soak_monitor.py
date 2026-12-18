#!/usr/bin/env python3
"""Zero-dependency real-machine soak-test collector & analyzer for `idis`.

Collects sanitized numeric telemetry from:
  1. Live local Admin API (`GET /api/admin/state` + periodic `POST /api/admin/diagnostics/analyze`)
  2. OS process metrics (`ps` RSS/CPU/threads, `lsof` or `/proc` open FD count, child `ffmpeg` count)
  3. Wall-clock sleep/wake gap detection (Mac lid-close / hibernation cycles)

Outputs strictly PII-free files into `--out <dir>`:
  - `soak.csv`          Numeric time-series (safe to share / plot)
  - `soak-events.jsonl` Sanitized anomaly, sleep/wake, restart & diagnostics milestones
  - `soak-report.md`    One-screen Pass/Warn/Fail Markdown summary (RSS slope, FD delta, RTT P95, drops)

Usage:
  python3 scripts/soak_monitor.py --url http://127.0.0.1:8787 --interval 10 --duration-mins 480
  python3 scripts/soak_monitor.py --analyze /tmp/idis-soak-20261206-150000/soak.csv
"""

import argparse
import csv
import hashlib
import hmac
import http.cookiejar
import json
import math
import os
import platform
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

CSV_FIELDS = [
    "ts_unix",
    "elapsed_secs",
    "sleep_gap_secs",
    "pid",
    "uptime_secs",
    "rss_mb",
    "cpu_pct",
    "threads",
    "open_fds",
    "ffmpeg_children",
    "ipad_sessions",
    "web_viewers",
    "virtual_displays",
    "max_rtt_ms",
    "min_fps",
    "total_frames_sent",
    "total_dropped_frames",
    "max_abr_tier",
    "p2p_fallback_viewers",
    "has_capture_error",
    "host_locked",
    "low_power",
    "api_ok",
]


def find_idis_pid(explicit_pid=None):
    if explicit_pid:
        return int(explicit_pid)
    try:
        out = subprocess.check_output(
            ["pgrep", "-x", "idis"], stderr=subprocess.DEVNULL, text=True
        )
        pids = [int(x) for x in out.split() if x.strip().isdigit()]
        return pids[0] if pids else 0
    except Exception:
        return 0


def sample_os_process(pid):
    """Return (rss_mb, cpu_pct, threads, open_fds, ffmpeg_children) without failing."""
    if not pid or pid <= 0:
        return 0.0, 0.0, 0, 0, 0
    rss_mb = 0.0
    cpu_pct = 0.0
    threads = 0
    open_fds = 0
    ffmpeg_children = 0

    sys_name = platform.system()
    try:
        if sys_name == "Darwin":
            # macOS `ps`: rss (KiB), %cpu, wq/thcount via `ps -M`
            out = subprocess.check_output(
                ["ps", "-o", "rss=,%cpu=", "-p", str(pid)],
                stderr=subprocess.DEVNULL,
                text=True,
            ).strip()
            parts = out.split()
            if len(parts) >= 2:
                rss_mb = round(float(parts[0]) / 1024.0, 2)
                cpu_pct = round(float(parts[1]), 1)
            th_out = subprocess.check_output(
                ["ps", "-M", "-p", str(pid)], stderr=subprocess.DEVNULL, text=True
            )
            threads = max(0, len([l for l in th_out.splitlines() if l.strip()]) - 1)
        else:
            out = subprocess.check_output(
                ["ps", "-o", "rss=,%cpu=,nlwp=", "-p", str(pid)],
                stderr=subprocess.DEVNULL,
                text=True,
            ).strip()
            parts = out.split()
            if len(parts) >= 3:
                rss_mb = round(float(parts[0]) / 1024.0, 2)
                cpu_pct = round(float(parts[1]), 1)
                threads = int(parts[2])
    except Exception:
        pass

    try:
        proc_fd = Path(f"/proc/{pid}/fd")
        if proc_fd.is_dir():
            open_fds = len(list(proc_fd.iterdir()))
        else:
            lsof_out = subprocess.check_output(
                ["lsof", "-nP", "-p", str(pid)],
                stderr=subprocess.DEVNULL,
                text=True,
            )
            open_fds = max(0, len(lsof_out.splitlines()) - 1)
    except Exception:
        pass

    try:
        ch = subprocess.check_output(
            ["pgrep", "-P", str(pid), "ffmpeg"],
            stderr=subprocess.DEVNULL,
            text=True,
        )
        ffmpeg_children = len([l for l in ch.splitlines() if l.strip()])
    except Exception:
        ffmpeg_children = 0

    return rss_mb, cpu_pct, threads, open_fds, ffmpeg_children


class AdminClient:
    def __init__(self, base_url, token=None, timeout=4.0):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar)
        )

    def _req(self, method, path, payload=None):
        url = f"{self.base_url}{path}"
        data = None
        headers = {"Origin": self.base_url}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with self.opener.open(req, timeout=self.timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def login_if_needed(self):
        if not self.token:
            return
        try:
            _, ch = self._req("POST", "/api/admin/login/challenge", {})
            nonce = ch["nonce"]
            salt = bytes.fromhex(ch["salt"])
            iterations = int(ch["iterations"])
            dk = hashlib.pbkdf2_hmac(
                "sha256", self.token.encode("utf-8"), salt, iterations, dklen=32
            )
            proof = hmac.new(dk, nonce.encode("utf-8"), hashlib.sha256).hexdigest()
            self._req("POST", "/api/admin/login", {"nonce": nonce, "proof": proof})
        except Exception:
            pass

    def get_state(self):
        try:
            _, data = self._req("GET", "/api/admin/state")
            return data
        except urllib.error.HTTPError as e:
            if e.code == 401 and self.token:
                self.login_if_needed()
                _, data = self._req("GET", "/api/admin/state")
                return data
            raise

    def run_diagnostics(self):
        _, data = self._req("POST", "/api/admin/diagnostics/analyze", {"symptom": "auto"})
        return data


def percentile(values, p):
    if not values:
        return 0.0
    xs = sorted(values)
    k = (len(xs) - 1) * (p / 100.0)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return float(xs[int(k)])
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def linear_slope_per_hour(xs_secs, ys):
    """Ordinary least squares slope in units/hour (e.g. RSS MB/hour)."""
    n = len(xs_secs)
    if n < 2:
        return 0.0
    t0 = xs_secs[0]
    xs = [(t - t0) / 3600.0 for t in xs_secs]
    span_h = xs[-1] - xs[0]
    if span_h < 1e-4:
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    den = sum((x - mx) ** 2 for x in xs)
    return (num / den) if den > 1e-9 else 0.0


def analyze_csv(csv_path, events_path=None):
    rows = []
    with open(csv_path, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            rows.append(row)

    if not rows:
        return "# idis 长时运行压测报告\n\n- **状态**：无有效采样数据。\n"

    def fcol(name):
        return [float(r[name]) for r in rows if r.get(name, "") != ""]

    def icol(name):
        return [int(float(r[name])) for r in rows if r.get(name, "") != ""]

    ts_list = fcol("ts_unix")
    duration_secs = max(0.0, ts_list[-1] - ts_list[0])
    duration_hrs = duration_secs / 3600.0

    # Filter samples where process was alive (rss > 0)
    alive_pairs = [
        (float(r["ts_unix"]), float(r["rss_mb"]), int(float(r["open_fds"])))
        for r in rows
        if float(r.get("rss_mb", 0)) > 0
    ]
    rss_vals = [p[1] for p in alive_pairs]
    fd_vals = [p[2] for p in alive_pairs if p[2] > 0]
    rss_slope = linear_slope_per_hour([p[0] for p in alive_pairs], rss_vals) if len(alive_pairs) >= 6 else 0.0
    fd_delta = (fd_vals[-1] - fd_vals[0]) if len(fd_vals) >= 2 else 0

    cpu_vals = [float(r["cpu_pct"]) for r in rows if float(r.get("rss_mb", 0)) > 0]
    rtt_vals = [float(r["max_rtt_ms"]) for r in rows if float(r.get("max_rtt_ms", 0)) > 0]
    fps_vals = [float(r["min_fps"]) for r in rows if float(r.get("min_fps", 0)) > 0]
    abr_vals = icol("max_abr_tier")
    sleep_gaps = [float(r["sleep_gap_secs"]) for r in rows if float(r.get("sleep_gap_secs", 0)) > 0]
    cap_errs = sum(1 for r in rows if int(float(r.get("has_capture_error", 0))) > 0)
    api_fails = sum(1 for r in rows if int(float(r.get("api_ok", 1))) == 0)

    # Detect unexpected PID changes / uptime drops
    restarts = 0
    prev_pid = None
    prev_up = None
    for r in rows:
        pid = int(float(r.get("pid", 0)))
        up = int(float(r.get("uptime_secs", 0)))
        if prev_pid and pid and pid != prev_pid:
            restarts += 1
        elif prev_up is not None and up > 0 and up + 5 < prev_up:
            restarts += 1
        if pid:
            prev_pid = pid
        if up > 0:
            prev_up = up

    sent_delta = max(0, int(float(rows[-1]["total_frames_sent"])) - int(float(rows[0]["total_frames_sent"])))
    drop_delta = max(0, int(float(rows[-1]["total_dropped_frames"])) - int(float(rows[0]["total_dropped_frames"])))
    drop_pct = (drop_delta * 100.0 / (sent_delta + drop_delta)) if (sent_delta + drop_delta) > 0 else 0.0

    crash_records = 0
    if events_path and Path(events_path).exists():
        for line in Path(events_path).read_text(encoding="utf-8").splitlines():
            try:
                ev = json.loads(line)
                if ev.get("kind") == "diagnostics" and ev.get("has_crash_record"):
                    crash_records += 1
            except Exception:
                pass

    # Verdict logic
    failures = []
    warnings = []
    if restarts > 0 or crash_records > 0:
        failures.append(f"检测到进程重启 {restarts} 次 / 崩溃记录 {crash_records} 次")
    if duration_hrs >= 1.0 and rss_slope > 15.0:
        failures.append(f"疑似内存泄漏：RSS 增长斜率 {rss_slope:.2f} MB/h（阈值 <= 15 MB/h）")
    elif duration_hrs >= 0.5 and rss_slope > 5.0:
        warnings.append(f"RSS 存在轻微上升趋势：{rss_slope:.2f} MB/h（建议拉长至 4h+ 复核）")
    if fd_delta > 64:
        failures.append(f"疑似文件句柄泄漏：FD 净增长 +{fd_delta}（阈值 <= 64）")
    elif fd_delta > 20:
        warnings.append(f"FD 净增长 +{fd_delta}（建议检查关闭连接后是否回落）")
    if cap_errs > 0:
        warnings.append(f"采样期间出现采集报错 {cap_errs} 次")
    if api_fails > 2:
        warnings.append(f"管理接口无响应 {api_fails} 次（排查主线程卡顿或休眠唤醒）")
    if drop_pct >= 5.0:
        warnings.append(f"丢帧率偏高：{drop_pct:.2f}%（发送 {sent_delta} / 丢弃 {drop_delta}）")

    verdict = "FAIL（发现稳定性缺陷）" if failures else ("WARN（有波动需关注）" if warnings else "PASS（长时运行稳定）")

    lines = [
        "# idis 真机长时运行压测报告（脱敏）",
        "",
        f"- **结论**：`{verdict}`",
        f"- **压测时长**：{duration_hrs:.2f} 小时（{len(rows)} 个样本）",
        f"- **休眠唤醒次数**：{len(sleep_gaps)} 次（最长休眠间隙 {max(sleep_gaps) if sleep_gaps else 0:.0f}s）",
        f"- **进程重启 / 崩溃记录**：{restarts} / {crash_records}",
        "",
        "## 核心指标汇总",
        "| 指标 | 起始 | 峰值 / P95 | 结束 / 斜率 |",
        "|---|---|---|---|",
        f"| 内存 RSS | {rss_vals[0] if rss_vals else 0:.1f} MB | 峰值 {max(rss_vals) if rss_vals else 0:.1f} MB | 结束 {rss_vals[-1] if rss_vals else 0:.1f} MB（斜率 {rss_slope:+.2f} MB/h） |",
        f"| 打开句柄 FD | {fd_vals[0] if fd_vals else 0} | 峰值 {max(fd_vals) if fd_vals else 0} | 结束 {fd_vals[-1] if fd_vals else 0}（净变 {fd_delta:+d}） |",
        f"| CPU 占用 | 平均 {(sum(cpu_vals)/len(cpu_vals)) if cpu_vals else 0:.1f}% | P95 {percentile(cpu_vals, 95):.1f}% | 峰值 {max(cpu_vals) if cpu_vals else 0:.1f}% |",
        f"| 传输 RTT | P50 {percentile(rtt_vals, 50):.0f} ms | P95 {percentile(rtt_vals, 95):.0f} ms | 最大 {max(rtt_vals) if rtt_vals else 0:.0f} ms |",
        f"| 视频流统计 | 发送增量 {sent_delta} 帧 | 丢帧 {drop_delta}（{drop_pct:.2f}%） | 最低实测 FPS {min(fps_vals) if fps_vals else 0:.1f} / 最高 ABR T{max(abr_vals) if abr_vals else 0} |",
        f"| 异常计数 | 采集报错 {cap_errs} 次 | 接口超时 {api_fails} 次 | 最大并发 FFmpeg {max(icol('ffmpeg_children') or [0])} |",
    ]
    if failures or warnings:
        lines.append("")
        lines.append("## 检出问题与建议")
        for item in failures:
            lines.append(f"- **[FAIL]** {item}")
        for item in warnings:
            lines.append(f"- **[WARN]** {item}")
    return "\n".join(lines) + "\n"


def run_collector(args):
    out_dir = Path(args.out or f"/tmp/idis-soak-{time.strftime('%Y%m%d-%H%M%S')}")
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / "soak.csv"
    events_path = out_dir / "soak-events.jsonl"
    report_path = out_dir / "soak-report.md"

    token = args.token or os.environ.get("IDIS_ADMIN_TOKEN")
    client = AdminClient(args.url, token=token)
    client.login_if_needed()

    stop_flag = {"stop": False}

    def handle_sig(_signum, _frame):
        stop_flag["stop"] = True

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    start_ts = time.time()
    end_ts = start_ts + args.duration_mins * 60.0 if args.duration_mins > 0 else float("inf")
    last_ts = start_ts
    last_diag_ts = 0.0
    prev_pid = 0

    def log_event(obj):
        obj["ts_unix"] = int(time.time())
        with open(events_path, "a", encoding="utf-8") as ef:
            ef.write(json.dumps(obj, ensure_ascii=False) + "\n")

    print(f"[soak] Output dir : {out_dir}")
    print(f"[soak] Target URL : {args.url} (interval={args.interval}s, duration={args.duration_mins}m)")
    print("[soak] Press Ctrl+C anytime to stop and generate soak-report.md")

    with open(csv_path, "w", encoding="utf-8", newline="") as cf:
        writer = csv.DictWriter(cf, fieldnames=CSV_FIELDS)
        writer.writeheader()

        while not stop_flag["stop"] and time.time() < end_ts:
            now = time.time()
            dt = now - last_ts
            sleep_gap = round(dt, 1) if dt > args.interval * 2.5 else 0.0
            last_ts = now

            if sleep_gap > 0:
                log_event({"kind": "sleep_wake_gap", "gap_secs": sleep_gap})

            pid = find_idis_pid(args.pid)
            if prev_pid and pid and pid != prev_pid:
                log_event({"kind": "pid_changed", "prev_pid": prev_pid, "new_pid": pid})
            if pid:
                prev_pid = pid

            rss_mb, cpu_pct, threads, open_fds, ffmpeg_ch = sample_os_process(pid)

            row = {k: 0 for k in CSV_FIELDS}
            row["ts_unix"] = int(now)
            row["elapsed_secs"] = round(now - start_ts, 1)
            row["sleep_gap_secs"] = sleep_gap
            row["pid"] = pid
            row["rss_mb"] = rss_mb
            row["cpu_pct"] = cpu_pct
            row["threads"] = threads
            row["open_fds"] = open_fds
            row["ffmpeg_children"] = ffmpeg_ch

            try:
                st = client.get_state()
                row["api_ok"] = 1
                host = st.get("host") or {}
                settings = st.get("settings") or {}
                sessions = [s for s in (st.get("sessions") or []) if s.get("authorized")]
                viewers = st.get("web_viewers") or []
                vds = st.get("virtual_displays") or []

                row["uptime_secs"] = int(host.get("uptime_secs") or 0)
                row["ipad_sessions"] = len(sessions)
                row["web_viewers"] = len(viewers)
                row["virtual_displays"] = len(vds)
                row["has_capture_error"] = 1 if host.get("last_capture_error") else 0
                row["host_locked"] = 1 if host.get("host_locked") else 0
                row["low_power"] = 1 if settings.get("low_power") else 0

                rtts = [s["abr"]["rtt_ms"] for s in sessions if s.get("abr") and s["abr"].get("rtt_ms") is not None]
                fpss = [float(s.get("actual_fps") or 0) for s in sessions if float(s.get("actual_fps") or 0) > 0]
                abrs = [int(s["abr"].get("tier") or 0) for s in sessions if s.get("abr")]
                row["max_rtt_ms"] = max(rtts) if rtts else 0
                row["min_fps"] = round(min(fpss), 1) if fpss else 0.0
                row["total_frames_sent"] = sum(int(s.get("frames_sent") or 0) for s in sessions)
                row["total_dropped_frames"] = sum(int(s.get("dropped_frames") or 0) for s in sessions)
                row["max_abr_tier"] = max(abrs) if abrs else 0
                row["p2p_fallback_viewers"] = int((st.get("web_p2p") or {}).get("fallback_viewers") or 0)

                if row["has_capture_error"]:
                    log_event({"kind": "capture_error_seen", "elapsed_secs": row["elapsed_secs"]})
            except Exception:
                row["api_ok"] = 0
                log_event({"kind": "api_unreachable", "elapsed_secs": row["elapsed_secs"]})

            # Periodic diagnostics checkpoint (start + every --diag-every mins)
            if row["api_ok"] and (last_diag_ts == 0.0 or (now - last_diag_ts) >= args.diag_every * 60.0):
                try:
                    diag = client.run_diagnostics()
                    last_diag_ts = now
                    log_event({
                        "kind": "diagnostics",
                        "overall_status": diag.get("overall_status"),
                        "has_crash_record": bool(diag.get("has_crash_record")),
                        "root_cause_ids": diag.get("root_cause_ids") or [],
                        "tuning_categories": [
                            r.get("category") for r in (diag.get("recommended_tuning") or [])
                        ],
                    })
                except Exception:
                    pass

            writer.writerow(row)
            cf.flush()

            # Sleep in 0.5s increments so Ctrl+C stops immediately
            deadline = time.time() + args.interval
            while not stop_flag["stop"] and time.time() < deadline:
                time.sleep(min(0.5, max(0.05, deadline - time.time())))

    report = analyze_csv(csv_path, events_path)
    report_path.write_text(report, encoding="utf-8")
    print("\n" + report)
    print(f"[soak] Saved report: {report_path}")


def main():
    parser = argparse.ArgumentParser(description="idis real-machine soak-test collector & analyzer")
    parser.add_argument("--url", default="http://127.0.0.1:8787", help="Local idis Admin URL")
    parser.add_argument("--token", default=None, help="Admin password if required (or env IDIS_ADMIN_TOKEN)")
    parser.add_argument("--pid", type=int, default=None, help="Explicit idis PID (auto-detected via pgrep if omitted)")
    parser.add_argument("--interval", type=float, default=10.0, help="Sample interval in seconds (default 10)")
    parser.add_argument("--duration-mins", type=float, default=480.0, help="Total duration in minutes (0 = until Ctrl+C)")
    parser.add_argument("--diag-every", type=float, default=30.0, help="Run self-check checkpoint every N minutes")
    parser.add_argument("--out", default=None, help="Output directory (default /tmp/idis-soak-<timestamp>)")
    parser.add_argument("--analyze", default=None, help="Offline mode: analyze an existing soak.csv and print Markdown report")
    args = parser.parse_args()

    if args.analyze:
        p = Path(args.analyze)
        ev = p.parent / "soak-events.jsonl"
        print(analyze_csv(p, ev if ev.exists() else None))
        return

    run_collector(args)


if __name__ == "__main__":
    main()
