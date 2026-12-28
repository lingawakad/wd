#!/usr/bin/env python3
"""End-to-end smoke test on made-up data: ingest -> build -> report -> map -> export -> TUI import.

Run from the repo root:  python tests/smoke.py
Needs no network and none of your own data; everything happens in a temporary folder.
"""
import json
import random
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WD = [sys.executable, str(ROOT / "wd.py")]


def run(*args, cwd, expect=None):
    r = subprocess.run(WD + ["--db", "smoke.duckdb", *args], cwd=cwd,
                       capture_output=True, text=True, timeout=300)
    out = r.stdout + r.stderr
    print(f"$ wd.py {' '.join(args)}\n" + "\n".join("    " + line for line in out.strip().splitlines()[-8:]))
    if r.returncode != 0:
        sys.exit(f"FAILED (exit {r.returncode}): wd.py {' '.join(args)}")
    if expect and expect not in out:
        sys.exit(f"FAILED: expected {expect!r} in the output of wd.py {' '.join(args)}")
    return out


def wigle_csv(path: Path, start: datetime, n: int = 60) -> None:
    rnd = random.Random(42)
    lines = ["WigleWifi-1.4,appRelease=smoke,model=test,release=1,device=ci,display=ci,board=ci,brand=ci",
             "MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,CurrentLongitude,"
             "AltitudeMeters,AccuracyMeters,Type"]
    for i in range(n):
        t = start + timedelta(seconds=10 * i)
        lat, lon = 51.50 + i * 0.0002, -0.12 + i * 0.0001
        # Two access points sharing an SSID nearby, plus neighbouring-MAC siblings (map grouping)
        for mac, ssid, auth in [
            (f"A8:11:22:33:{i:02X}:50", f"Net{i % 7}", "[WPA2-PSK-CCMP][ESS]"),
            (f"A8:11:22:33:{i:02X}:51", "", "[WPA2-PSK-CCMP][ESS]"),
            (f"10:20:30:40:50:{i:02X}", "Cafe Guest", "[ESS]"),
            (f"00:00:5E:00:53:{i:02X}", "=HYPERLINK(\"x\")", "[WEP][ESS]"),
        ]:
            lines.append(f"{mac},{ssid},{auth},{t:%Y-%m-%d %H:%M:%S},{rnd.choice([1, 6, 11, 36])},"
                         f"{rnd.randint(-90, -40)},{lat + rnd.uniform(-1e-4, 1e-4):.6f},"
                         f"{lon + rnd.uniform(-1e-4, 1e-4):.6f},50,{rnd.choice([5, 10, 20])},WIFI")
        lines.append(f"C0:FF:EE:00:00:{i % 16:02X},Tag{i % 3},Misc [LE],{t:%Y-%m-%d %H:%M:%S},0,"
                     f"{rnd.randint(-95, -60)},{lat:.6f},{lon:.6f},50,10,BLE")
    path.write_text("\n".join(lines) + "\n")


def btclassic_csv(path: Path, start: datetime) -> None:
    rows = ["#wd-btclassic-1,node=CYD-SMOKE,fw=1.0", "ts_utc,mac,name,cod,rssi,scan,timed",
            ",AA:BB:CC:00:00:01,\"No \"\"clock\"\"\",0x240404,-70,1,0"]
    for i in range(5):
        t = start + timedelta(seconds=30 * i)
        rows.append(f"{t:%Y-%m-%dT%H:%M:%SZ},00:1E:AE:00:00:0{i},\"CAR, {i}\",0x240420,-6{i},{i + 2},1")
    path.write_text("\n".join(rows) + "\n")


def main() -> None:
    start = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        logs = d / "logs"
        logs.mkdir()
        wigle_csv(logs / "drive1.csv", start)
        btclassic_csv(logs / "btc_0001.csv", start)
        (logs / "notes.txt").write_text("not a log")

        run("ingest", str(logs), cwd=d, expect="networks built")
        run("ingest", str(logs), cwd=d, expect="already imported")
        run("report", cwd=d)
        run("report", "type=wifi", "sec=open", "rssi=-80..-40", cwd=d)
        run("report", "type=bt", "class~car", cwd=d)
        run("map", "type=wifi", "--group-ssid", "-o", "m.html", cwd=d, expect="bubbles")
        run("map", "not", "near=51.50,-0.12,50", "--heatmap", "-o", "m2.html", cwd=d)
        run("map", "ssid~cafe", "--coverage", "-o", "m3.html", cwd=d)
        run("map", "type=wifi", "--coverage", "--group-ssid", "not", "near=51.50,-0.12,50",
            "-o", "m4.html", cwd=d)
        run("export", "-o", "e.csv", cwd=d)
        run("export", "-o", "e.geojson", cwd=d)
        run("export", "-o", "e.parquet", cwd=d)
        run("save", "filter", "open", "sec=open", cwd=d)
        run("report", "@open", cwd=d)
        run("sql", "SELECT type, count(*) FROM networks GROUP BY ALL", cwd=d)
        run("fields", cwd=d)
        run("forget", "btc_0001", "-y", cwd=d, expect="Forgot 1")

        # Checks on the outputs
        csv = (d / "e.csv").read_text()
        if '"=HYPERLINK' in csv or ",=HYPERLINK" in csv:
            sys.exit("FAILED: a formula-looking SSID wasn't neutralised in the CSV export")
        gj = json.loads((d / "e.geojson").read_text())
        if not gj.get("features"):
            sys.exit("FAILED: GeoJSON export has no features")
        html = (d / "m.html").read_text()
        if "L.circle(" not in html:
            sys.exit("FAILED: --group-ssid drew no bubbles")
        cov = (d / "m3.html").read_text()
        if "L.polygon(" not in cov or "Heard over" not in cov:
            sys.exit("FAILED: --coverage drew no coverage areas")

    # The TUI module at least imports and finds its entry point (needs textual)
    sys.path.insert(0, str(ROOT))
    import wd_tui  # noqa: F401
    assert hasattr(wd_tui, "run"), "wd_tui.run missing"
    print("\nSmoke test passed.")


if __name__ == "__main__":
    main()
