#!/usr/bin/env python3
"""End-to-end smoke test on made-up data: ingest -> build -> report -> map -> export -> TUI import.

Run from the repo root:  python tests/smoke.py
Needs no network and none of your own data; everything happens in a temporary folder.
"""
import json
import re
import random
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WD = [sys.executable, str(ROOT / "wd.py")]


def run(*args, cwd, expect=None):
    r = subprocess.run(WD + ["--db", "smoke.duckdb", *args], cwd=cwd, capture_output=True,
                       encoding="utf-8", errors="replace", timeout=300)
    out = r.stdout + r.stderr
    print(f"$ wd.py {' '.join(args)}\n" + "\n".join("    " + line for line in out.strip().splitlines()[-8:]))
    if r.returncode != 0:
        sys.exit(f"FAILED (exit {r.returncode}): wd.py {' '.join(args)}")
    if expect and expect not in out:
        sys.exit(f"FAILED: expected {expect!r} in the output of wd.py {' '.join(args)}")
    return out


def run_fails(*args, cwd, expect):
    """A command that should refuse, saying `expect`."""
    r = subprocess.run(WD + ["--db", "smoke.duckdb", *args], cwd=cwd, capture_output=True,
                       encoding="utf-8", errors="replace", timeout=300)
    out = r.stdout + r.stderr
    print(f"$ wd.py {' '.join(args)}   (should fail)\n    " + (out.strip().splitlines() or [""])[-1])
    if r.returncode == 0 or expect not in out:
        sys.exit(f"FAILED: expected wd.py {' '.join(args)} to refuse with {expect!r}")


def clustering_matches_brute_force() -> None:
    """The grid-indexed clustering must give exactly what the obvious quadratic version gives."""
    sys.path.insert(0, str(ROOT))
    import math
    import wd
    rnd = random.Random(9)
    for _ in range(150):
        sc = rnd.choice([0.0005, 0.004, 0.03])
        pts = [(38 + rnd.gauss(0, sc), -78 + rnd.gauss(0, sc)) for _ in range(rnd.randint(1, 120))]
        m = rnd.choice([30, 150, 400])
        want: list[list] = []
        for p in pts:
            for c in want:
                if wd.metres(c[0][0], c[0][1], p[0], p[1]) <= m:
                    c.append(p)
                    break
            else:
                want.append([p])
        if wd.leader_clusters(pts, lambda x: x, m) != want:
            sys.exit("FAILED: leader_clusters differs from the brute-force version")
        xy = [(rnd.uniform(0, 3000), rnd.uniform(0, 3000)) for _ in range(rnd.randint(1, 120))]
        parent = list(range(len(xy)))

        def find(i):
            while parent[i] != i:
                i = parent[i]
            return i
        for i in range(len(xy)):
            for j in range(i + 1, len(xy)):
                if math.dist(xy[i], xy[j]) <= 300:
                    parent[find(j)] = find(i)
        brute = sorted(sorted(xy[i] for i in range(len(xy)) if find(i) == r) for r in {find(i) for i in range(len(xy))})
        if sorted(sorted(g) for g in wd.coverage_places(xy, 300)) != brute:
            sys.exit("FAILED: coverage_places differs from the brute-force version")
    print("clustering matches the brute-force versions")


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
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def btclassic_csv(path: Path, start: datetime) -> None:
    rows = ["#wd-btclassic-1,node=CYD-SMOKE,fw=1.0", "ts_utc,mac,name,cod,rssi,scan,timed",
            ",AA:BB:CC:00:00:01,\"No \"\"clock\"\"\",0x240404,-70,1,0"]
    for i in range(5):
        t = start + timedelta(seconds=30 * i)
        rows.append(f"{t:%Y-%m-%dT%H:%M:%SZ},00:1E:AE:00:00:0{i},\"CAR, {i}\",0x240420,-6{i},{i + 2},1")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


def drives_csvs(folder: Path) -> None:
    """Three drives on three days, 2+ km apart, with planted findings for `check`."""
    head = ["WigleWifi-1.4,appRelease=smoke,model=test,release=1,device=ci,display=ci,board=ci,brand=ci",
            "MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,CurrentLongitude,"
            "AltitudeMeters,AccuracyMeters,Type"]
    places = [(51.50, -0.12), (51.52, -0.10), (51.48, -0.15)]
    for day, (la, lo) in enumerate(places):
        t = datetime(2026, 7, 1 + day, 18, 0)
        rows = list(head)

        def add(mac, ssid, auth, ch, rssi, dla=0.0, dlo=0.0, typ="WIFI", k=0):
            ts = t + timedelta(minutes=k)
            rows.append(f"{mac},{ssid},{auth},{ts:%Y-%m-%d %H:%M:%S},{ch},{rssi},"
                        f"{la + dla:.6f},{lo + dlo:.6f},20,5,{typ}")
        for k in range(3):                                   # follow the car everywhere
            add("C0:FF:EE:11:22:33", "Tile", "Misc [LE]", 0, -55, k * 1e-4, 0, "BLE", k)
            add("AA:BB:CC:00:11:22", "My Pixel", "Misc [LE]", 0, -40, k * 1e-4, 0, "BLE", k)
        if day == 0:                                         # evil-twin pair at the first place
            add("10:00:00:00:00:01", "Cafe", "[WPA2-PSK-CCMP][ESS]", 6, -50, 0.0002, 0)
            add("20:00:00:00:00:02", "Cafe", "[ESS]", 6, -52, 0.0003, 0)
            add("30:00:00:00:00:03", "OldName", "[WPA2-PSK-CCMP][ESS]", 1, -60, 0.0005, 0)
            add("40:00:00:00:00:04", "Shop", "[WPA2-PSK-CCMP][ESS]", 11, -65, 0.0006, 0)
        if day == 1:                                         # the same APs, changed (seen 2 km away)
            add("30:00:00:00:00:03", "NewName", "[WPA2-PSK-CCMP][ESS]", 1, -60)
            add("40:00:00:00:00:04", "Shop", "[ESS]", 11, -65)
        if day == 2:
            add("50:00:00:00:00:05", "BrandNew", "[WPA3-SAE-CCMP][ESS]", 36, -45)
        for i in range(12):                                  # background, mostly on channel 6 / 36
            add(f"60:00:00:00:{day:02X}:{i:02X}", f"Home{day}{i}", "[WPA2-PSK-CCMP][ESS]",
                [6, 6, 6, 1, 11, 36, 36, 44, 149, 6, 11, 6][i], -60 - i, i * 1e-4, 0)
        (folder / f"drive{day + 1}.csv").write_text("\n".join(rows) + "\n", encoding="utf-8")


def checks(tmp: Path) -> None:
    d = tmp / "checks"
    d.mkdir()
    drives_csvs(d)
    run("save", "mine", "my-phone", "mac=AA:BB:CC:00:11:22", cwd=d)
    run("save", "watch", "the-tag", "mac=C0:FF:EE:11:22:33", cwd=d)
    out = run("ingest", str(d), cwd=d, expect="Watchlist hit: the-tag")
    assert "Possible followers: 1" in out, "expected exactly one follower (the Tile; the phone is mine)"
    out = run("check", cwd=d)
    for want in ["Tile", "BrandNew", "Cafe", "OldName | NewName", "password / open", "the-tag"]:
        if want not in out:
            sys.exit(f"FAILED: check output lacks {want!r}")
    if "My Pixel" in out.split("Possible followers")[1].split("==")[1]:
        sys.exit("FAILED: a device saved as mine was listed as a follower")
    run("report", "follower", cwd=d, expect="Filtered to 1 devices")
    run("report", "twin", cwd=d, expect="Filtered to 2 devices")
    run("report", "changed", cwd=d, expect="Filtered to 2 devices")
    run("report", "new", "type=wifi", cwd=d, expect="Filtered to 13 devices")
    run("report", "mine", cwd=d, expect="Filtered to 1 devices")
    run("report", "drives=3..", "spread=1..", cwd=d, expect="Filtered to 2 devices")
    run("check", "followers", "type=ble", cwd=d, expect="Possible followers")
    out = run("channels", cwd=d)
    if "Quietest of 1 / 6 / 11" not in out or "channel 6" in out.split("Quietest of")[1].split("\n")[0]:
        sys.exit("FAILED: channels should not pick the crowded channel 6")
    run("sql", cwd=d, expect="@wpa3-by-vendor")
    run("sql", "@followers", cwd=d, expect="Tile")
    run("save", "query", "cafes", "SELECT ssid, security FROM networks WHERE ssid = 'Cafe'", cwd=d)
    run("sql", "@cafes", cwd=d, expect="Cafe")
    # a saved query used inside another, with an @ in a string and a comment left alone
    run("save", "query", "cafe-macs", "-- see @cafes\nSELECT mac, type, ssid FROM networks WHERE ssid = 'Cafe'", cwd=d)
    run("sql", "SELECT count(*) AS n, '@cafes' AS lit FROM @cafe-macs", cwd=d, expect="@cafes")
    run("sql", "SELECT * FROM @cafe-macs", "--map", "cafes.html", cwd=d, expect="Wrote")
    run("sql", "SELECT mac, type, 'cafe ' || security AS kind FROM networks WHERE ssid = 'Cafe'",
        "--map", "kinds.html", cwd=d, expect="Layers: one per category")
    run("map", "type=wifi", "--where", "mac NOT IN (SELECT mac FROM @cafe-macs)", "-o", "nc.html", cwd=d, expect="Wrote")
    run("map", "@cafe-macs", "-o", "qw.html", cwd=d, expect="Wrote")              # a query as a filter word
    run(cwd=d, expect="Followers")                                                 # bare wd.py: commands + status
    run("--version", cwd=d, expect="wd.py ")
    run("report", "ssid=Cafe", "-m", cwd=d, expect="Wrote map-ssid-Cafe.html")       # -m with no file: named for you
    run("sql", "@cafe-macs", "-m", cwd=d, expect="Wrote map-cafe-macs.html")
    run("map", "follower", "-cp", cwd=d, expect="Wrote map-follower.html")           # bundled short flags
    run("map", "-l", "type", "-o", "lt.html", cwd=d, expect="security filter")       # layers by type + filter
    if '"filter":{"title":"Security filter"' not in (d / "lt.html").read_text(encoding="utf-8"):
        sys.exit("FAILED: a map not layered by security should carry the security filter")
    run("map", "-o", "ls.html", cwd=d, expect="Layers: by security.")              # the default for Wi-Fi
    page = (d / "map-follower.html").read_text(encoding="utf-8")
    if "Heard over" not in page or "Strongest signal" not in page:
        sys.exit("FAILED: -cp should mean --coverage --coords")
    run_fails("report", "vendr=x", cwd=d, expect="did you mean vendor")             # friendly errors
    run_fails("report", "ssid=Caf", cwd=d, expect="ssid~Caf")
    run_fails("report", "type=wif", cwd=d, expect="did you mean wifi")
    run("report", "C0:FF:EE:11:22:33", cwd=d, expect="Filtered to 1 devices")    # a bare MAC
    run("sql", "SELECT", "count(*)", "FROM", "networks", cwd=d, expect="count")    # unquoted words
    run("save", "import", "-n", cwd=d, expect="Would import")                       # the queries/ collection
    run("save", "import", cwd=d, expect="Imported")                                 # every one must check out
    run("save", "import", cwd=d, expect="0 new, 0 updated")
    run("sql", "@car-devices-list", cwd=d, expect="== result ==")
    run("sql", "@surveillance-summary", cwd=d, expect="== result ==")
    run("save", "query", "loop-a", "SELECT * FROM @cafe-macs", cwd=d)
    run_fails("save", "query", "cafe-macs", "SELECT * FROM @loop-a", cwd=d, expect="refers back to itself")
    run("sql", "SELECT mac, type, '<b>x</b>' AS kind FROM networks WHERE ssid = 'Cafe'",
        "--map", "esc.html", cwd=d, expect="Wrote")
    if "&lt;b&gt;x&lt;/b&gt;" not in (d / "esc.html").read_text(encoding="utf-8"):
        sys.exit("FAILED: map layer names should be HTML-escaped")
    run("report", "not", "@cafe-macs", cwd=d, expect="Overview")
    run("map", "follower", "--coverage", "-o", "f.html", cwd=d, expect="1 devices")
    run("map", "follower", "--coords", "-o", "fc.html", cwd=d, expect="1 devices")
    page = (d / "fc.html").read_text(encoding="utf-8")
    if "Strongest signal" not in page or "openstreetmap.org/query" not in page:
        sys.exit("FAILED: --coords should add the strongest-signal spot and OSM links")


def btclassic_v2_csv(path: Path, start: datetime) -> None:
    """Format 2: own GPS on some rows, two rows from before the clock was set."""
    clock = int(start.timestamp())
    rows = ["#wd-btclassic-2,node=CYD-SMOKE2,fw=2.0", "ts_utc,mac,name,cod,rssi,scan,timed,ms,lat,lon,acc_m",
            ',AA:BB:CC:00:10:01,"Early, no fix",0x240404,-70,1,0,15000,,,',
            ',AA:BB:CC:00:10:02,"Room #2 ""spk""",0x240414,-61,2,0,40000,,,',
            f"#clock,ms=60000,epoch={clock},src=gps"]
    for i in range(3):
        t = start + timedelta(seconds=10 * (i + 1))
        rows.append(f"{t:%Y-%m-%dT%H:%M:%SZ},00:1E:AE:00:10:0{i},\"CAR {i}\",0x240420,-6{i},{i + 3},1,"
                    f"{60000 + 10000 * (i + 1)},{51.5 + i * 0.001:.6f},-0.120000,6")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


WIGLE_HEAD = ("WigleWifi-1.4,appRelease=smoke,model=t,release=1,device=t,display=t,board=t,brand=t\n"
              "MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,CurrentLongitude,AltitudeMeters,"
              "AccuracyMeters,Type\n")


def loop_csvs(folder: Path) -> None:
    """Ten drives round the same loop; on the last three, 20 networks are gone, 10 are new, 10 went
    open and 5 were renamed."""
    import math
    rnd = random.Random(4)
    loop = [(38.10 + 0.012 * math.sin(2 * math.pi * i / 300), -78.20 + 0.016 * math.cos(2 * math.pi * i / 300))
            for i in range(300)]
    aps = [{"mac": f"02:AA:00:{i:02X}:00:01", "ssid": f"Home{i}", "at": loop[(i * 2) % 300]} for i in range(150)]
    new = [{"mac": f"02:BB:00:{i:02X}:00:01", "ssid": f"NewNet{i}", "at": loop[(i * 29) % 300]} for i in range(10)]
    for d in range(10):
        late, t0, lines = d >= 7, datetime(2026, 12, 1 + 2 * d, 8, 0), []
        pool = [(i, a) for i, a in enumerate(aps) if not (late and i < 20)] + \
               ([(1000 + j, a) for j, a in enumerate(new)] if late else [])
        for k, (la, lo) in enumerate(loop):
            ts = t0 + timedelta(seconds=4 * k)
            for i, a in pool:
                if abs(a["at"][0] - la) < 0.0012 and abs(a["at"][1] - lo) < 0.0015 and rnd.random() < 0.6:
                    ssid = a["ssid"] + ("-new" if late and 30 <= i < 35 else "")
                    auth = "[ESS]" if late and 20 <= i < 30 else "[WPA2-PSK-CCMP][ESS]"
                    lines.append(f"{a['mac']},{ssid},{auth},{ts:%Y-%m-%d %H:%M:%S},6,-60,{la:.6f},{lo:.6f},50,5,WIFI")
        (folder / f"loop{d:02d}.csv").write_text(WIGLE_HEAD + "\n".join(lines) + "\n", encoding="utf-8")


def line_csvs(folder: Path) -> None:
    """Four drives along the same straight 6 km road, with three Bluetooth devices: one heard the
    whole way (riding along), one only at the start of three drives and at the end of the fourth
    (parked where drives start or end), one heard briefly mid-drive in a different place each time
    (crossing your path)."""
    road = [(38.30, -78.30 + 0.07 * k / 400) for k in range(401)]       # ~6 km east
    for d in range(4):
        t0, lines = datetime(2026, 11, 2 + d, 9, 0), []
        for k, (la, lo) in enumerate(road):
            ts = f"{t0 + timedelta(seconds=3 * k):%Y-%m-%d %H:%M:%S}"
            if k % 5 == 0:
                lines.append(f"02:CC:00:{k >> 8:02X}:{k & 255:02X}:01,Road{k},[WPA2-PSK-CCMP][ESS],{ts},6,-70,"
                             f"{la:.6f},{lo:.6f},50,5,WIFI")
            lines.append(f"AA:00:00:00:00:01,RideAlong,Misc [LE],{ts},0,-50,{la:.6f},{lo:.6f},50,5,BLE")
            if (d < 3 and k < 20) or (d == 3 and k > 380):
                lines.append(f"AA:00:00:00:00:02,Parked,Misc [LE],{ts},0,-80,{la:.6f},{lo:.6f},50,5,BLE")
            if 100 + 80 * d <= k < 110 + 80 * d:
                lines.append(f"AA:00:00:00:00:03,Crosser,Misc [LE],{ts},0,-75,{la:.6f},{lo:.6f},50,5,BLE")
        (folder / f"line{d}.csv").write_text(WIGLE_HEAD + "\n".join(lines) + "\n", encoding="utf-8")


def new_in_0_2(tmp: Path) -> None:
    """changes, drive, followers by pattern, known cameras, WiGLE export, query tests, --wait."""
    d = tmp / "loop"
    d.mkdir()
    loop_csvs(d)
    run("ingest", str(d), cwd=d, expect="networks built")
    run("changes", "--days", "5", cwd=d, expect="10 appeared, 20 gone, 10 changed security, 5 renamed")
    run_fails("changes", cwd=d, expect="Nothing earlier than")             # 30 days back covers all of it
    run("drive", "list", cwd=d, expect="10  2026-12-19")
    run("drive", "8", cwd=d, expect="New       10 first heard")
    run("drive", "-m", cwd=d, expect="Wrote map-drive-2026-12-19.html")

    e = tmp / "line"
    e.mkdir()
    line_csvs(e)
    run("ingest", str(e), cwd=e)
    out = run("check", "followers", cwd=e)
    for mac, kind in (("AA:00:00:00:00:01", "with you the whole drive"), ("AA:00:00:00:00:02", "where you start or end"),
                      ("AA:00:00:00:00:03", "keeps crossing your path")):
        line = next((x for x in out.splitlines() if mac in x and "save mine" not in x), "")
        if kind not in line:
            sys.exit(f"FAILED: {mac} should be '{kind}', got: {line.strip()!r}")
    if "wd.py save mine ridealong-0001 mac=AA:00:00:00:00:01" not in out:
        sys.exit("FAILED: the device riding along should get a ready-made `save mine` line")
    run("drive", "1", cwd=e, expect="Distance  6.1 km")

    # known cameras: one right by the parked device's start, one far away
    (e / "alpr.json").write_text(json.dumps({"elements": [
        {"type": "node", "id": 11, "lat": 38.3001, "lon": -78.2995, "tags": {"man_made": "surveillance",
         "surveillance:type": "ALPR", "manufacturer": "Flock Safety"}},
        {"type": "node", "id": 12, "lat": 39.0, "lon": -77.0, "tags": {"surveillance:type": "ALPR"}}]}), encoding="utf-8")
    run_fails("report", "unmapped", cwd=e, expect="needs the known cameras loaded first")
    run("cameras", "query", cwd=e, expect="surveillance:type")
    run("cameras", "import", "alpr.json", cwd=e, expect="Loaded 2 known cameras.")
    run("report", "mapped", cwd=e, expect="Filtered to")
    run("report", "camera=..500", cwd=e, expect="Filtered to")
    run("map", "mapped", "-o", "cams.html", cwd=e, expect="Wrote cams.html")
    if "Nearest known camera" not in (e / "cams.html").read_text(encoding="utf-8"):
        sys.exit("FAILED: map popups should name the nearest known camera")
    run("map", "-l", "camera", "-o", "camlayers.html", cwd=e, expect="by distance to the nearest known camera")
    page = (e / "camlayers.html").read_text(encoding="utf-8")
    if "no known camera within 400 m" not in page or "none within 1 km" not in page:
        sys.exit("FAILED: camera layers, and popups saying when no known camera is near")

    # WiGLE export: home left out, files marked, re-runs only take new ones
    run("save", "place", "home", "38.30,-78.30", cwd=e)
    out = run("wigle", "-o", "up.csv", cwd=e, expect="Leaving out everything within 300 m of home")
    rows = (e / "up.csv").read_text(encoding="utf-8").splitlines()
    if not rows[0].startswith("WigleWifi-1.4") or rows[1].split(",")[0] != "MAC" or len(rows) < 100:
        sys.exit("FAILED: the WiGLE export should have the two header lines and the sightings")
    if any(",38.300000,-78.300000," in r for r in rows):
        sys.exit("FAILED: the export should leave out the spot at home")
    run("wigle", "-n", cwd=e, expect="Nothing new since the last export")
    run("ingest", "up.csv", "--no-build", cwd=e, expect="WigleWifi-1.4, wd.py")   # it reads back as WiGLE

    # sightings with no location: five 0,0 fixes of a device heard nowhere else
    (e / "nofix.csv").write_text(WIGLE_HEAD + "".join(
        f"02:EE:00:00:00:01,NoFix,[ESS],2026-11-03 09:0{i}:00,6,-70,0.000000,0.000000,0,0,WIFI\n" for i in range(5)), encoding="utf-8")
    run("ingest", "nofix.csv", cwd=e)
    run("forget", "--unlocated", "-n", cwd=e, expect="5 sightings; 1 device(s)")
    run("forget", "--unlocated", "-y", cwd=e, expect="Deleted 5 sightings.")
    run("forget", "--unlocated", cwd=e, expect="Nothing to do")

    # the query collection's own tests, and ingest --wait on a folder that's already there
    run("save", "test", cwd=e, expect="0 failed")
    run("ingest", str(d), "--wait", "--interval", "1", cwd=e, expect="Imported")


def main() -> None:
    start = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        d = Path(tmp)
        logs = d / "logs"
        logs.mkdir()
        wigle_csv(logs / "drive1.csv", start)
        btclassic_csv(logs / "btc_0001.csv", start)
        btclassic_v2_csv(logs / "btc_0002.csv", start)
        (logs / "notes.txt").write_text("not a log", encoding="utf-8")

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
        # format 2: GPS rows keep their own positions through a build, early rows get times back
        run("build", cwd=d)
        out = run("sql", "SELECT count(*) FILTER (WHERE acc_m = 6 AND lat IS NOT NULL) AS gps, "
                  "count(*) FILTER (WHERE seen_at IS NOT NULL) AS timed, count(*) AS n "
                  "FROM sightings WHERE node = 'CYD-SMOKE2'", cwd=d)
        if not re.search(r"\b3\s+5\s+5\b", out):
            sys.exit("FAILED: format-2 Bluetooth Classic rows lost their GPS or times")
        run("sql", "SELECT strftime(seen_at, '%H:%M:%S') AS t FROM sightings "
            "WHERE mac = 'AA:BB:CC:00:10:01'", cwd=d, expect="11:59:15")
        run("forget", "btc_0001", "-y", cwd=d, expect="Forgot 1")
        checks(d)
        new_in_0_2(d)

        # Checks on the outputs
        csv = (d / "e.csv").read_text(encoding="utf-8")
        if '"=HYPERLINK' in csv or ",=HYPERLINK" in csv:
            sys.exit("FAILED: a formula-looking SSID wasn't neutralised in the CSV export")
        gj = json.loads((d / "e.geojson").read_text(encoding="utf-8"))
        if not gj.get("features"):
            sys.exit("FAILED: GeoJSON export has no features")
        html = (d / "m.html").read_text(encoding="utf-8")
        if "L.circle(" not in html:
            sys.exit("FAILED: --group-ssid drew no bubbles")
        cov = (d / "m3.html").read_text(encoding="utf-8")
        if "L.polygon(" not in cov or "Heard over" not in cov:
            sys.exit("FAILED: --coverage drew no coverage areas")
        if "wdUI" not in cov or "wd-panel" not in cov:
            sys.exit("FAILED: the map is missing the selection / list script")

    # The TUI module at least imports and finds its entry point (needs textual)
    sys.path.insert(0, str(ROOT))
    import wd_tui  # noqa: F401
    assert hasattr(wd_tui, "run"), "wd_tui.run missing"
    clustering_matches_brute_force()
    print("\nSmoke test passed.")


if __name__ == "__main__":
    main()
