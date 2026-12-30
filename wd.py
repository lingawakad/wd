#!/usr/bin/env python3
"""
wd.py - local analysis for WiGLE-format wardriving logs.

Reads the CSVs written by the WiGLE Android app and by ESP32 wardriving
firmwares that use the same format (WigleWifi-1.4 / 1.6 headers), loads
them into a DuckDB database, and builds a per-device table you can report
on, map, export or query directly.

  python wd.py ingest ~/wardrive/            # load logs (re-imports are skipped)
  python wd.py lookups                       # fetch OUI + Bluetooth company IDs (optional)
  python wd.py build                         # rebuild networks (ingest does this for you)
  python wd.py report                        # text summary
  python wd.py map -o map.html               # interactive map
  python wd.py export -o networks.geojson    # for QGIS / Kepler.gl
  python wd.py sql "SELECT ..."              # ad-hoc queries

Run any subcommand with -h for its options.
"""
from __future__ import annotations

__version__ = "0.2.0"

import argparse
import ast
import collections
import contextlib
import csv
import functools
import gzip
import hashlib
import html
import io
import json
import math
import os
import re
import shlex
import statistics
import sys
import tarfile
import urllib.request
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import duckdb

DEFAULT_DB = "wardrive.duckdb"
CACHE = Path.home() / ".cache" / "wd"
OUI_SOURCES = [
    ("https://www.wireshark.org/download/automated/data/manuf", "manuf"),
    ("https://standards-oui.ieee.org/oui/oui.csv", "oui.csv"),
]
BT_COMPANY_URL = ("https://bitbucket.org/bluetooth-SIG/public/raw/main/"
                  "assigned_numbers/company_identifiers/company_identifiers.yaml")

# WiGLE CSV header -> column name in the sightings table, in table order.
COLMAP = {
    "MAC": "mac", "SSID": "ssid", "AuthMode": "auth_mode", "FirstSeen": "seen_at",
    "Channel": "channel", "Frequency": "frequency", "RSSI": "rssi",
    "CurrentLatitude": "lat", "CurrentLongitude": "lon",
    "AltitudeMeters": "alt_m", "AccuracyMeters": "acc_m",
    "RCOIs": "rcois", "MfgrId": "mfgr_id", "Type": "type",
}
NUMERIC = {"channel": "INTEGER", "frequency": "INTEGER", "rssi": "INTEGER",
           "lat": "DOUBLE", "lon": "DOUBLE", "alt_m": "DOUBLE", "acc_m": "DOUBLE",
           "mfgr_id": "INTEGER"}

SCHEMA = """
CREATE SEQUENCE IF NOT EXISTS file_seq;
CREATE TABLE IF NOT EXISTS files (
    file_id     INTEGER PRIMARY KEY,
    path        VARCHAR,
    sha256      VARCHAR UNIQUE,
    format      VARCHAR,
    model       VARCHAR,
    app_release VARCHAR,
    imported_at TIMESTAMP,
    n_rows      BIGINT
);
CREATE TABLE IF NOT EXISTS sightings (
    file_id INTEGER, mac VARCHAR, ssid VARCHAR, auth_mode VARCHAR,
    seen_at TIMESTAMP, channel INTEGER, frequency INTEGER, rssi INTEGER,
    lat DOUBLE, lon DOUBLE, alt_m DOUBLE, acc_m DOUBLE,
    rcois VARCHAR, mfgr_id INTEGER, type VARCHAR
);
ALTER TABLE sightings ADD COLUMN IF NOT EXISTS session VARCHAR;
ALTER TABLE sightings ADD COLUMN IF NOT EXISTS node VARCHAR;
ALTER TABLE sightings ADD COLUMN IF NOT EXISTS source VARCHAR;
ALTER TABLE sightings ADD COLUMN IF NOT EXISTS cod INTEGER;
CREATE TABLE IF NOT EXISTS ray_recordings (
    name VARCHAR PRIMARY KEY, file_id INTEGER, report_version INTEGER, rayhunter_version VARCHAR,
    analyzers VARCHAR, n_rows INTEGER, n_skipped INTEGER, first_ts TIMESTAMP, last_ts TIMESTAMP,
    clock_offset_s DOUBLE
);
CREATE TABLE IF NOT EXISTS ray_alerts (
    recording VARCHAR, packet_ts TIMESTAMP, level VARCHAR, level_n INTEGER, analyzer VARCHAR,
    message VARCHAR, skipped BOOLEAN, lat DOUBLE, lon DOUBLE, loc_source VARCHAR, loc_gap_s DOUBLE
);
ALTER TABLE ray_alerts ADD COLUMN IF NOT EXISTS real_ts TIMESTAMP;
CREATE TABLE IF NOT EXISTS ray_gps (
    recording VARCHAR, packet_ts TIMESTAMP, system_ts TIMESTAMP, lat DOUBLE, lon DOUBLE
);
CREATE TABLE IF NOT EXISTS tracks (
    session VARCHAR, node VARCHAR, segment INTEGER, seq INTEGER, ts TIMESTAMP, lat DOUBLE, lon DOUBLE
);
CREATE TABLE IF NOT EXISTS wardrives (
    id VARCHAR PRIMARY KEY, label VARCHAR, start_ts TIMESTAMP, end_ts TIMESTAMP,
    file_id INTEGER, raw VARCHAR
);
CREATE TABLE IF NOT EXISTS oui (prefix VARCHAR, vendor VARCHAR);
CREATE TABLE IF NOT EXISTS bt_company (id INTEGER, name VARCHAR);
CREATE TABLE IF NOT EXISTS saved (kind VARCHAR, name VARCHAR, value VARCHAR, PRIMARY KEY (kind, name));
CREATE TABLE IF NOT EXISTS device_info (
    type VARCHAR, mac VARCHAR, rnd BOOLEAN, appearance INTEGER, adv_flags INTEGER, heard_by VARCHAR
);
CREATE TABLE IF NOT EXISTS bt_appearance (cat INTEGER, name VARCHAR);
CREATE TABLE IF NOT EXISTS known_cameras (
    id VARCHAR, lat DOUBLE, lon DOUBLE, kind VARCHAR, brand VARCHAR, operator VARCHAR,
    direction VARCHAR, source VARCHAR, imported_at TIMESTAMP
);
CREATE TABLE IF NOT EXISTS device_svc (type VARCHAR, mac VARCHAR, svc VARCHAR, svc16 INTEGER);
CREATE TABLE IF NOT EXISTS bt_uuid (uuid16 INTEGER, name VARCHAR);
CREATE TABLE IF NOT EXISTS signatures (
    source VARCHAR, family VARCHAR, category VARCHAR,
    rule VARCHAR, value VARCHAR, descr VARCHAR
);
"""

SIGHTING_COLS = list(COLMAP.values()) + ["session", "node", "source"]

# Wi-Fi security class from Android's capability string, e.g.
# "[WPA2-PSK-CCMP][RSN-SAE-CCMP][ESS][WPS]". Order matters: first match wins.
SECURITY_CASE = """
CASE
    WHEN a.type <> 'WIFI' THEN NULL
    WHEN a.auth_mode IS NULL OR trim(a.auth_mode) = ''           THEN 'Unknown'
    WHEN a.auth_mode ILIKE '%WEP%'                               THEN 'WEP'
    WHEN a.auth_mode ILIKE '%EAP%' OR a.auth_mode ILIKE '%802.1X%'
         OR a.auth_mode ILIKE '%ENTERPRISE%'                     THEN 'Enterprise'
    WHEN (a.auth_mode ILIKE '%SAE%' OR a.auth_mode ILIKE '%WPA3%')
         AND (a.auth_mode ILIKE '%PSK%' OR a.auth_mode ILIKE '%WPA2%') THEN 'WPA2/WPA3 transition'
    WHEN a.auth_mode ILIKE '%SAE%' OR a.auth_mode ILIKE '%WPA3%' THEN 'WPA3-Personal'
    WHEN a.auth_mode ILIKE '%OWE%'                               THEN 'OWE (Enhanced Open)'
    WHEN (a.auth_mode ILIKE '%PSK%'
          AND (a.auth_mode ILIKE '%WPA2%' OR a.auth_mode ILIKE '%RSN%'))
         OR a.auth_mode ILIKE '%WPA2%'                           THEN 'WPA2-Personal'
    WHEN a.auth_mode ILIKE '%WPA%'                               THEN 'WPA (legacy)'
    ELSE 'Open'
END"""

BAND_CASE = """
CASE
    WHEN a.type <> 'WIFI' THEN NULL
    WHEN a.frequency BETWEEN 2400 AND 2500 THEN '2.4 GHz'
    WHEN a.frequency BETWEEN 5150 AND 5924 THEN '5 GHz'
    WHEN a.frequency BETWEEN 5925 AND 7125 THEN '6 GHz'
    WHEN a.frequency IS NULL AND a.channel BETWEEN 1 AND 14   THEN '2.4 GHz'
    WHEN a.frequency IS NULL AND a.channel BETWEEN 32 AND 177 THEN '5 GHz'
END"""

# Bluetooth Classic "Class of Device": major class in bits 8-12, minor class in bits 2-7.
COD_CASE = """
CASE WHEN a.cod IS NULL THEN NULL
     WHEN (a.cod >> 8) & 31 = 4 THEN 'Audio/video: ' || CASE (a.cod >> 2) & 63
          WHEN 1 THEN 'headset' WHEN 2 THEN 'hands-free' WHEN 4 THEN 'microphone'
          WHEN 5 THEN 'loudspeaker' WHEN 6 THEN 'headphones' WHEN 7 THEN 'portable audio'
          WHEN 8 THEN 'car audio' WHEN 9 THEN 'set-top box' WHEN 10 THEN 'hi-fi'
          WHEN 11 THEN 'VCR' WHEN 12 THEN 'video camera' WHEN 13 THEN 'camcorder'
          WHEN 14 THEN 'video monitor' WHEN 15 THEN 'TV / display' WHEN 16 THEN 'video conferencing'
          WHEN 18 THEN 'gaming / toy' ELSE 'other' END
     WHEN (a.cod >> 8) & 31 = 2 THEN 'Phone: ' || CASE (a.cod >> 2) & 63
          WHEN 1 THEN 'cellular' WHEN 2 THEN 'cordless' WHEN 3 THEN 'smartphone'
          WHEN 4 THEN 'modem / gateway' ELSE 'other' END
     WHEN (a.cod >> 8) & 31 = 1 THEN 'Computer: ' || CASE (a.cod >> 2) & 63
          WHEN 1 THEN 'desktop' WHEN 2 THEN 'server' WHEN 3 THEN 'laptop' WHEN 4 THEN 'handheld'
          WHEN 5 THEN 'palm-size' WHEN 6 THEN 'wearable' WHEN 7 THEN 'tablet' ELSE 'other' END
     WHEN (a.cod >> 8) & 31 = 3 THEN 'Network access point'
     WHEN (a.cod >> 8) & 31 = 5 THEN 'Peripheral (keyboard, mouse, controller...)'
     WHEN (a.cod >> 8) & 31 = 6 THEN 'Imaging (printer, scanner, camera...)'
     WHEN (a.cod >> 8) & 31 = 7 THEN 'Wearable'
     WHEN (a.cod >> 8) & 31 = 8 THEN 'Toy'
     WHEN (a.cod >> 8) & 31 = 9 THEN 'Health'
     WHEN (a.cod >> 8) & 31 = 0 THEN 'Miscellaneous'
     ELSE 'Uncategorized'
END"""

BUILD_SQL = """
CREATE OR REPLACE TABLE networks AS
WITH s AS (                     -- drop exact duplicate rows (same log imported twice, etc.)
    SELECT DISTINCT mac, ssid, auth_mode, seen_at, channel, frequency, rssi,
                    lat, lon, acc_m, mfgr_id, type, session, node, cod
    FROM sightings
    WHERE mac IS NOT NULL AND type IS NOT NULL
),
good AS (                       -- sightings usable for location estimates
    SELECT *, max(rssi) OVER (PARTITION BY type, mac) AS max_rssi
    FROM s
    WHERE rssi IS NOT NULL AND lat IS NOT NULL AND lon IS NOT NULL
      AND NOT (lat = 0 AND lon = 0)
      AND lat BETWEEN -90 AND 90 AND lon BETWEEN -180 AND 180
      AND (acc_m IS NULL OR acc_m <= {max_acc})
),
w AS (                          -- weight = relative linear power, strongest sightings only
    SELECT type, mac, lat, lon, pow(10, (rssi - max_rssi) / 10.0) AS wt
    FROM good
    WHERE rssi >= max_rssi - {window}
),
loc AS (
    SELECT type, mac,
           sum(lat * wt) / sum(wt) AS est_lat,
           sum(lon * wt) / sum(wt) AS est_lon,
           count(*)                AS n_loc_points
    FROM w GROUP BY type, mac
),
agg AS (
    SELECT type, mac,
           mode(ssid) FILTER (WHERE ssid IS NOT NULL AND trim(ssid) <> '') AS ssid,
           arg_max(auth_mode, seen_at)                       AS auth_mode,
           mode(channel)   FILTER (WHERE channel > 0)        AS channel,
           mode(frequency) FILTER (WHERE frequency > 0)      AS frequency,
           mode(mfgr_id)   FILTER (WHERE mfgr_id IS NOT NULL) AS mfgr_id,
           mode(cod)       FILTER (WHERE cod IS NOT NULL)     AS cod,
           max(rssi)                                         AS best_rssi,
           min(seen_at)                                      AS first_seen,
           max(seen_at)                                      AS last_seen,
           count(*)                                          AS n_sightings,
           count(DISTINCT CAST(seen_at AS DATE))             AS n_days,
           list(DISTINCT session ORDER BY session) FILTER (WHERE session IS NOT NULL) AS sessions,
           list(DISTINCT node ORDER BY node)       FILTER (WHERE node IS NOT NULL)    AS nodes
    FROM s GROUP BY type, mac
),
a AS (
    SELECT *, upper(regexp_replace(mac, '[^0-9A-Fa-f]', '', 'g')) AS machex FROM agg
)
SELECT
    a.type, a.mac, a.ssid, a.auth_mode,
    {security}                                                   AS security,
    (a.type = 'WIFI' AND a.auth_mode ILIKE '%WPS%')              AS wps,
    (a.type = 'WIFI' AND a.auth_mode ILIKE '%TKIP%'
                     AND a.auth_mode NOT ILIKE '%CCMP%')         AS tkip_only,
    -- bit 1 of the first octet: set on randomized / virtual / hotspot MACs
    (substr(a.machex, 2, 1) IN ('2','3','6','7','A','B','E','F')) AS locally_administered,
    a.channel, a.frequency,
    {band}                                                       AS band,
    coalesce(o9.vendor, o7.vendor, o6.vendor)                    AS vendor,
    a.mfgr_id, bt.name                                           AS bt_company,
    a.best_rssi, a.first_seen, a.last_seen, a.n_sightings, a.n_days,
    a.sessions,
    nullif(list_sort(list_distinct(list_concat(coalesce(a.nodes, []),
           coalesce(string_split(nullif(di.heard_by, ''), ','), [])))), []) AS nodes,
    di.rnd,
    -- Wi-Fi: locally administered bit. Bluetooth: OUI SPY's random-address flag.
    CASE WHEN a.type = 'WIFI' THEN (substr(a.machex, 2, 1) IN ('2','3','6','7','A','B','E','F'))
         WHEN a.type = 'BT' THEN coalesce(di.rnd, FALSE)  -- BR/EDR addresses are fixed
         ELSE di.rnd END                                         AS random_addr,
    di.appearance, coalesce(ap.name, {cod})                      AS device_class,
    a.cod,
    di.adv_flags,
    l.est_lat, l.est_lon, l.n_loc_points
FROM a
LEFT JOIN device_info di    ON di.type = a.type AND di.mac = a.mac
LEFT JOIN bt_appearance ap  ON ap.cat = di.appearance >> 6
LEFT JOIN loc l             ON l.type = a.type AND l.mac = a.mac
LEFT JOIN oui o9            ON o9.prefix = substr(a.machex, 1, 9)
LEFT JOIN oui o7            ON o7.prefix = substr(a.machex, 1, 7)
LEFT JOIN oui o6            ON o6.prefix = substr(a.machex, 1, 6)
LEFT JOIN bt_company bt     ON bt.id = a.mfgr_id
"""


# --------------------------------------------------------------------------- helpers

# Bluetooth GAP appearance categories (appearance value >> 6), from the SIG assigned numbers.
BT_APPEARANCE = {
    0: "Unknown", 1: "Phone", 2: "Computer", 3: "Watch", 4: "Clock", 5: "Display",
    6: "Remote control", 7: "Eyeglasses", 8: "Tag", 9: "Keyring", 10: "Media player",
    11: "Barcode scanner", 12: "Thermometer", 13: "Heart rate sensor", 14: "Blood pressure",
    15: "HID (keyboard, mouse, gamepad...)", 16: "Glucose meter", 17: "Running/walking sensor",
    18: "Cycling", 19: "Control device", 20: "Network device", 21: "Sensor",
    22: "Light fixture", 23: "Fan", 24: "HVAC", 25: "Air conditioning", 26: "Humidifier",
    27: "Heating", 28: "Access control", 29: "Motorized device", 30: "Power device",
    31: "Light source", 32: "Window covering", 33: "Audio sink", 34: "Audio source",
    35: "Motorized vehicle", 36: "Domestic appliance", 37: "Wearable audio device",
    38: "Aircraft", 39: "AV equipment", 40: "Display equipment", 41: "Hearing aid",
    42: "Gaming", 43: "Signage", 49: "Pulse oximeter", 50: "Weight scale",
    51: "Personal mobility device", 52: "Continuous glucose monitor", 53: "Insulin pump",
    54: "Medication delivery", 55: "Spirometer", 81: "Outdoor sports activity",
}


def connect(db: str) -> duckdb.DuckDBPyConnection:
    con = duckdb.connect(db)
    con.execute(SCHEMA)
    # when `forget --bench` dropped a file's rows (the record stays so re-ingesting skips it)
    con.execute("ALTER TABLE files ADD COLUMN IF NOT EXISTS forgotten TIMESTAMP")
    # when `wigle` last wrote the file's sightings out for upload (or --mark-done said it's there)
    con.execute("ALTER TABLE files ADD COLUMN IF NOT EXISTS wigle_at TIMESTAMP")
    # per sighting: when it went out in a WiGLE export (or --mark-done said it was already there),
    # so rows a route locates later still go out next time
    if "wigle_at" not in {r[0] for r in con.execute("DESCRIBE sightings").fetchall()}:
        con.execute("ALTER TABLE sightings ADD COLUMN wigle_at TIMESTAMP")
        # carry over 0.2.0's per-file marks, so already-exported rows don't go out twice
        con.execute("""UPDATE sightings AS s SET wigle_at = f.wigle_at FROM files f
                       WHERE f.file_id = s.file_id AND f.wigle_at IS NOT NULL
                         AND s.lat IS NOT NULL AND s.lon IS NOT NULL AND NOT (s.lat = 0 AND s.lon = 0)""")
    if con.execute("SELECT count(*) FROM bt_appearance").fetchone()[0] != len(BT_APPEARANCE):
        con.execute("DELETE FROM bt_appearance")
        con.executemany("INSERT INTO bt_appearance VALUES (?, ?)", sorted(BT_APPEARANCE.items()))
    return con


def sql_str(value) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_preheader(path: Path):
    """WiGLE files start with 'WigleWifi-1.x,appRelease=..,model=..' before the header."""
    opener = gzip.open if path.name.lower().endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        first = f.readline().lstrip("﻿").strip()
    if first.startswith("WigleWifi"):
        parts = first.split(",")
        meta = dict(p.split("=", 1) for p in parts[1:] if "=" in p)
        return 1, parts[0], meta
    return 0, None, {}


def expand(paths) -> list[Path]:
    out = []
    for raw in paths:
        p = Path(raw).expanduser()
        if not p.exists() and any(c in str(raw) for c in "*?["):
            # Windows shells pass wildcards through unexpanded, so expand them here
            import glob
            hits = sorted(glob.glob(str(p), recursive=True))
            if hits:
                out += expand(hits)
                continue
        if p.is_dir():
            out += sorted(x for x in p.rglob("*") if x.is_file() and
                          x.name.lower().endswith((".csv", ".csv.gz", ".wiglecsv", ".json", ".json.gz", ".ndjson", ".zip")))
        elif p.is_file():
            out.append(p)
        else:
            print(f"not found: {p}", file=sys.stderr)
    return out


def has_networks(con) -> bool:
    return bool(con.execute(
        "SELECT 1 FROM information_schema.tables WHERE table_name = 'networks'").fetchone())


NETWORKS_NEEDS = {"device_class", "random_addr", "tags", "sessions", "drives", "twin_with", "is_new",
                  "camera_m", "travel_km"}  # newest build columns


def networks_current(con) -> bool:
    """True if the networks table exists and has every column this wd.py uses."""
    cols = {r[0] for r in con.execute(
        "SELECT column_name FROM information_schema.columns WHERE table_name = 'networks'").fetchall()}
    return NETWORKS_NEEDS <= cols


def require_networks(con):
    """Make sure `networks` is there and current, building it if there's data to build from."""
    if networks_current(con):
        return
    if not con.execute("SELECT count(*) FROM sightings").fetchone()[0]:
        sys.exit("No data yet. Run:  python wd.py ingest <files or folder>")
    print("Updating the networks table for this version of wd.py...")
    do_build(con, **build_settings(con))
    print()


def fmt(v) -> str:
    if v is None:
        return ""
    if isinstance(v, float):
        return f"{v:,.1f}" if abs(v) >= 1000 else (f"{v:.6f}".rstrip("0").rstrip(".") or "0")
    if isinstance(v, int) and not isinstance(v, bool):
        return f"{v:,}"
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%d %H:%M")
    s = str(v)
    return s if len(s) <= 42 else s[:41] + "…"


def print_table(con, title: str, query: str, params=None):
    cur = con.execute(query, params or [])
    print_rows(title, [d[0] for d in cur.description], cur.fetchall())


def print_rows(title: str, cols: list, rows: list):
    if title:
        print(f"\n== {title} ==")
    if not rows:
        print("  (none)")
        return
    numeric = [all(isinstance(r[i], (int, float)) or r[i] is None for r in rows)
               for i in range(len(cols))]
    srows = [[fmt(v) for v in r] for r in rows]
    widths = [max(len(c), *(len(r[i]) for r in srows)) for i, c in enumerate(cols)]

    def line(vals):
        return "  " + "  ".join(v.rjust(w) if numeric[i] else v.ljust(w)
                                for i, (v, w) in enumerate(zip(vals, widths)))
    print(line(cols))
    print("  " + "  ".join("-" * w for w in widths))
    for r in srows:
        print(line(r))


def describe_filters(args) -> str:
    """The filters as the user typed them, for report headers."""
    parts = [shlex.quote(t) if " " in t else t for t in (getattr(args, "terms", None) or [])]
    for opt in ("type", "security", "since", "ssid", "session", "tag", "where"):
        if getattr(args, opt, None):
            parts.append(f"--{opt} {shlex.quote(str(getattr(args, opt)))}")
    return " ".join(parts)


def filter_sql(args, con=None) -> str:
    """WHERE clause shared by report, map and export."""
    where = ["TRUE"]
    if getattr(args, "terms", None):
        try:
            args.zones = []
            where.append(terms_sql(con, args.terms, zones=args.zones))
        except ValueError as e:
            sys.exit(f"Filter: {e}\nSee: python wd.py fields")
    if getattr(args, "type", None):
        types = [t.strip().upper() for t in args.type.split(",")]
        where.append("type IN (" + ",".join(sql_str(t) for t in types) + ")")
    if getattr(args, "security", None):
        secs = [s.strip() for s in args.security.split(",")]
        where.append("security IN (" + ",".join(sql_str(s) for s in secs) + ")")
    if getattr(args, "since", None):
        where.append(f"last_seen >= {sql_str(args.since)}::TIMESTAMP")
    if getattr(args, "ssid", None):
        where.append(f"ssid ILIKE {sql_str(args.ssid)}")
    if getattr(args, "where", None):
        # @name stands for a saved or built-in query, e.g. --where "mac NOT IN (SELECT mac FROM @car-devices-list)"
        cond = resolve_query(con, args.where) if con is not None and "@" in args.where else args.where
        where.append(f"({cond})")
    if getattr(args, "tag", None):
        where.append(f"array_to_string(tags, '|') ILIKE {sql_str('%' + args.tag + '%')}")
    if getattr(args, "session", None):
        ids = [s.strip() for s in args.session.split(",")]
        where.append("list_has_any(sessions, [" + ",".join(sql_str(i) for i in ids) + "])")
    return " AND ".join(where)


# --------------------------------------------------------------------------- ingest

OUISPY_TYPES = {"wifi": "WIFI", "ap": "WIFI", "ble": "BLE", "bt": "BT", "classic": "BT",
                "802154": "802.15.4", "15.4": "802.15.4", "zigbee": "802.15.4"}


def chan_to_freq(band, ch):
    try:
        ch = int(ch)
    except (TypeError, ValueError):
        return None
    b = str(band or "").lower()
    if b.startswith("6"):
        return 5950 + 5 * ch
    if b.startswith("5"):
        return 5000 + 5 * ch
    if b.startswith("2") or (not b and 1 <= ch <= 14):
        return 2484 if ch == 14 else 2407 + 5 * ch
    if not b and 32 <= ch <= 177:
        return 5000 + 5 * ch
    return None


def epoch_or_iso(v):
    """OUI SPY uses epoch seconds for sightings and ISO 8601 for wardrives."""
    if v in (None, ""):
        return None
    try:
        return datetime.fromtimestamp(float(v), timezone.utc).replace(tzinfo=None)
    except (TypeError, ValueError, OverflowError, OSError):
        pass
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).astimezone(
            timezone.utc).replace(tzinfo=None)
    except ValueError:
        return None


def import_tracks(con, tracks, tmp: Path) -> int:
    """OUI SPY routes: {wardrive: {node: [[ [ts, lat, lon], ... ], ...segments]}}.
    Each wardrive's routes are replaced by the newest export's."""
    if not isinstance(tracks, dict):
        return 0
    rows = []
    for sess, nodes in tracks.items():
        if not isinstance(nodes, dict):
            continue
        for node, segs in nodes.items():
            if not isinstance(segs, list) or not segs:
                continue
            if isinstance(segs[0], (list, tuple)) and segs[0] and isinstance(segs[0][0], (int, float)):
                segs = [segs]  # a flat list of points: one segment
            for si, seg in enumerate(segs):
                for pi, pt in enumerate(seg if isinstance(seg, list) else []):
                    if isinstance(pt, dict):
                        ts, la, lo = pt.get("ts", pt.get("t")), pt.get("lat"), pt.get("lon")
                    elif isinstance(pt, (list, tuple)) and len(pt) >= 3:
                        ts, la, lo = pt[0], pt[1], pt[2]
                    else:
                        continue
                    t = epoch_or_iso(ts)
                    if la is None or lo is None:
                        continue
                    rows.append([str(sess), str(node), si, pi,
                                 t.isoformat(sep=" ") if t else "", la, lo])
    if not rows:
        return 0
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["session", "node", "segment", "seq", "ts", "lat", "lon"])
        w.writerows(rows)
    sessions = sorted({r[0] for r in rows})
    con.execute("DELETE FROM tracks WHERE session IN (" + ",".join(sql_str(x) for x in sessions) + ")")
    con.execute(f"""INSERT INTO tracks SELECT * FROM read_csv({sql_str(tmp)}, header=true, nullstr='',
        columns={{'session': 'VARCHAR', 'node': 'VARCHAR', 'segment': 'INTEGER', 'seq': 'INTEGER',
                  'ts': 'TIMESTAMP', 'lat': 'DOUBLE', 'lon': 'DOUBLE'}})""")
    return len(rows)


def first_line(p: Path) -> str:
    opener = gzip.open if p.name.lower().endswith(".gz") else open
    with opener(p, "rt", encoding="utf-8", errors="replace") as f:
        return f.readline().lstrip("\ufeff").strip()


BTC_COLUMNS = {
    1: ["ts_utc", "mac", "name", "cod", "rssi", "scan", "timed"],
    2: ["ts_utc", "mac", "name", "cod", "rssi", "scan", "timed", "ms", "lat", "lon", "acc_m"],
}


def import_btclassic(con, p: Path, digest: str, header: str) -> int:
    """Bluetooth Classic log from the CYD logger (first line '#wd-btclassic-N,node=...').

    Format 2 adds the logger's own GPS position per row (lat, lon, acc_m), and the time
    since boot (ms) with '#clock,ms=...,epoch=...' lines marking when its clock was set,
    so rows logged before that get their times back. Rows without a position are placed
    on your OUI SPY route by `build`."""
    meta = dict(x.split("=", 1) for x in header.split(",")[1:] if "=" in x)
    node = meta.get("node")
    try:
        version = int(header.split(",")[0].rsplit("-", 1)[1])
    except (IndexError, ValueError):
        version = 1
    cols = BTC_COLUMNS.get(version, BTC_COLUMNS[2])

    # Parse with Python's csv module (the logs are small) and hand DuckDB a clean file:
    # DuckDB's CSV sniffer can't cope with the mix of '#' lines of different widths,
    # especially in a log with no device rows yet.
    clocks = []                                   # (ms, epoch) when the clock was set
    rows = []
    with open(p, encoding="utf-8", errors="replace", newline="") as f:
        for rec in csv.reader(f):
            if not rec or rec == [""]:
                continue
            first = rec[0]
            if first.startswith("#clock"):
                kv = dict(x.split("=", 1) for x in rec[1:] if "=" in x)
                try:
                    clocks.append((int(kv["ms"]), int(kv["epoch"])))
                except (KeyError, ValueError):
                    pass
                continue
            if first.startswith("#") or first == "ts_utc":
                continue
            rows.append((rec + [""] * len(cols))[:len(cols)])

    has = set(cols)
    ms = "TRY_CAST(nullif(ms, '') AS BIGINT)" if "ms" in has else "NULL"
    lat = "TRY_CAST(nullif(lat, '') AS DOUBLE)" if "lat" in has else "NULL"
    lon = "TRY_CAST(nullif(lon, '') AS DOUBLE)" if "lon" in has else "NULL"
    acc = "TRY_CAST(nullif(acc_m, '') AS DOUBLE)" if "acc_m" in has else "NULL"
    # untimed rows: the first clock mark after them gives the time
    if clocks:
        cms, cep = min(clocks)
        rebuilt = f"to_timestamp({int(cep)} - ({int(cms)} - {ms}) / 1000.0)::TIMESTAMP"
        untimed_ts = f"CASE WHEN {ms} IS NOT NULL AND {ms} <= {int(cms)} THEN {rebuilt} END"
    else:
        untimed_ts = "NULL"

    clean = CACHE / f"btclassic-{digest[:16]}.csv"
    con.begin()
    try:
        fid = con.execute("SELECT nextval('file_seq')").fetchone()[0]
        if rows:
            clean.parent.mkdir(parents=True, exist_ok=True)
            with open(clean, "w", encoding="utf-8", newline="") as f:
                w = csv.writer(f)
                w.writerow(cols)
                w.writerows(rows)
            colspec = "{" + ", ".join(f"'{c}': 'VARCHAR'" for c in cols) + "}"
            src = (f"read_csv({sql_str(clean)}, header=true, delim=',', quote='\"', escape='\"', "
                   f"auto_detect=false, columns={colspec})")
            con.execute(f"""
                INSERT INTO sightings (file_id, mac, ssid, auth_mode, seen_at, rssi, lat, lon, acc_m,
                                       type, node, source, cod)
                SELECT {fid}, upper(trim(mac)), nullif(name, ''), 'Classic [BT]',
                       CASE WHEN timed = '1'
                            THEN TRY_CAST(replace(replace(ts_utc, 'T', ' '), 'Z', '') AS TIMESTAMP)
                            ELSE {untimed_ts} END,
                       TRY_CAST(nullif(rssi, '') AS INTEGER),
                       {lat}, {lon},
                       CASE WHEN {lat} IS NOT NULL THEN coalesce({acc}, 10) END,  -- marks "own GPS"
                       'BT', {sql_str(node) if node else 'NULL'}, 'btclassic',
                       CASE WHEN cod ILIKE '0x%' THEN TRY_CAST(cod AS INTEGER)
                            ELSE TRY_CAST(nullif(cod, '') AS INTEGER) END
                FROM {src} WHERE nullif(trim(mac), '') IS NOT NULL""")
        n, untimed, located = con.execute(
            "SELECT count(*), count(*) FILTER (WHERE seen_at IS NULL), count(lat) "
            "FROM sightings WHERE file_id = ?", [fid]).fetchone()
        con.execute("INSERT INTO files (file_id, path, sha256, format, model, app_release, imported_at, n_rows) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    [fid, str(p), digest, header.split(",")[0].lstrip("#"), node, None, datetime.now(), n])
        con.commit()
    except duckdb.Error as e:
        con.rollback()
        print(f"  error importing {p}: {e}")
        return 0
    finally:
        clean.unlink(missing_ok=True)
    notes = [x for x in [node, f"{located:,} with GPS" if located else "",
                         f"{untimed:,} with no time (can't be placed)" if untimed else "",
                         "no devices heard" if not n else ""] if x]
    print(f"  {n:>9,} rows  {p}  [Bluetooth Classic log{', ' + ', '.join(notes) if notes else ''}]")
    return n


def locate_by_route(con, max_gap_s: float = 60.0) -> None:
    """Place Bluetooth Classic sightings that have a time but no GPS of their own on the
    nearest OUI SPY route point in time, if one is within max_gap_s. Redone on every
    build, so routes imported later are used too. Rows with the logger's own GPS (acc_m
    set) are never touched."""
    con.execute("UPDATE sightings SET lat = NULL, lon = NULL "
                "WHERE source = 'btclassic' AND acc_m IS NULL")
    if not con.execute("SELECT count(*) FROM tracks WHERE ts IS NOT NULL").fetchone()[0]:
        return
    con.execute("""
        CREATE OR REPLACE TEMP TABLE route_loc AS
        WITH s AS (SELECT rowid AS rid, seen_at FROM sightings
                   WHERE source = 'btclassic' AND acc_m IS NULL AND seen_at IS NOT NULL),
        tr AS (SELECT ts, lat, lon FROM tracks WHERE ts IS NOT NULL),
        before AS (SELECT s.rid, s.seen_at, t.ts AS t1, t.lat AS la1, t.lon AS lo1
                   FROM s ASOF LEFT JOIN tr t ON s.seen_at >= t.ts),
        after AS (SELECT s.rid, t.ts AS t2, t.lat AS la2, t.lon AS lo2
                  FROM s ASOF LEFT JOIN tr t ON s.seen_at <= t.ts),
        both_ AS (SELECT b.rid,
                         (epoch_ms(b.seen_at) - epoch_ms(t1)) / 1000.0 AS g1, la1, lo1,
                         (epoch_ms(t2) - epoch_ms(b.seen_at)) / 1000.0 AS g2, la2, lo2
                  FROM before b JOIN after a ON a.rid = b.rid)
        SELECT rid,
               CASE WHEN g2 IS NULL OR (g1 IS NOT NULL AND g1 <= g2) THEN la1 ELSE la2 END AS lat,
               CASE WHEN g2 IS NULL OR (g1 IS NOT NULL AND g1 <= g2) THEN lo1 ELSE lo2 END AS lon,
               least(coalesce(g1, 1e12), coalesce(g2, 1e12)) AS gap
        FROM both_""")
    con.execute(f"""UPDATE sightings SET lat = r.lat, lon = r.lon
                    FROM route_loc r WHERE sightings.rowid = r.rid AND r.gap <= {float(max_gap_s)}""")


def import_ouispy(con, p: Path, digest: str, existing_fid=None) -> int:
    """OUI SPY Recon 'Export everything wardriven as JSON' (format oui-spy-wardrive).

    Exports are cumulative, so sightings already in the database are skipped."""
    opener = gzip.open if p.name.lower().endswith(".gz") else open
    try:
        with opener(p, "rt", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        print(f"  error reading {p}: {e}")
        return 0
    if not isinstance(data, dict) or data.get("format") != "oui-spy-wardrive":
        print(f"  skip (not an OUI SPY wardrive export)  {p}")
        return 0

    devices = data.get("devices") or []
    dev = {(str(d.get("kind", "")).lower(), str(d.get("mac", "")).upper()): d
           for d in devices if isinstance(d, dict)}

    def row(d, kind, mac, ts, rssi, lat, lon, acc, session, node):
        typ = OUISPY_TYPES.get(kind, kind.upper() or None)
        name = d.get("name") or d.get("ssid")
        ch = d.get("ch") if typ == "WIFI" else None
        return [mac, name, d.get("sec") if typ == "WIFI" else None, epoch_or_iso(ts),
                ch, chan_to_freq(d.get("band"), ch) if typ == "WIFI" else None,
                rssi, lat, lon, None, acc, None, d.get("mfr"), typ, session, node, "oui-spy"]

    cols, rows = data.get("sightings_columns"), data.get("sightings")
    out = []
    if cols and rows:
        idx = {c: i for i, c in enumerate(cols)}
        for r in rows:
            if isinstance(r, dict):
                g = r.get
            else:
                g = (lambda c, r=r: r[idx[c]] if c in idx and idx[c] < len(r) else None)
            kind, mac = str(g("kind") or "").lower(), str(g("mac") or "").upper()
            if mac:
                out.append(row(dev.get((kind, mac), {}), kind, mac, g("ts"), g("rssi"),
                               g("lat"), g("lon"), g("acc"), g("wardrive"), g("node")))
        mode = "sightings"
    else:  # no per-sighting rows: one row per device at its best position
        for (kind, mac), d in dev.items():
            sess = d.get("sessions") or [None]
            out.append(row(d, kind, mac, d.get("last") or d.get("first"), d.get("rssi"),
                           d.get("lat"), d.get("lon"), d.get("acc"), sess[-1], d.get("node")))
        mode = "devices only (best position per device)"

    CACHE.mkdir(parents=True, exist_ok=True)
    tmp = CACHE / "ouispy_import.csv"
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(SIGHTING_COLS)
        for r in out:
            w.writerow(["" if v is None else (v.isoformat(sep=" ") if isinstance(v, datetime) else v)
                        for v in r])
    types = {"mac": "VARCHAR", "ssid": "VARCHAR", "auth_mode": "VARCHAR", "seen_at": "TIMESTAMP",
             "rcois": "VARCHAR", "type": "VARCHAR", "session": "VARCHAR", "node": "VARCHAR",
             "source": "VARCHAR", **NUMERIC}
    col_spec = "{" + ", ".join(f"'{c}': '{types[c]}'" for c in SIGHTING_COLS) + "}"
    key = " AND ".join(f"s.{c} IS NOT DISTINCT FROM t.{c}"
                       for c in ("mac", "type", "seen_at", "rssi", "lat", "lon", "node"))

    con.begin()
    try:
        fid = existing_fid or con.execute("SELECT nextval('file_seq')").fetchone()[0]
        before = con.execute("SELECT count(*) FROM sightings WHERE file_id = ?", [fid]).fetchone()[0]
        con.execute(f"""
            INSERT INTO sightings (file_id, {', '.join(SIGHTING_COLS)})
            SELECT {fid}, t.* FROM read_csv({sql_str(tmp)}, header=true, nullstr='',
                                            columns={col_spec}) t
            WHERE NOT EXISTS (SELECT 1 FROM sightings s WHERE s.source = 'oui-spy' AND {key})""")
        n = con.execute("SELECT count(*) FROM sightings WHERE file_id = ?",
                        [fid]).fetchone()[0] - before
        svc_rows = {(OUISPY_TYPES.get(k, k.upper()), m, sv)
                    for (k, m), d in dev.items() for sv in (norm_svc(x) for x in d.get("svc") or []) if sv}
        if svc_rows:
            with open(tmp, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["type", "mac", "svc", "svc16"])
                for t_, m, sv in svc_rows:
                    w.writerow([t_, m, sv, int(sv, 16) if len(sv) == 4 else ""])
            con.execute(f"""
                INSERT INTO device_svc
                SELECT DISTINCT t.* FROM read_csv({sql_str(tmp)}, header=true, nullstr='',
                    columns={{'type': 'VARCHAR', 'mac': 'VARCHAR', 'svc': 'VARCHAR', 'svc16': 'INTEGER'}}) t
                WHERE NOT EXISTS (SELECT 1 FROM device_svc d
                                  WHERE d.type = t.type AND d.mac = t.mac AND d.svc = t.svc)""")
        info = []
        for (k, m), d in dev.items():
            typ = OUISPY_TYPES.get(k, k.upper())
            by = [str(x) for x in (d.get("by") or [])]
            info.append([typ, m,
                         bool(d.get("rnd")) if typ in ("BLE", "BT") else "",
                         d.get("app", ""), d.get("fl", ""), ",".join(by)])
        if info:
            with open(tmp, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["type", "mac", "rnd", "appearance", "adv_flags", "heard_by"])
                w.writerows(info)
            src_info = (f"read_csv({sql_str(tmp)}, header=true, nullstr='', columns={{'type': 'VARCHAR', "
                        "'mac': 'VARCHAR', 'rnd': 'BOOLEAN', 'appearance': 'INTEGER', "
                        "'adv_flags': 'INTEGER', 'heard_by': 'VARCHAR'})")
            con.execute(f"DELETE FROM device_info d USING {src_info} t "
                        "WHERE d.type = t.type AND d.mac = t.mac")
            con.execute(f"INSERT INTO device_info SELECT * FROM {src_info}")
        for w_ in data.get("wardrives") or []:
            if isinstance(w_, dict) and w_.get("id"):
                con.execute("INSERT OR REPLACE INTO wardrives VALUES (?, ?, ?, ?, ?, ?)",
                            [str(w_["id"]), w_.get("label"), epoch_or_iso(w_.get("start")),
                             epoch_or_iso(w_.get("end")), fid, json.dumps(w_)])
        n_track = import_tracks(con, data.get("tracks"), tmp)
        if existing_fid is None:
            con.execute("INSERT INTO files (file_id, path, sha256, format, model, app_release, imported_at, n_rows) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        [fid, str(p), digest, f"oui-spy-wardrive v{data.get('version', '?')}",
                         "OUI SPY Recon", None, datetime.now(), n])
        con.commit()
    except duckdb.Error as e:
        con.rollback()
        print(f"  error importing {p}: {e}")
        return 0
    finally:
        tmp.unlink(missing_ok=True)

    skipped = len(out) - n
    print(f"  {n:>9,} rows  {p}  [OUI SPY JSON: {len(data.get('wardrives') or [])} wardrives, "
          f"{len(dev):,} devices, {mode}, {len(svc_rows):,} service UUIDs, "
          f"{n_track:,} route points"
          f"{f', {skipped:,} already imported' if skipped else ''}]")
    extra = sorted(set(data) - {"format", "version", "exported", "wardrives", "devices",
                                "sightings_columns", "sightings", "tracks"})
    if extra:
        print(f"            (not imported yet: {', '.join(extra)})")
    return n


def cmd_ingest(args):
    if (getattr(args, "wait", False) or getattr(args, "watch", False)) and not getattr(args, "_in_watch", False):
        args._in_watch = True
        return cmd_ingest_watch(args)
    con = connect(args.db)
    paths = expand(args.paths)
    if not paths:
        sys.exit("No log files found (.csv, .csv.gz, .wiglecsv, .json, .ndjson or .zip).")
    first_new_file = con.execute("SELECT coalesce(max(file_id), 0) + 1 FROM files").fetchone()[0]
    total = 0
    for p in paths:
        digest = file_sha256(p)
        seen = con.execute("SELECT file_id FROM files WHERE sha256 = ?", [digest]).fetchone()
        if re.match(r"(rtl433-\d{6}\.json|gps-\d{6}\.ndjson)$", p.name.lower()):
            print(f"  skip (rtl_433 / GPS track log; not supported yet)  {p}")
            continue
        is_json = p.name.lower().endswith((".json", ".json.gz"))
        is_ray = p.name.lower().endswith((".ndjson", ".zip"))
        if seen and not ((is_json or is_ray) and args.reimport):
            print(f"  skip (already imported)  {p}")
            continue
        if is_json:
            total += import_ouispy(con, p, digest, existing_fid=seen[0] if seen else None)
            continue
        if is_ray:
            import_rayhunter(con, p, digest, seen[0] if seen else None, args.ray_offset)
            continue
        head = first_line(p)
        if head.startswith("#wd-btclassic"):
            total += import_btclassic(con, p, digest, head)
            continue
        skip, fmt_ver, meta = read_preheader(p)
        if not args.oui_spy_csv and (p.name.lower().startswith("oui-spy_wardrive_")
                                     or "oui-spy" in str(meta.get("model", "")).lower()):
            print(f"  skip (OUI SPY WiGLE CSV: import the app's JSON export instead, which has the "
                  f"wardrives and routes; --oui-spy-csv to import it anyway)  {p}")
            continue
        src = (f"read_csv({sql_str(p)}, skip={skip}, header=true, all_varchar=true, "
               f"delim=',', quote='\"', null_padding=true, ignore_errors=true)")
        try:
            cols = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM {src}").fetchall()]
        except duckdb.Error as e:
            print(f"  error reading {p}: {e}")
            continue
        if not {"MAC", "Type"} <= set(cols):
            print(f"  skip (not a WiGLE CSV)  {p}")
            continue

        exprs = []
        for header, name in COLMAP.items():
            q = f'"{header}"'
            if header not in cols:
                typ = NUMERIC.get(name, "TIMESTAMP" if name == "seen_at" else "VARCHAR")
                exprs.append(f"NULL::{typ}")
            elif name in ("mac", "type"):
                exprs.append(f"upper(trim({q}))")
            elif name == "seen_at":
                exprs.append(f"coalesce(TRY_CAST({q} AS TIMESTAMP), "
                             f"try_strptime({q}, '%Y-%m-%d %H:%M:%S'))")
            elif name in NUMERIC:
                exprs.append(f"TRY_CAST(nullif(trim({q}), '') AS {NUMERIC[name]})")
            else:
                exprs.append(f"nullif({q}, '')")

        con.begin()
        try:
            fid = con.execute("SELECT nextval('file_seq')").fetchone()[0]
            con.execute(f"INSERT INTO sightings (file_id, {', '.join(SIGHTING_COLS)}) "
                        f"SELECT {fid}, {', '.join(exprs)}, NULL, NULL, 'wigle' "
                        f"FROM {src} WHERE nullif(trim(\"MAC\"), '') IS NOT NULL")
            n = con.execute("SELECT count(*) FROM sightings WHERE file_id = ?", [fid]).fetchone()[0]
            con.execute("INSERT INTO files (file_id, path, sha256, format, model, app_release, imported_at, n_rows) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        [fid, str(p), digest, fmt_ver, meta.get("model"),
                         meta.get("appRelease"), datetime.now(), n])
            con.commit()
        except duckdb.Error as e:
            con.rollback()
            print(f"  error importing {p}: {e}")
            continue
        total += n
        print(f"  {n:>9,} rows  {p}  [{fmt_ver or 'no WiGLE header'}"
              f"{', ' + meta['model'] if meta.get('model') else ''}]")
    locate_ray_alerts(con)
    print(f"\nImported {total:,} rows.")
    files = con.execute("SELECT count(*) FROM files WHERE file_id >= ?", [first_new_file]).fetchone()[0]
    args.result = {"files": files, "rows": total, "digest": None}
    if (total or not networks_current(con)) and auto_build(con, args):
        args.result["digest"] = ingest_digest(con, first_new_file)
    con.close()
    if getattr(args, "notify", False) and not getattr(args, "_in_watch", False) and files:
        notify_ingest(args.result)


# --------------------------------------------------------------------------- rayhunter

RAY_LEVELS = {"informational": 0, "info": 0, "low": 1, "medium": 2, "high": 3}
RAY_LEVEL_NAMES = {0: "Informational", 1: "Low", 2: "Medium", 3: "High"}
RAY_COLORS = {0: "#888888", 1: "#e6b800", 2: "#ff7f0e", 3: "#d62728"}
RAY_MAX_GAP_S = 120  # how far (seconds) a GPS fix or route point may be from an alert


def ray_level(event_type) -> int:
    """'Low' (report v2) or {'type': 'QualitativeWarning', 'severity': 'Low'} (older reports)."""
    if isinstance(event_type, dict):
        if event_type.get("type") == "Informational":
            return 0
        event_type = event_type.get("severity", "")
    return RAY_LEVELS.get(str(event_type).lower(), 0)


def ray_name(filename: str) -> str:
    n = Path(filename).name
    for suffix in (".zip", "-gps.ndjson", ".ndjson"):
        if n.endswith(suffix):
            return n[: -len(suffix)]
    return n


def parse_ray_report(text: str):
    """Rayhunter analysis NDJSON -> (metadata, [(packet_ts, skipped_reason, events)])."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return {}, []
    meta = json.loads(lines[0])
    if not isinstance(meta, dict) or "analyzers" not in meta:
        raise ValueError("first line isn't a Rayhunter report header")
    rows = []
    for ln in lines[1:]:
        r = json.loads(ln)
        if "analysis" in r:  # report format v1
            for a in r.get("analysis") or []:
                rows.append((a.get("timestamp"), None, a.get("events") or []))
            for reason in r.get("skipped_message_reasons") or []:
                rows.append((r.get("timestamp"), reason, []))
        else:
            rows.append((r.get("packet_timestamp"), r.get("skipped_message_reason"), r.get("events") or []))
    return meta, rows


def parse_ray_gps(text: str):
    out = []
    for ln in text.splitlines():
        if not ln.strip():
            continue
        try:
            r = json.loads(ln)
            out.append((r.get("latest_packet_timestamp"), r["system_time"], float(r["lat"]), float(r["lon"])))
        except (ValueError, KeyError, TypeError):
            continue  # Rayhunter skips malformed lines too
    return out


def ray_store_report(con, name: str, fid: int, text: str, offset) -> tuple[int, int]:
    meta, rows = parse_ray_report(text)
    names = [a.get("name") or f"analyzer {i}" for i, a in enumerate(meta.get("analyzers") or [])]
    alerts, times = [], []
    for ts, reason, events in rows:
        t = epoch_or_iso(ts)
        if t:
            times.append(t)
        for i, e in enumerate(events):
            if e:
                lvl = ray_level(e.get("event_type"))
                alerts.append((name, t, RAY_LEVEL_NAMES[lvl], lvl,
                               names[i] if i < len(names) else f"analyzer {i}",
                               e.get("message"), reason is not None))
    con.execute("DELETE FROM ray_alerts WHERE recording = ?", [name])
    if alerts:
        con.executemany("INSERT INTO ray_alerts (recording, packet_ts, level, level_n, analyzer, "
                        "message, skipped) VALUES (?, ?, ?, ?, ?, ?, ?)", alerts)
    rt = meta.get("rayhunter") or {}
    prev = con.execute("SELECT clock_offset_s FROM ray_recordings WHERE name = ?", [name]).fetchone()
    con.execute("INSERT OR REPLACE INTO ray_recordings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [name, fid, meta.get("report_version"), rt.get("rayhunter_version"),
                 json.dumps(meta.get("analyzers") or []), len(rows),
                 sum(1 for r in rows if r[1] is not None),
                 min(times) if times else None, max(times) if times else None,
                 offset if offset is not None else (prev[0] if prev else None)])
    return len(rows), len(alerts)


def ray_store_gps(con, name: str, text: str) -> int:
    recs = parse_ray_gps(text)
    con.execute("DELETE FROM ray_gps WHERE recording = ?", [name])
    if recs:
        con.executemany("INSERT INTO ray_gps VALUES (?, ?, ?, ?, ?)", [
            (name, datetime.fromtimestamp(p, timezone.utc).replace(tzinfo=None) if p is not None else None,
             datetime.fromtimestamp(s, timezone.utc).replace(tzinfo=None), la, lo) for p, s, la, lo in recs])
    return len(recs)


def import_rayhunter(con, p: Path, digest: str, existing_fid, offset) -> int:
    """A Rayhunter recording: the zip from its web UI (/api/zip/NAME), or the
    NAME.ndjson analysis report and/or NAME-gps.ndjson location file."""
    files: dict[str, str] = {}
    if p.name.lower().endswith(".zip"):
        with zipfile.ZipFile(p) as z:
            for m in z.namelist():
                if m.lower().endswith(".ndjson"):
                    files[Path(m).name] = z.read(m).decode("utf-8", "replace")
        if not files:
            print(f"  skip (zip has no Rayhunter .ndjson files)  {p}")
            return 0
    else:
        files[p.name] = p.read_text(encoding="utf-8", errors="replace")
    con.begin()
    try:
        fid = existing_fid or con.execute("SELECT nextval('file_seq')").fetchone()[0]
        summary = []
        for fname, text in sorted(files.items()):
            name = ray_name(fname)
            if fname.endswith("-gps.ndjson"):
                summary.append(f"{ray_store_gps(con, name, text):,} GPS fixes")
            else:
                n_rows, n_alerts = ray_store_report(con, name, fid, text, offset)
                summary.append(f"{n_rows:,} report rows, {n_alerts:,} alerts")
        if existing_fid is None:
            con.execute("INSERT INTO files (file_id, path, sha256, format, model, app_release, imported_at, n_rows) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        [fid, str(p), digest, "rayhunter", "Rayhunter", None, datetime.now(), 0])
        con.commit()
    except (ValueError, duckdb.Error) as e:
        con.rollback()
        print(f"  error importing {p}: {e}")
        return 0
    print(f"  Rayhunter {ray_name(p.name)}: {'; '.join(summary)}  {p}")
    return 0


def locate_ray_alerts(con, max_gap: float = RAY_MAX_GAP_S) -> None:
    """Give each Rayhunter alert a position. In order of preference:
    1. Rayhunter's own GPS file: a fixed location, or the fix nearest in modem time.
    2. The OUI SPY route point nearest in time, after converting modem time to
       real time (offset estimated from Rayhunter's GPS file, or set with
       ingest --ray-offset).
    Nothing is assigned if the nearest point is more than max_gap seconds away."""
    from bisect import bisect_left
    alerts = con.execute("""SELECT rowid, recording, epoch_ms(packet_ts) / 1000.0 FROM ray_alerts
                            WHERE packet_ts IS NOT NULL""").fetchall()
    if not alerts:
        return
    offsets = {n: o for n, o in con.execute("SELECT name, clock_offset_s FROM ray_recordings").fetchall()}
    gps: dict[str, list] = {}
    for rec, pt, st, la, lo in con.execute(
            "SELECT recording, epoch_ms(packet_ts) / 1000.0, epoch_ms(system_ts) / 1000.0, lat, lon "
            "FROM ray_gps ORDER BY recording, packet_ts NULLS FIRST").fetchall():
        gps.setdefault(rec, []).append((pt, st, la, lo))
    route = con.execute("SELECT epoch_ms(ts) / 1000.0, lat, lon FROM tracks "
                        "WHERE ts IS NOT NULL ORDER BY ts").fetchall()
    route_t = [r[0] for r in route]

    def nearest(ts_list, t):
        i = bisect_left(ts_list, t)
        best = None
        for j in (i - 1, i):
            if 0 <= j < len(ts_list) and (best is None or abs(ts_list[j] - t) < abs(ts_list[best] - t)):
                best = j
        return best

    updates = []
    for rowid, rec, t in alerts:
        fixes = gps.get(rec, [])
        loc = None
        timed = [f for f in fixes if f[0] is not None]
        if fixes and not timed:  # fixed mode: one location for the whole recording
            loc = (fixes[0][2], fixes[0][3], "rayhunter-fixed", 0.0)
        elif timed:
            j = nearest([f[0] for f in timed], t)
            gap = abs(timed[j][0] - t)
            if gap <= max_gap:
                loc = (timed[j][2], timed[j][3], "rayhunter-gps", gap)
        if loc is None and route_t:
            off = offsets.get(rec)
            if off is None and timed:
                off = statistics.median(f[1] - f[0] for f in timed)
            wall = t + (off or 0.0)
            j = nearest(route_t, wall)
            gap = abs(route_t[j] - wall)
            if gap <= max_gap:
                loc = (route[j][1], route[j][2], "route", gap)
        off = offsets.get(rec)
        if off is None and timed:
            off = statistics.median(f[1] - f[0] for f in timed)
        real = datetime.fromtimestamp(t + (off or 0.0), timezone.utc).replace(tzinfo=None)
        updates.append((rowid, *(loc or (None, None, None, None)), real))
    con.execute("CREATE OR REPLACE TEMP TABLE ray_loc "
                "(rid BIGINT, lat DOUBLE, lon DOUBLE, src VARCHAR, gap DOUBLE, real_ts TIMESTAMP)")
    con.executemany("INSERT INTO ray_loc VALUES (?, ?, ?, ?, ?, ?)", updates)
    con.execute("""UPDATE ray_alerts SET lat = l.lat, lon = l.lon, loc_source = l.src, loc_gap_s = l.gap,
                          real_ts = l.real_ts
                   FROM ray_loc l WHERE ray_alerts.rowid = l.rid""")


def add_ray_layer(con, m, args) -> None:
    import folium
    if getattr(args, "no_ray", False):
        return
    min_level = RAY_LEVELS.get(str(getattr(args, "ray_level", "low")).lower(), 1)
    rows = con.execute("""SELECT recording, coalesce(real_ts, packet_ts), level, level_n, analyzer, message, skipped,
                                 lat, lon, loc_source, loc_gap_s
                          FROM ray_alerts WHERE lat IS NOT NULL AND level_n >= ?
                          ORDER BY packet_ts""", [min_level]).fetchall()
    zones = getattr(args, "zones", []) or []
    shown = []
    for r in rows:
        la, lo = r[7], r[8]
        if any((k == "out" and metres(la, lo, zl, zo) <= rad) or (k == "in" and metres(la, lo, zl, zo) > rad)
               for k, zl, zo, rad in zones):
            continue
        shown.append(r)
    if not shown:
        return
    fg = folium.FeatureGroup(name=f"Rayhunter alerts ({len(shown):,})")
    for rec, ts, level, lvl, analyzer, msg, skipped, la, lo, src, gap in shown:
        body = "<br>".join([
            f"<b>Rayhunter: {html.escape(level)}</b>",
            f"<b>Analyzer:</b> {html.escape(analyzer or '')}",
            f"<b>Message:</b> {html.escape(msg or '')}",
            f"<b>Time (UTC):</b> {html.escape(fmt(ts))}",
            f"<b>Recording:</b> {html.escape(rec)}",
            f"<b>Located by:</b> {html.escape(src or '')}"
            + (f" ({gap:.0f} s away)" if gap else ""),
        ] + (["<i>from a packet Rayhunter couldn't fully parse</i>"] if skipped else []))
        folium.CircleMarker([la, lo], radius=8 + 2 * lvl, weight=3, color="#000000",
                            fill=True, fill_color=RAY_COLORS[lvl], fill_opacity=0.9,
                            popup=folium.Popup(body, max_width=360),
                            tooltip=html.escape(f"Rayhunter {level}: {analyzer}")).add_to(fg)
    fg.add_to(m)


# --------------------------------------------------------------------------- lookups

def fetch(url: str, dest: Path):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        dest.write_bytes(r.read())


def parse_oui(path: Path) -> list[tuple[str, str]]:
    """Wireshark 'manuf' or IEEE 'oui.csv' -> [(hex prefix, vendor)]."""
    text = path.read_text(encoding="utf-8", errors="replace")
    rows: dict[str, str] = {}
    if text.lstrip("﻿").startswith("Registry,"):
        for rec in csv.DictReader(text.lstrip("﻿").splitlines()):
            a = (rec.get("Assignment") or "").strip().upper()
            name = (rec.get("Organization Name") or "").strip()
            if a and name:
                rows[a] = name
    else:
        for line in text.splitlines():
            if not line.strip() or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            mac, _, bits = parts[0].strip().partition("/")
            hexs = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
            n = int(bits) // 4 if bits.isdigit() else 6
            name = parts[2].strip() if len(parts) > 2 and parts[2].strip() else parts[1].strip()
            if len(hexs) >= n and name:
                rows[hexs[:n]] = name
    return sorted(rows.items())


def parse_bt(path: Path) -> list[tuple[int, str]]:
    """Bluetooth SIG company_identifiers.yaml, or a CSV of id,name (id decimal or 0x hex)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    rows = {}
    if path.suffix.lower() == ".csv":
        for rec in csv.reader(text.lstrip("\ufeff").splitlines()):
            if len(rec) >= 2:
                try:
                    rows[int(rec[0], 0)] = rec[1].strip()
                except ValueError:
                    continue  # header or junk
        return sorted(rows.items())
    for m in re.finditer(r"value:\s*0x([0-9A-Fa-f]+)\s*\n\s*name:\s*(.+)", text):
        name = m.group(2).strip()
        if len(name) >= 2 and name[0] == name[-1] and name[0] in "'\"":
            name = name[1:-1]
        rows[int(m.group(1), 16)] = name.replace("''", "'")
    return sorted(rows.items())


def load_lookup(con, table: str, rows, cols: str):
    tsv = CACHE / f"{table}.tsv"
    with open(tsv, "w", encoding="utf-8") as f:
        for k, v in rows:
            f.write(f"{k}\t{str(v).replace(chr(9), ' ')}\n")
    con.execute(f"DELETE FROM {table}")
    con.execute(f"INSERT INTO {table} SELECT DISTINCT * FROM read_csv({sql_str(tsv)}, "
                f"delim='\t', header=false, quote='', columns={cols})")


def cmd_lookups(args):
    CACHE.mkdir(parents=True, exist_ok=True)
    con = connect(args.db)

    oui: dict[str, str] = {}
    if args.oui_file:
        for f in args.oui_file:
            rows = parse_oui(Path(f).expanduser())
            oui.update(rows)
            print(f"  {len(rows):>9,} OUI prefixes      {f}")
    else:
        for url, name in OUI_SOURCES:
            try:
                fetch(url, CACHE / name)
                rows = parse_oui(CACHE / name)
                oui.update(rows)
                print(f"  {len(rows):>9,} OUI prefixes      {url}")
                break
            except Exception as e:  # noqa: BLE001
                print(f"  couldn't fetch {url}: {e}")
    if oui:
        load_lookup(con, "oui", sorted(oui.items()), "{'prefix': 'VARCHAR', 'vendor': 'VARCHAR'}")
        print(f"  {len(oui):>9,} OUI prefixes loaded in total")

    bt: dict[int, str] = {}
    if args.bt_file:
        for f in args.bt_file:
            rows = parse_bt(Path(f).expanduser())
            bt.update(rows)
            print(f"  {len(rows):>9,} Bluetooth company IDs  {f}")
    else:
        try:
            fetch(BT_COMPANY_URL, CACHE / "company_identifiers.yaml")
            rows = parse_bt(CACHE / "company_identifiers.yaml")
            bt.update(rows)
            print(f"  {len(rows):>9,} Bluetooth company IDs  {BT_COMPANY_URL}")
        except Exception as e:  # noqa: BLE001
            print(f"  couldn't fetch {BT_COMPANY_URL}: {e}")
    if bt:
        load_lookup(con, "bt_company", sorted(bt.items()), "{'id': 'INTEGER', 'name': 'VARCHAR'}")

    print("Done.")
    if has_networks(con):
        auto_build(con, args)



# --------------------------------------------------------------------------- signatures

# Rules wd.py can match against wardrive data. Others (service UUIDs, manufacturer
# data, probe requests) need fields that WiGLE-style logs don't carry; they are
# stored but not matched.
MATCHED_RULES = {
    "OUI": "MAC prefix (any device)",
    "BEACON": "MAC prefix (Wi-Fi access points)",
    "CID": "Bluetooth company ID",
    "NAME": "name contains",
    "PFX": "name starts with",
    "PAT": "name pattern (# = any one character)",
    "EXACT": "name equals",
    "REGEX": "name regular expression",
    "SVC": "advertised 16-bit service UUID",
    "UUID": "advertised 128-bit service UUID",
    "SVCRANGE": "advertised service UUID in a range",
}


BT_BASE_UUID = "00001000800000805F9B34FB"


def norm_svc(value) -> str | None:
    """Service UUID -> 4 hex digits for SIG-base UUIDs, else 32 hex digits."""
    v = re.sub(r"[^0-9A-Fa-f]", "", str(value).lower().removeprefix("0x")).upper()
    if not v:
        return None
    if len(v) == 32 and v.endswith(BT_BASE_UUID) and v.startswith("0000"):
        return v[4:8]
    if len(v) <= 4:
        return v.zfill(4)
    if len(v) <= 8:
        return v.zfill(8)
    return v


def norm_rule(rule: str, value: str, hex_cid: bool):
    rule = rule.strip().upper()
    value = str(value).strip()
    if rule in ("SVC", "UUID"):
        value = norm_svc(value)
        return (rule, value) if value else None
    if rule == "SVCRANGE":  # "lo-hi", decimal or 0x hex
        try:
            lo, hi = (int(x.strip(), 0) for x in value.split("-", 1))
        except ValueError:
            return None
        return rule, f"{lo}-{hi}"
    if rule in ("OUI", "BEACON", "PROBE"):
        value = re.sub(r"[^0-9A-Fa-f]", "", value).upper()
        if len(value) < 6:
            return None
    elif rule == "PAT":  # '#' = any one character; stored as a regex
        value = re.escape(value).replace("\\#", ".").replace("#", ".")
    elif rule == "CID":
        try:
            value = str(int(value, 16) if hex_cid and not value.lower().startswith("0x")
                        else int(value, 0))
        except ValueError:
            return None
    return rule, value


def parse_signatures(path: Path, source: str, category: str | None):
    """-> list of (source, family, category, rule, value, descr)."""
    text = path.read_text(encoding="utf-8", errors="replace").lstrip("﻿")
    out = []
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        lib = data.get("library") if isinstance(data, dict) else data
        if not isinstance(lib, list):
            raise ValueError("no 'library' list (expected OUI SPY's library.json)")
        for fam in lib:
            label = fam.get("label") or fam.get("key")
            cat = (fam.get("meta") or {}).get("Category") or category or str(fam.get("key", "")).title()
            for r in fam.get("rows", []):
                n = norm_rule(r.get("t", ""), r.get("id", ""), hex_cid=True)
                if n:
                    out.append((source, label, cat, n[0], n[1], r.get("d")))
        return out

    recs = list(csv.DictReader(text.splitlines()))
    if not recs:
        return out
    keys = {k.strip().lower(): k for k in recs[0]}
    if "oui" in keys:  # e.g. nite-oui-collection: Vendor,OUI
        vk = keys.get("vendor") or keys.get("name") or keys.get("family")
        for rec in recs:
            n = norm_rule("OUI", rec.get(keys["oui"], ""), hex_cid=False)
            if n:
                fam = (rec.get(vk) or "").strip() if vk else path.stem
                out.append((source, fam or path.stem, category or path.stem, *n, None))
    elif {"rule", "value"} <= set(keys):  # generic: rule,value,family[,category,descr]
        for rec in recs:
            n = norm_rule(rec.get(keys["rule"], ""), rec.get(keys["value"], ""), hex_cid=False)
            if n:
                fam = rec.get(keys.get("family", ""), "") or path.stem
                cat = rec.get(keys.get("category", ""), "") or category or path.stem
                out.append((source, fam, cat, *n, rec.get(keys.get("descr", "")) or None))
    else:
        raise ValueError("CSV needs an OUI column (with Vendor), or rule,value[,family,category,descr]")
    return out


def cmd_signatures(args):
    con = connect(args.db)
    if args.action == "add":
        for f in args.files:
            path = Path(f).expanduser()
            source = args.source or path.stem
            try:
                rows = parse_signatures(path, source, args.category)
            except (OSError, ValueError) as e:
                print(f"  error reading {path}: {e}")
                continue
            con.execute("DELETE FROM signatures WHERE source = ?", [source])
            if rows:
                con.executemany("INSERT INTO signatures VALUES (?, ?, ?, ?, ?, ?)", rows)
            usable = sum(r[3] in MATCHED_RULES for r in rows)
            print(f"  {len(rows):>5} rules ({usable} matchable)  source '{source}'  {path}")
        if has_networks(con):
            auto_build(con, args)
    elif args.action == "clear":
        if args.source:
            con.execute("DELETE FROM signatures WHERE source = ?", [args.source])
        else:
            con.execute("DELETE FROM signatures")
        print("Cleared.")
        if has_networks(con):
            auto_build(con, args)
    print_table(con, "signature sources", f"""
        SELECT source, count(DISTINCT family) AS families, count(*) AS rules,
               count(*) FILTER (WHERE rule IN ({",".join(sql_str(r) for r in MATCHED_RULES)})) AS matchable,
               string_agg(DISTINCT rule, ' ' ORDER BY rule) AS rule_types
        FROM signatures GROUP BY source ORDER BY source""")


TAG_SQL = """
CREATE OR REPLACE TABLE networks AS
WITH n AS (
    SELECT type, mac, ssid, mfgr_id,
           upper(regexp_replace(mac, '[^0-9A-Fa-f]', '', 'g')) AS machex
    FROM networks
),
g AS (SELECT DISTINCT family, category, rule, value FROM signatures),
m AS (
    SELECT n.type, n.mac, g.family, g.category FROM n JOIN g
      ON g.rule IN ('OUI', 'BEACON') AND length(g.value) IN (6, 7, 9)
     AND g.value = substr(n.machex, 1, length(g.value))
     AND (g.rule = 'OUI' OR n.type = 'WIFI')
    UNION ALL
    SELECT n.type, n.mac, g.family, g.category FROM n JOIN g
      ON g.rule = 'CID' AND n.mfgr_id = TRY_CAST(g.value AS INTEGER)
    UNION ALL
    SELECT n.type, n.mac, g.family, g.category FROM n JOIN g
      ON n.ssid IS NOT NULL AND (
            (g.rule = 'NAME' AND contains(lower(n.ssid), lower(g.value)))
         OR (g.rule = 'PFX'  AND starts_with(lower(n.ssid), lower(g.value)))
         OR (g.rule = 'PAT'  AND regexp_full_match(n.ssid, g.value))
         OR (g.rule = 'EXACT' AND lower(n.ssid) = lower(g.value))
         OR (g.rule = 'REGEX' AND regexp_full_match(n.ssid, g.value)))
    UNION ALL
    SELECT n.type, n.mac, g.family, g.category
    FROM n JOIN device_svc d ON d.type = n.type AND d.mac = n.mac
    JOIN g ON (g.rule IN ('SVC', 'UUID') AND g.value = d.svc)
           OR (g.rule = 'SVCRANGE' AND d.svc16 BETWEEN
                   TRY_CAST(split_part(g.value, '-', 1) AS INTEGER) AND
                   TRY_CAST(split_part(g.value, '-', 2) AS INTEGER))
),
m1 AS (  -- one tag per family, whatever its capitalisation in each list
    SELECT type, mac, max(family) AS family, max(category) AS category
    FROM m GROUP BY type, mac, lower(family)
),
t AS (
    SELECT type, mac,
           list(DISTINCT family ORDER BY family)     AS tags,
           list(DISTINCT category ORDER BY category) FILTER (WHERE category IS NOT NULL) AS tag_categories
    FROM m1 GROUP BY type, mac
)
SELECT nw.*, t.tags, t.tag_categories
FROM networks nw LEFT JOIN t ON t.type = nw.type AND t.mac = nw.mac
"""

# --------------------------------------------------------------------------- update-lists

LISTS = CACHE / "lists"
UA = f"wd.py/{__version__} (personal wardrive analysis)"
IEEE_FILES = [
    ("IEEE MA-L (oui.csv)", "https://standards-oui.ieee.org/oui/oui.csv", "ieee-oui.csv"),
    ("IEEE MA-M (mam.csv)", "https://standards-oui.ieee.org/oui28/mam.csv", "ieee-mam.csv"),
    ("IEEE MA-S (oui36.csv)", "https://standards-oui.ieee.org/oui36/oui36.csv", "ieee-oui36.csv"),
]
SIG_BASE = "https://bitbucket.org/bluetooth-SIG/public/raw/main/assigned_numbers/"
BT_UUID_FILES = [SIG_BASE + "uuids/service_uuids.yaml", SIG_BASE + "uuids/member_uuids.yaml"]
OUISPY_APP_REPO = "colonelpanichacks/oui-spy-recon-app"
APK_LIBRARY = "assets/flutter_assets/assets/library.json"
OUI_RE = re.compile(r"^\s*([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){2})\s*$")


def fetch_bytes(url: str, timeout: int = 120) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def repo_files(repo: str, want) -> dict[str, str]:
    """Text files from a GitHub repo's default branch, read from its tarball
    in memory (nothing is extracted to disk). want(path) picks the files."""
    data = fetch_bytes(f"https://codeload.github.com/{repo}/tar.gz/HEAD")
    out = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
            if want(rel):
                out[rel] = tf.extractfile(m).read().decode("utf-8", errors="replace")
    return out


def md_code_block_ouis(text: str) -> list[str]:
    """OUIs listed one per line inside ``` fenced blocks of a Markdown file."""
    ouis, inside = [], False
    for line in text.splitlines():
        if line.strip().startswith("```"):
            inside = not inside
            continue
        m = OUI_RE.match(line) if inside else None
        if m:
            ouis.append(m.group(1))
    return ouis


DROP_WORDS = re.compile(r"removed|nope|false positive|disputed|\bweak\b", re.I)
SOFT_WORDS = re.compile(r"possible|verifying|testing|\blow\b|plausible|unsure|conflict", re.I)


def md_table_ouis(text: str) -> dict[str, tuple[bool, str]]:
    """OUIs from Markdown table rows -> {oui: (confirmed, notes)}. Rows marked
    removed / false positive / weak are dropped; tentative ones are unconfirmed.
    A prefix listed more than once keeps its most confident entry."""
    out: dict[str, tuple[bool, str]] = {}
    for line in text.splitlines():
        m = re.match(r"^\s*\|\s*`([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){2})`\s*\|(.*)$", line)
        if not m:
            continue
        notes = " ".join(c.strip() for c in m.group(2).split("|") if c.strip())
        key = m.group(1).lower()
        if DROP_WORDS.search(notes):
            if key in out and not out[key][0]:
                del out[key]  # a removal outranks a tentative listing, not a confirmed one
            continue
        confirmed = not SOFT_WORDS.search(notes)
        if key not in out or (confirmed and not out[key][0]):
            out[key] = (confirmed, notes or "tested")
    return out


def md_section(text: str, heading: str) -> str:
    """Body of a '### heading' section, up to the next heading or rule."""
    m = re.search(rf"^#+\s*{re.escape(heading)}\s*$(.*?)(?=^#+\s|^---\s*$|\Z)",
                  text, re.M | re.S | re.I)
    return m.group(1) if m else ""


def py_constants(text: str) -> dict:
    """Module-level literal constants from Python source, read with ast (never run).
    re.compile("...") becomes ("regex", "...")."""
    def lit(node):
        if (isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "compile"
                and node.args):
            return ("regex", ast.literal_eval(node.args[0]))
        if isinstance(node, (ast.Tuple, ast.List)):
            return [lit(e) for e in node.elts]
        return ast.literal_eval(node)
    out = {}
    for node in ast.parse(text).body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)):
            try:
                out[node.targets[0].id] = lit(node.value)
            except (ValueError, TypeError, SyntaxError):
                pass
    return out


def rule_rows(source, family, category, items):
    """items: [(rule, value, descr)] -> normalised signature rows."""
    rows = []
    for rule, value, descr in items:
        n = norm_rule(rule, value, hex_cid=False)
        if n:
            rows.append((source, family, category, n[0], n[1], descr))
    return rows


def src_nite() -> dict[str, list]:
    files = repo_files("nitekry/nite-oui-collection",
                       lambda r: r.startswith("groups/") and r.lower().endswith((".csv", ".md")))
    out: dict[str, list] = {}
    for rel, text in sorted(files.items()):
        group = rel.split("/")[1] if rel.count("/") >= 2 else "misc"
        category = {"le": "Law enforcement", "privacy_invaders": "Privacy invaders",
                    "flockers": "ALPR"}.get(group, group.replace("_", " ").capitalize())
        if rel.lower().endswith(".csv"):
            recs = list(csv.DictReader(text.lstrip("﻿").splitlines()))
            keys = {k.strip().lower(): k for k in (recs[0] if recs else {})}
            if "oui" not in keys:
                continue
            vk = keys.get("vendor") or keys.get("name")
            for rec in recs:
                fam = (rec.get(vk) or "").strip() if vk else Path(rel).stem
                out.setdefault(f"nite:{group}", []).extend(rule_rows(
                    f"nite:{group}", fam or Path(rel).stem, category,
                    [("OUI", rec.get(keys["oui"], ""), Path(rel).name)]))
        elif group == "flockers":
            # Only tables of tested prefixes. flock.md's code-block list is a large,
            # untested WiGLE scrape that would tag many ordinary devices.
            for o, (confirmed, notes) in md_table_ouis(text).items():
                fam = "Flock Safety" if confirmed else "Flock Safety (unconfirmed)"
                out.setdefault("nite:flockers", []).extend(rule_rows(
                    "nite:flockers", fam, "ALPR", [("OUI", o, f"{Path(rel).name}: {notes}")]))
    return out


def src_flock_you() -> dict[str, list]:
    files = repo_files("colonelpanichacks/flock-you", lambda r: r in (
        "datasets/NitekryDPaul_wifi_ouis.md", "datasets/firmware_derived_signatures.md",
        "api/flockyou_ble.py"))
    rows = []
    if t := files.get("datasets/NitekryDPaul_wifi_ouis.md"):
        rows += rule_rows("flock-you", "Flock Safety", "ALPR",
                          [("OUI", o, "community OUI list") for o in md_code_block_ouis(t)])
    if t := files.get("datasets/firmware_derived_signatures.md"):
        # Only the vendor's own OUI: the generic Qualcomm default MAC would match
        # far more than Flock cameras.
        for oui, vendor in re.findall(r"\|\s*`([0-9a-fA-F:]{8})`\s*\|\s*([^|]+?)\s*\|",
                                      md_section(t, "OUIs")):
            if "flock" in vendor.lower():
                rows += rule_rows("flock-you", "Flock Safety", "ALPR",
                                  [("BEACON", oui, "firmware-derived: Flock's own OUI")])
        for pat in re.findall(r"\|\s*`([^`]+)`\s*\|", md_section(t, "SSID patterns")):
            if re.search(r"X{2,}", pat):
                rows += rule_rows("flock-you", "Flock Safety", "ALPR",
                                  [("PAT", re.sub(r"X", "#", pat), "firmware-derived SoftAP SSID")])
            elif re.fullmatch(r"[\w-]+", pat):
                rows += rule_rows("flock-you", "Flock Safety", "ALPR",
                                  [("EXACT", pat, "firmware-derived SSID")])
    if t := files.get("api/flockyou_ble.py"):
        c = py_constants(t)
        fam_pen = "Flock Safety (Penguin battery)"
        for item in c.get("BLE_COMPLETE_NAME_PATTERNS") or []:
            if isinstance(item, tuple) and item[0] == "regex":
                rows += rule_rows("flock-you", fam_pen, "ALPR",
                                  [("REGEX", item[1].lstrip("^").rstrip("$"), "BLE name")])
            elif isinstance(item, str):
                rows += rule_rows("flock-you", fam_pen, "ALPR", [("EXACT", item, "BLE name")])
        for cid, descr in (c.get("BLE_MFG_COMPANY_IDS") or {}).items():
            rows += rule_rows("flock-you", fam_pen, "ALPR", [("CID", str(cid), descr)])
        if u := c.get("FLOCK_ACCESSORY_GATT_SERVICE_UUID"):
            rows += rule_rows("flock-you", "Flock Safety", "ALPR",
                              [("UUID", u, "Flock accessory GATT service")])
        rng = c.get("RAVEN_GATT_SERVICE_RANGE")
        if isinstance(rng, (list, tuple)) and len(rng) == 2:
            rows += rule_rows("flock-you", "Raven (ShotSpotter)", "Gunshot detection",
                              [("SVCRANGE", f"{rng[0]}-{rng[1]}", "Raven GATT services")])
        # CLASSIC_BT_DEVICE_NAMES ("Android", ...) is deliberately not used: far too generic.
    return {"flock-you": rows}


def src_ouispy_library(local_apk: str | None, skip_apk: bool) -> dict[str, list]:
    LISTS.mkdir(parents=True, exist_ok=True)
    if local_apk:
        with zipfile.ZipFile(Path(local_apk).expanduser()) as z:
            lib = LISTS / "oui-spy-library-local.json"
            lib.write_bytes(z.read(APK_LIBRARY))
    else:
        rel = json.loads(fetch_bytes(f"https://api.github.com/repos/{OUISPY_APP_REPO}/releases/latest"))
        tag = re.sub(r"[^\w.+-]", "_", rel.get("tag_name") or "latest")
        lib = LISTS / f"oui-spy-library-{tag}.json"
        if not lib.exists():
            if skip_apk:
                raise RuntimeError(f"new release {tag}; skipped (--skip-apk)")
            asset = next((a for a in rel.get("assets", []) if a["name"].lower().endswith(".apk")), None)
            if not asset:
                raise RuntimeError(f"no APK in release {tag}")
            print(f"    downloading {asset['name']} ({asset.get('size', 0) / 1e6:.0f} MB) "
                  "for its signature library...")
            apk = LISTS / "oui-spy.apk"
            req = urllib.request.Request(asset["browser_download_url"], headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=600) as r, open(apk, "wb") as f:
                while chunk := r.read(1 << 20):
                    f.write(chunk)
            try:
                with zipfile.ZipFile(apk) as z:
                    lib.write_bytes(z.read(APK_LIBRARY))
            finally:
                apk.unlink(missing_ok=True)
    return {"oui-spy-library": parse_signatures(lib, "oui-spy-library", None)}


def replace_signatures(con, source: str, rows: list) -> None:
    con.execute("DELETE FROM signatures WHERE source = ?", [source])
    if rows:
        con.executemany("INSERT INTO signatures VALUES (?, ?, ?, ?, ?, ?)", sorted(set(rows)))


def cmd_update_lists(args):
    con = connect(args.db)
    LISTS.mkdir(parents=True, exist_ok=True)
    only = {x.strip() for x in args.only.split(",")} if args.only else None
    want = lambda name: only is None or name in only  # noqa: E731
    report = []

    def attempt(label, fn):
        try:
            return fn()
        except Exception as e:  # noqa: BLE001 - one source failing must not stop the rest
            report.append((label, "FAILED (kept previous data)", f"{type(e).__name__}: {e}"[:70]))
            return None

    # Vendor names: Wireshark manuf first, IEEE registries on top (full, official names).
    if want("vendors"):
        oui: dict[str, str] = {}
        for label, url, name in [("Wireshark manuf", OUI_SOURCES[0][0], "manuf")] + IEEE_FILES:
            def get(url=url, name=name):
                (LISTS / name).write_bytes(fetch_bytes(url))
                return parse_oui(LISTS / name)
            rows = attempt(label, get)
            if rows:
                oui.update(rows)
                report.append((label, "ok", f"{len(rows):,} prefixes"))
        if oui:
            load_lookup(con, "oui", sorted(oui.items()), "{'prefix': 'VARCHAR', 'vendor': 'VARCHAR'}")

    if want("bluetooth"):
        def get_cids():
            (LISTS / "company_identifiers.yaml").write_bytes(fetch_bytes(BT_COMPANY_URL))
            return parse_bt(LISTS / "company_identifiers.yaml")
        if rows := attempt("Bluetooth SIG company IDs", get_cids):
            load_lookup(con, "bt_company", rows, "{'id': 'INTEGER', 'name': 'VARCHAR'}")
            report.append(("Bluetooth SIG company IDs", "ok", f"{len(rows):,} IDs"))
        uuids: dict[int, str] = {}
        for url in BT_UUID_FILES:
            label = "Bluetooth SIG " + url.rsplit("/", 1)[1]
            text = attempt(label, lambda url=url: fetch_bytes(url).decode("utf-8", "replace"))
            if text:
                found = {int(u, 16): n.strip().strip("'\"") for u, n in re.findall(
                    r"uuid:\s*0x([0-9A-Fa-f]+)\s*\n\s*name:\s*(.+)", text)}
                uuids.update(found)
                report.append((label, "ok", f"{len(found):,} UUIDs"))
        if uuids:
            load_lookup(con, "bt_uuid", sorted(uuids.items()), "{'uuid16': 'INTEGER', 'name': 'VARCHAR'}")

    sig_sources = [("nite", "nite-oui-collection", src_nite),
                   ("flock-you", "flock-you", src_flock_you),
                   ("oui-spy", "OUI SPY app library",
                    lambda: src_ouispy_library(args.apk, args.skip_apk))]
    for key, label, fn in sig_sources:
        if not want(key):
            continue
        result = attempt(label, fn)
        for source, rows in (result or {}).items():
            if rows:
                replace_signatures(con, source, rows)
                report.append((f"{label} [{source}]", "ok", f"{len(rows):,} rules"))
            else:
                report.append((f"{label} [{source}]", "EMPTY (kept previous data)",
                               "format may have changed"))

    print("\n== update-lists ==")
    w = max(len(r[0]) for r in report) if report else 10
    for label, status, detail in report:
        print(f"  {label.ljust(w)}  {status:<28} {detail}")
    if has_networks(con):
        auto_build(con, args)


# --------------------------------------------------------------------------- build

BUILD_DEFAULTS = {"max_accuracy": 50.0, "rssi_window": 15.0}


def sec_family(expr: str) -> str:
    """Broad security family of a security label: 'open', 'WEP', 'password', 'enterprise'.
    WPA versions are lumped together because one network's radios (and different apps)
    often report them differently; OWE counts as open (OWE transition pairs an open BSSID
    with an OWE one under the same name)."""
    return f"""CASE WHEN {expr} IN ('Open', 'OWE (Enhanced Open)') THEN 'open'
                WHEN {expr} = 'WEP' THEN 'WEP'
                WHEN {expr} = 'Enterprise' THEN 'enterprise'
                WHEN {expr} IN ('WPA (legacy)', 'WPA2-Personal', 'WPA2/WPA3 transition',
                                'WPA3-Personal') THEN 'password' END"""


def km_between(la1, lo1, la2, lo2) -> str:
    return (f"(6371 * 2 * asin(sqrt(pow(sin(radians({la2} - {la1}) / 2), 2) + cos(radians({la1})) "
            f"* cos(radians({la2})) * pow(sin(radians({lo2} - {lo1}) / 2), 2))))")


# After BUILD_SQL and TAG_SQL: how many drives each device was on and how far apart, whether a
# same-named network with another kind of security sits nearby, and SSID/security changes.
# A "drive" is an OUI SPY session, or a calendar day for logs without one.
HISTORY_SQL = """
CREATE OR REPLACE TEMP TABLE x_drive AS
SELECT type, mac, coalesce(session, strftime(seen_at, '%Y-%m-%d')) AS drive,
       avg(lat) AS la, avg(lon) AS lo, min(seen_at) AS t0,
       min(lat) AS la0, max(lat) AS la1, min(lon) AS lo0, max(lon) AS lo1
FROM sightings
WHERE lat IS NOT NULL AND lon IS NOT NULL AND NOT (lat = 0 AND lon = 0)
  AND (acc_m IS NULL OR acc_m <= {max_acc})
GROUP BY ALL;

CREATE OR REPLACE TEMP TABLE x_latest AS            -- the drive that started last
SELECT drive FROM x_drive ORDER BY t0 DESC LIMIT 1; -- (located rows only: a bench test isn't one)

CREATE OR REPLACE TEMP TABLE x_places AS
SELECT type, mac, count(*) AS drives, count(DISTINCT CAST(t0 AS DATE)) AS drive_days,
       round({spread}, 2) AS spread_km, round(max({travel}), 2) AS travel_km,
       arg_min(drive, t0) AS first_drive
FROM x_drive GROUP BY ALL;

CREATE OR REPLACE TEMP TABLE x_hist AS            -- names and security families, oldest first
WITH a AS (SELECT a.mac, nullif(trim(a.ssid), '') AS ssid, {sec_fam_raw} AS fam, a.seen_at
           FROM sightings a WHERE a.type = 'WIFI'),
n AS (SELECT mac, list(ssid ORDER BY t) AS ssids FROM
        (SELECT mac, ssid, min(seen_at) AS t FROM a WHERE ssid IS NOT NULL GROUP BY ALL) GROUP BY mac),
f AS (SELECT mac, list(fam ORDER BY t) AS fams FROM
        (SELECT mac, fam, min(seen_at) AS t FROM a WHERE fam IS NOT NULL GROUP BY ALL) GROUP BY mac)
SELECT coalesce(n.mac, f.mac) AS mac, n.ssids, f.fams FROM n FULL JOIN f ON f.mac = n.mac;

CREATE OR REPLACE TEMP TABLE x_twin AS
WITH w AS (SELECT mac, ssid, {sec_fam_net} AS fam, est_lat AS la, est_lon AS lo
           FROM networks WHERE type = 'WIFI' AND ssid IS NOT NULL AND est_lat IS NOT NULL)
SELECT a.mac, list(DISTINCT b.fam ORDER BY b.fam) AS twin_with
FROM w a JOIN w b ON a.ssid = b.ssid AND a.mac <> b.mac AND a.fam <> b.fam
                 AND abs(a.la - b.la) < 0.003 AND abs(a.lo - b.lo) < 0.015   -- >300 m up to ~80 deg
WHERE {pair_km} <= 0.3
GROUP BY a.mac;

CREATE OR REPLACE TABLE networks AS
SELECT n.*, coalesce(p.drives, 0) AS drives, p.drive_days, p.spread_km, p.travel_km,
       (p.first_drive IS NOT NULL AND p.first_drive = (SELECT drive FROM x_latest)) AS is_new,
       CASE WHEN len(h.ssids) > 1 THEN h.ssids END AS ssid_history,
       CASE WHEN len(h.fams) > 1 THEN h.fams END AS security_history,
       t.twin_with
FROM networks n
LEFT JOIN x_places p USING (type, mac)
LEFT JOIN x_hist h ON n.type = 'WIFI' AND h.mac = n.mac
LEFT JOIN x_twin t ON n.type = 'WIFI' AND t.mac = n.mac;
"""


def history_sql(max_acc: float) -> str:
    return HISTORY_SQL.format(
        max_acc=float(max_acc),
        spread=km_between("min(la)", "min(lo)", "max(la)", "max(lo)"),
        travel=km_between("la0", "lo0", "la1", "lo1"),
        sec_fam_raw=sec_family("(" + SECURITY_CASE.strip() + ")"),
        sec_fam_net=sec_family("security"),
        pair_km=km_between("a.la", "a.lo", "b.la", "b.lo"))


def build_settings(con) -> dict:
    """The settings of the last explicit `build`, so automatic rebuilds keep them."""
    out = dict(BUILD_DEFAULTS)
    for name, value in con.execute("SELECT name, value FROM saved WHERE kind = 'setting'").fetchall():
        if name in out:
            try:
                out[name] = float(value)
            except ValueError:
                pass
    return out


def do_build(con, max_accuracy: float, rssi_window: float) -> None:
    locate_by_route(con)
    con.execute(BUILD_SQL.format(max_acc=float(max_accuracy), window=float(rssi_window),
                                 security=SECURITY_CASE, band=BAND_CASE, cod=COD_CASE))
    con.execute(TAG_SQL)
    con.execute(history_sql(max_accuracy))
    apply_cameras(con)
    locate_ray_alerts(con)
    print_table(con, "networks built", """
        SELECT type, count(*) AS devices, count(est_lat) AS located,
               count(vendor) AS with_vendor, count(tags) AS tagged
        FROM networks GROUP BY type ORDER BY devices DESC""")
    if not con.execute("SELECT count(*) FROM oui").fetchone()[0]:
        print("\n(No OUI data loaded, so vendor is empty. Run `python wd.py lookups` once.)")


def auto_build(con, args, reason: str = "") -> None:
    """Rebuild `networks` after something changed it, unless --no-build was given."""
    if getattr(args, "no_build", False):
        print(f"\n{reason + ' ' if reason else ''}Skipped building (--no-build). Run: python wd.py build")
        return False
    if not con.execute("SELECT count(*) FROM sightings").fetchone()[0]:
        if has_networks(con):
            con.execute("DROP TABLE networks")
        return False
    print()
    do_build(con, **build_settings(con))
    return True


def cmd_build(args):
    con = connect(args.db)
    n = con.execute("SELECT count(*) FROM sightings").fetchone()[0]
    if not n:
        sys.exit("No sightings yet. Run:  python wd.py ingest <files or folder>")
    for name, value in (("max_accuracy", args.max_accuracy), ("rssi_window", args.rssi_window)):
        con.execute("INSERT OR REPLACE INTO saved VALUES ('setting', ?, ?)", [name, str(float(value))])
    do_build(con, args.max_accuracy, args.rssi_window)


# --------------------------------------------------------------------------- filter terms

SEC_WORDS = {"open": "Open", "wep": "WEP", "wpa": "WPA (legacy)", "wpa1": "WPA (legacy)",
             "wpa2": "WPA2-Personal", "wpa3": "WPA3-Personal", "transition": "WPA2/WPA3 transition",
             "mixed": "WPA2/WPA3 transition", "owe": "OWE (Enhanced Open)",
             "ent": "Enterprise", "enterprise": "Enterprise", "eap": "Enterprise", "unknown": "Unknown"}
BAND_WORDS = {"2": "2.4 GHz", "2.4": "2.4 GHz", "24": "2.4 GHz", "5": "5 GHz", "6": "6 GHz"}

# name: (SQL expression, kind, help). Kinds: text, num, date, list, enum.
FIELDS = {
    "type":    ("type", "enum", "wifi, ble or bt"),
    "ssid":    ("ssid", "text", "network or device name"),
    "sec":     ("security", "sec", "open wep wpa wpa2 wpa3 transition owe ent unknown"),
    "band":    ("band", "band", "2.4, 5 or 6"),
    "ch":      ("channel", "num", "channel number"),
    "vendor":  ("coalesce(vendor, bt_company)", "text", "maker (OUI vendor, or Bluetooth company)"),
    "rssi":    ("best_rssi", "num", "strongest signal in dBm (-40 is close, -90 is far)"),
    "seen":    ("n_sightings", "num", "number of sightings"),
    "days":    ("n_days", "num", "number of different days seen"),
    "first":   ("first_seen", "date", "first seen: 2026-12-01, today, 7d, 2w, 3m"),
    "last":    ("last_seen", "date", "last seen (same formats)"),
    "tag":     ("tags", "list", "signature tag, e.g. flock, axon"),
    "session": ("sessions", "list", "OUI SPY wardrive ID, e.g. L34, or last for the latest"),
    "node":    ("nodes", "list", "board that heard it, e.g. FB98EC"),
    "class":   ("device_class", "text", "Bluetooth device class, e.g. phone, watch, hid, audio, car"),
    "mac":     ("mac", "text", "address, or part of one"),
    "cid":     ("mfgr_id", "num", "Bluetooth company ID (decimal or 0x hex)"),
    "svc":     (None, "svc", "advertised Bluetooth service UUID, e.g. fffa"),
    "near":    (None, "near", "LAT,LON,METRES or PLACE,METRES (see `save place`)"),
    "drives":  ("drives", "num", "number of drives it was on (OUI SPY sessions, or days)"),
    "spread":  ("spread_km", "num", "km between the farthest places it was seen"),
    "travel":  ("travel_km", "num", "most km it stayed in range during one drive (moving with you)"),
    "camera":  ("camera_m", "num", "metres to the nearest known camera (`wd.py cameras import`); "
                                   "empty when none is within 1 km"),
}
ALIASES = {"appearance": "class", "name": "ssid", "security": "sec", "channel": "ch", "maker": "vendor",
           "sightings": "seen", "tags": "tag", "wardrive": "session", "company": "cid"}
FLAGS = {
    "wps":     ("wps", "advertises WPS"),
    "tkip":    ("tkip_only", "TKIP only (no CCMP)"),
    "hidden":  ("(type = 'WIFI' AND ssid IS NULL)", "Wi-Fi with no SSID"),
    "random":  ("coalesce(random_addr, FALSE)",
                "random address (Wi-Fi: locally administered; Bluetooth: OUI SPY's flag)"),
    "tagged":  ("tags IS NOT NULL", "matches any signature"),
    "located": ("est_lat IS NOT NULL", "has a location estimate"),
    "wifi":    ("type = 'WIFI'", "Wi-Fi only"),
    "ble":     ("type IN ('BLE', 'BT')", "Bluetooth only"),
    "new":     ("coalesce(is_new, FALSE)", "first seen on the latest drive"),
    "follower": (None, "on 3+ drives on 2+ days, and heard 1+ km apart or carried 2+ km within a drive "
                       "(possible tracker); not your own"),
    "twin":    ("twin_with IS NOT NULL",
                "a same-named Wi-Fi network with another kind of security is within 300 m"),
    "changed": ("(ssid_history IS NOT NULL OR security_history IS NOT NULL)",
                "Wi-Fi whose SSID or kind of security changed over time"),
    "mine":    (None, "matches one of your own devices (see `save mine`)"),
    "mapped":  (None, "a known camera (DeFlock / OpenStreetMap) is within 150 m of its estimated spot"),
    "unmapped": (None, "no known camera within 400 m: worth checking, and mapping if it's one"),
}
# On 3+ drives over 2+ days, and either heard 1+ km apart between drives, or carried 2+ km with
# you within one drive (heard along a whole commute, every time, it sits still on average).
FOLLOWER_SQL = ("(drives >= 3 AND coalesce(drive_days, 0) >= 2 "
                "AND (coalesce(spread_km, 0) >= 1 OR coalesce(travel_km, 0) >= 2))")
TERM_RE = re.compile(r"^(?P<f>[a-z_.0-9]+)(?P<op>=|~)(?P<v>.*)$", re.I)


def saved_get(con, kind: str, name: str):
    r = con.execute("SELECT value FROM saved WHERE kind = ? AND name = ?", [kind, name]).fetchone()
    return r[0] if r else None


def rel_date(v: str) -> str:
    v = v.strip().lower()
    if v in ("today", "now"):
        return "current_date"
    if v == "yesterday":
        return "current_date - INTERVAL 1 DAY"
    m = re.fullmatch(r"(\d+)([dwmy])", v)
    if m:
        unit = {"d": "DAY", "w": "WEEK", "m": "MONTH", "y": "YEAR"}[m.group(2)]
        return f"current_date - INTERVAL {int(m.group(1))} {unit}"
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
        return f"DATE {sql_str(v)}"
    raise ValueError(f"not a date: {v!r} (use 2026-12-01, today, yesterday, 7d, 2w, 3m, 1y)")


def range_sql(expr: str, value: str, conv) -> str:
    """'a..b', 'a..', '..b', or 'a,b,c' (any of) -> SQL condition."""
    if ".." in value:
        lo, hi = value.split("..", 1)
        parts = []
        if lo.strip():
            parts.append(f"{expr} >= {conv(lo)}")
        if hi.strip():
            parts.append(f"{expr} <= {conv(hi)}")
        return "(" + " AND ".join(parts or ["TRUE"]) + ")"
    vals = [conv(v) for v in value.split(",") if v.strip()]
    return f"{expr} IN ({', '.join(vals)})"


def num(v: str) -> str:
    return str(int(v.strip(), 0)) if re.fullmatch(r"\s*-?(0x[0-9a-f]+|\d+)\s*", v, re.I) \
        else str(float(v))


def parse_near(con, parts) -> tuple[float, float, float]:
    if parts and not re.fullmatch(r"-?\d+(\.\d+)?", parts[0]):
        place = saved_get(con, "place", parts[0])
        if not place:
            raise ValueError(f"no saved place {parts[0]!r} (add one: wd.py save place NAME LAT,LON)")
        parts = place.split(",") + list(parts[1:])
    if len(parts) not in (2, 3):
        raise ValueError("near= takes LAT,LON[,METRES] or PLACE[,METRES]")
    return float(parts[0]), float(parts[1]), float(parts[2]) if len(parts) == 3 else 500.0


def saved_terms_sql(con, kind: str, depth: int) -> str:
    """OR of every saved filter of one kind (watch, mine), or FALSE if there are none."""
    if con is None:
        return "FALSE"
    parts = []
    for (value,) in con.execute("SELECT value FROM saved WHERE kind = ? ORDER BY name", [kind]).fetchall():
        parts.append(f"({terms_sql(con, shlex.split(value), depth + 1)})")
    return "(" + " OR ".join(parts) + ")" if parts else "FALSE"


def latest_wardrive(con) -> str | None:
    if con is None:
        return None
    r = con.execute("SELECT id FROM wardrives ORDER BY start_ts DESC NULLS LAST LIMIT 1").fetchone()
    return r[0] if r else None


def no_match_hint(terms) -> str:
    """Why a filter may have matched nothing: = on a name wants the whole name."""
    for t in terms or []:
        m = TERM_RE.match(t)
        if m and m.group("op") == "=":
            f = ALIASES.get(m.group("f").lower(), m.group("f").lower())
            if f in FIELDS and FIELDS[f][1] == "text":
                return (f"Tip: {f}= matches the whole value exactly; for part of one use "
                        f"{f}~{m.group('v').split(',')[0]}")
    return ""


def did_you_mean(word: str, options) -> str:
    """'; did you mean X?' for a close match among options, else ''."""
    import difflib
    close = difflib.get_close_matches(word.lower(), sorted({o.lower() for o in options}), n=2, cutoff=0.7)
    return f"; did you mean {' or '.join(close)}?" if close else ""


MAC_WORD = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")


def term_sql(con, term: str, depth: int = 0) -> str:
    low = term.lower()
    if low == "mine":
        return saved_terms_sql(con, "mine", depth)
    if low == "follower":
        return f"({FOLLOWER_SQL} AND NOT coalesce({saved_terms_sql(con, 'mine', depth)}, FALSE))"
    if low in ("mapped", "unmapped"):
        if con is not None and not con.execute("SELECT count(*) FROM known_cameras").fetchone()[0]:
            raise ValueError(f"{low} needs the known cameras loaded first: wd.py cameras "
                             "(it shows how to get them from DeFlock / OpenStreetMap)")
        return (f"(camera_m <= {CAMERA_NEAR_M})" if low == "mapped"
                else f"(camera_m IS NULL OR camera_m > {CAMERA_FAR_M})")
    if low in FLAGS:
        return FLAGS[low][0]
    if MAC_WORD.fullmatch(term):                    # a bare address means mac=ADDRESS
        term = "mac=" + term.replace("-", ":")
    m = TERM_RE.match(term)
    if not m:
        raise ValueError(f"don't understand {term!r}" + (did_you_mean(term, FLAGS)
                         or "; filter words look like field=value, field~text or a flag such as hidden"))
    f, op, v = m.group("f").lower(), m.group("op"), m.group("v")
    f = ALIASES.get(f, f)
    if f not in FIELDS:
        raise ValueError(f"unknown field {f!r} in {term!r}" + did_you_mean(f, [*FIELDS, *ALIASES]))
    expr, kind, _ = FIELDS[f]
    vals = [x.strip() for x in v.split(",") if x.strip()]
    if not vals and kind != "near":
        raise ValueError(f"no value in {term!r}")

    if kind == "enum" and f == "type" and op == "=":
        known = {"wifi", "ble", "bt"}
        with contextlib.suppress(duckdb.Error):     # no networks table yet: the usual three
            known |= {t for (t,) in con.execute(
                "SELECT DISTINCT lower(type) FROM networks WHERE type IS NOT NULL").fetchall()}
        bad = [x for x in vals if x.lower() not in known]
        if bad:
            raise ValueError(f"type= takes {', '.join(sorted(known))}; not {bad[0]!r}" + did_you_mean(bad[0], known))
    if kind in ("text", "enum"):
        if op == "~":
            return "(" + " OR ".join(f"{expr} ILIKE {sql_str('%' + x + '%')}" for x in vals) + ")"
        return f"lower({expr}) IN ({', '.join(sql_str(x.lower()) for x in vals)})"
    if kind == "sec":
        if op == "~":
            return "(" + " OR ".join(f"security ILIKE {sql_str('%' + x + '%')}" for x in vals) + ")"
        unknown = [x for x in vals if x.lower() not in SEC_WORDS]
        if unknown:
            raise ValueError(f"sec= takes {', '.join(sorted(set(SEC_WORDS)))}; not {unknown[0]!r}")
        return f"security IN ({', '.join(sql_str(SEC_WORDS[x.lower()]) for x in vals)})"
    if kind == "band":
        bad = [x for x in vals if x.lower().removesuffix('ghz') not in BAND_WORDS]
        if bad:
            raise ValueError(f"band= takes 2.4, 5 or 6; not {bad[0]!r}")
        return f"band IN ({', '.join(sql_str(BAND_WORDS[x.lower().removesuffix('ghz')]) for x in vals)})"
    if kind == "num":
        try:
            return range_sql(expr, v, num)
        except ValueError:
            raise ValueError(f"{f}= needs numbers: {f}=LOW..HIGH, {f}=LOW.., {f}=..HIGH "
                             f"or {f}=A,B,C") from None
    if kind == "date":
        return range_sql(f"CAST({expr} AS DATE)", v, rel_date)
    if kind == "list":
        if f == "session" and any(x.lower() in ("last", "latest") for x in vals):
            last = latest_wardrive(con)
            if not last:
                raise ValueError("session=last: no OUI SPY wardrives imported yet")
            vals = [last if x.lower() in ("last", "latest") else x for x in vals]
        joined = f"('|' || lower(array_to_string({expr}, '|')) || '|')"
        if op == "~":
            return "(" + " OR ".join(f"{joined} LIKE {sql_str('%' + x.lower() + '%')}" for x in vals) + ")"
        return "(" + " OR ".join(f"{joined} LIKE {sql_str('%|' + x.lower() + '|%')}" for x in vals) + ")"
    if kind == "svc":
        svcs = [norm_svc(x) for x in vals]
        return ("EXISTS (SELECT 1 FROM device_svc d WHERE d.type = networks.type "
                f"AND d.mac = networks.mac AND d.svc IN ({', '.join(sql_str(s) for s in svcs if s)}))")
    if kind == "near":
        lat, lon, radius = parse_near(con, vals)
        return f"({km_between(lat, lon, 'est_lat', 'est_lon')} * 1000 <= {radius})"
    raise ValueError(f"can't filter on {f!r}")


def terms_sql(con, terms, depth: int = 0, zones: list | None = None) -> str:
    """Filter words -> SQL. 'not' (or a leading !) negates the next word; @name expands
    a saved filter. Words are ANDed together."""
    if depth > 5:
        raise ValueError("saved filters nest too deeply")
    out, negate = [], False
    for t in terms:
        if t.lower() == "not":
            negate = not negate
            continue
        if t.startswith("!") and len(t) > 1:
            t, negate = t[1:], not negate
        if t.startswith("@"):
            saved = saved_get(con, "filter", t[1:])
            if saved is not None:
                cond = terms_sql(con, shlex.split(saved), depth + 1, zones)
            else:
                cond = query_term_sql(con, t[1:])
        else:
            cond = term_sql(con, t)
            m = TERM_RE.match(t)
            if zones is not None and m and ALIASES.get(m.group("f").lower(), m.group("f").lower()) == "near":
                zones.append(("out" if negate else "in",
                              *parse_near(con, [x.strip() for x in m.group("v").split(",") if x.strip()])))
        if negate:
            # A device with no location is never treated as "not near" a place, so
            # `not near=home` can't leak points around home on a shared map.
            cond = (f"NOT coalesce({cond}, TRUE)" if t.lower().startswith("near")
                    else f"NOT coalesce({cond}, FALSE)")
        out.append(f"({cond})")
        negate = False
    if negate:
        raise ValueError("'not' at the end, with nothing to negate")
    return " AND ".join(out) if out else "TRUE"


def query_term_sql(con, name: str) -> str:
    """@name as a filter word, when it isn't a saved filter: the devices a saved or built-in
    query lists (it needs a mac column). So `map @car-devices-list sec=open` works."""
    sql = query_by_name(con, name)
    if sql is None:
        names = [n for (n,) in con.execute("SELECT name FROM saved WHERE kind IN ('filter', 'query')").fetchall()]
        raise ValueError(f"no saved filter or query @{name}" + (did_you_mean(name, [*names, *BUILTIN_QUERIES])
                         .replace("did you mean ", "did you mean @").replace(" or ", " or @")
                         or " (see: wd.py save list, wd.py sql)"))
    q = resolve_query(con, "@" + name).strip().rstrip(";")
    if re.sub(r"^(\s*--[^\n]*\n)*", "", q).lstrip().upper().startswith("COPY"):
        raise ValueError(f"@{name} writes a file, so it can't be a filter word")
    cols = {r[0].lower() for r in con.execute(f"DESCRIBE {q}\n").fetchall()}
    if "mac" not in cols:
        hint = f"; @{name}-list has one row per device" if query_by_name(con, name + "-list") else ""
        raise ValueError(f"@{name} counts devices rather than listing them (no mac column){hint}")
    match = "q.mac = networks.mac" + (" AND q.type = networks.type" if "type" in cols else "")
    return f"EXISTS (SELECT 1 FROM ({q}\n) q WHERE {match})"


def categories_from_terms(con, terms) -> dict | None:
    """The map layers for filter words that include a query with a kind or category column
    (the first such @query wins); None otherwise."""
    for t in terms or []:
        t = t.lstrip("!")
        if not t.startswith("@") or saved_get(con, "filter", t[1:]) is not None:
            continue
        if query_by_name(con, t[1:]) is None:
            continue
        q = resolve_query(con, t).strip().rstrip(";")
        try:
            cols = {r[0].lower() for r in con.execute(f"DESCRIBE {q}\n").fetchall()}
        except duckdb.Error:
            continue
        cats = query_categories(con, q, cols) if "mac" in cols else None
        if cats:
            return cats
    return None


def cmd_fields(args):
    print("Filter words for report, map and export (combine freely; all must match):\n")
    print("  field=value       exact (any of a,b,c)      field~text   contains")
    print("  field=lo..hi      range (lo.. or ..hi)      not WORD     negate the next word")
    print("  @name             a saved filter            (wd.py save filter NAME WORDS...)")
    print("                    or a saved query with a mac column: the devices it lists\n")
    w = max(len(k) for k in FIELDS)
    for k, (_, kind, h) in FIELDS.items():
        al = [a for a, t in ALIASES.items() if t == k]
        print(f"  {k.ljust(w)}  {h}" + (f"   (also: {', '.join(al)})" if al else ""))
    print("\nFlags (on their own):")
    for k, (_, h) in FLAGS.items():
        print(f"  {k.ljust(w)}  {h}")
    print("""
Examples:
  wd.py report tag~flock                       anything tagged Flock
  wd.py map sec=open,wep band=2.4 --serve      weak or no encryption on 2.4 GHz
  wd.py report ble rssi=-65.. days=2..         close Bluetooth devices seen on 2+ days
  wd.py map first=7d.. --serve                 new in the last week
  wd.py export not near=home,300 -o share.geojson
  wd.py report vendor~espressif not random""")


SAVE_KINDS = {
    "filter": "filter words, used as @NAME",
    "place": "LAT,LON, used as near=NAME,METRES",
    "query": "an SQL query, run with: wd.py sql @NAME",
    "watch": "filter words; ingest and `check` report devices that match",
    "mine": "filter words for your own devices; left out of follower checks",
}


QUERY_DIR = Path(__file__).resolve().parent / "queries"


TEST_LINE = re.compile(r"\s*--\s*test:\s*(?P<dev>.*?)\s*->\s*(?P<want>.+?)\s*$", re.I)


def read_query_file(path: Path) -> tuple[str, list[str]]:
    """A .sql query file: (the query, with its leading '-- description' kept, and the names it
    replaces, from '-- replaces: old-name, other' lines; those and '-- test:' lines are dropped)."""
    replaces, kept = [], []
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\s*--\s*replaces:\s*(.+)", line, re.I)
        if m:
            replaces += [n.strip().lstrip("@") for n in m.group(1).split(",") if n.strip()]
        elif not TEST_LINE.match(line):
            kept.append(line)
    return "\n".join(kept).strip().rstrip(";"), replaces


def query_tests(path: Path) -> list[tuple[int, str, str]]:
    """(line number, device, expected) for each '-- test: DEVICE -> EXPECTED' line in a file."""
    out = []
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        m = TEST_LINE.match(line)
        if m:
            out.append((i, m.group("dev"), m.group("want")))
    return out


TEST_DEFAULTS = {"type": "WIFI", "n_sightings": 3, "n_days": 1, "drives": 1, "drive_days": 1,
                 "spread_km": 0.0, "best_rssi": -70, "est_lat": 40.0, "est_lon": -75.0}


def run_query_tests(paths: list[str] | None = None) -> tuple[int, list[str]]:
    """Run the '-- test:' lines of .sql query files, each against an empty networks table holding
    just that one made-up device:
        -- test: ssid=Hotspot47FA vendor="AUMOVIO Systems, Inc." -> built-in hotspot
        -- test: ssid=xfinitywifi -> none
    Fields are networks columns (type defaults to WIFI; lists such as tags take a,b). The device
    passes if its row (or, for a query without a mac column, any row) contains EXPECTED in some
    column, case aside; `none` means it must not show up at all. Returns (passed, failures)."""
    files: list[Path] = []
    for p in paths or [str(QUERY_DIR)]:
        path = Path(p).expanduser()
        files += sorted(path.glob("*.sql")) if path.is_dir() else [path]
    pending = {f.stem: read_query_file(f)[0] for f in files}
    db = empty_networks_db()
    types = {c: t for c, t, *_ in db.execute("DESCRIBE networks").fetchall()}
    passed, failed = 0, []
    for f in files:
        tests = query_tests(f)
        if not tests:
            continue
        sql = pending[f.stem]
        if re.sub(r"^(\s*--[^\n]*\n)*", "", sql).lstrip().upper().startswith("COPY"):
            failed.append(f"{f.name}: has tests, but it writes a file (COPY), so they can't run")
            continue
        try:
            query = resolve_query(db, sql, (f.stem,), pending)
        except SystemExit as e:
            failed.append(f"{f.name}: {e}")
            continue
        for n, (line, dev, want) in enumerate(tests):
            where = f"{f.name}:{line}"
            fields = dict(TEST_DEFAULTS)
            fields["mac"] = f"02:00:00:00:{n // 256:02X}:{n % 256:02X}"
            try:
                for tok in shlex.split(dev):
                    k, sep, v = tok.partition("=")
                    if not sep or k not in types:
                        raise ValueError(f"{tok!r} isn't column=value"
                                         + did_you_mean(k, types) if sep else f"{tok!r} isn't column=value")
                    fields[k] = [x.strip() for x in v.split(",")] if types[k].endswith("[]") else v
            except ValueError as e:
                failed.append(f"{where}: {e}")
                continue
            db.execute("DELETE FROM networks")
            cols = list(fields)
            db.execute(f"INSERT INTO networks ({', '.join(cols)}) VALUES "
                       f"({', '.join(f'CAST(? AS {types[c]})' for c in cols)})", [fields[c] for c in cols])
            try:
                cur = db.execute(query)
            except duckdb.Error as e:
                failed.append(f"{where}: the query failed: {str(e).splitlines()[0]}")
                continue
            names = [c[0].lower() for c in cur.description]
            rows = cur.fetchall()
            if "mac" in names:
                rows = [r for r in rows if r[names.index("mac")] == fields["mac"]]
            text = [" | ".join("" if v is None else str(v) for v in r) for r in rows]
            if want.strip().lower() == "none":
                ok = not rows
                got = "no rows" if ok else f"got: {text[0]}"
            else:
                ok = any(want.strip().lower() in t.lower() for t in text)
                got = f"got: {text[0]}" if text else "it wasn't in the result"
            if ok:
                passed += 1
            else:
                failed.append(f"{where}: {dev} -> {want}, but {got}")
    return passed, failed


def empty_networks_db():
    """An in-memory database with every table, and an empty `networks` of this version's shape:
    for checking and testing queries without anyone's data."""
    con = connect(":memory:")
    with contextlib.redirect_stdout(io.StringIO()):
        do_build(con, **BUILD_DEFAULTS)
    return con


def query_check_db(con):
    """Where to check a query: the database itself once its networks table is current (rebuilt
    first if it's from an older version), else an empty one of the right shape."""
    if networks_current(con):
        return con
    if con.execute("SELECT count(*) FROM sightings").fetchone()[0]:
        require_networks(con)
        return con
    return empty_networks_db()


def cmd_save_import(con, paths: list[str], dry_run: bool = False) -> None:
    """Load .sql files as saved queries, named after the file (car-devices.sql -> @car-devices).
    All are checked first, together (so one may use another), and nothing changes if any fails."""
    files: list[Path] = []
    for p in paths or [str(QUERY_DIR)]:
        path = Path(p).expanduser()
        if path.is_dir():
            files += sorted(path.glob("*.sql"))
        elif path.is_file():
            files.append(path)
        else:
            sys.exit(f"No such file or folder: {p}")
    if not files:
        sys.exit(f"No .sql files in {', '.join(paths or [str(QUERY_DIR)])}")
    pending, replaces = {}, {}
    for f in files:
        name = f.stem
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", name):
            sys.exit(f"{f.name}: a query's name (the file name) can only have letters, digits, - and _")
        pending[name], old = read_query_file(f)
        for o in old:
            replaces[o] = name
    bad = []
    check = query_check_db(con)
    for name, sql in pending.items():
        try:
            check.execute(f"EXPLAIN {resolve_query(con, sql, (name,), pending)}")
        except (duckdb.Error, SystemExit) as e:
            bad.append(f"  {name}: {str(e).splitlines()[0]}")
    if bad:
        sys.exit("Nothing imported; these didn't check out:\n" + "\n".join(bad))
    have = dict(con.execute("SELECT name, value FROM saved WHERE kind = 'query'").fetchall())
    new = [n for n in pending if n not in have]
    changed = [n for n in pending if n in have and have[n] != pending[n]]
    gone = [o for o in replaces if o in have and o not in pending]
    if not dry_run:                          # save first: output cut short (| head) mustn't undo it
        con.execute("BEGIN")
        con.executemany("INSERT OR REPLACE INTO saved VALUES ('query', ?, ?)", list(pending.items()))
        for o in gone:
            con.execute("DELETE FROM saved WHERE kind = 'query' AND name = ?", [o])
        con.execute("COMMIT")
    verb = "Would import" if dry_run else "Imported"
    print(f"{verb} {len(pending)} queries: {len(new)} new, {len(changed)} updated, "
          f"{len(pending) - len(new) - len(changed)} unchanged.")
    for n in new:
        print(f"  new      @{n}  {query_title(pending[n])}")
    for n in changed:
        print(f"  updated  @{n}")
    for o in gone:
        print(f"  {'would remove' if dry_run else 'removed'}  @{o} (replaced by @{replaces[o]})")
    if not dry_run:
        print("List them: wd.py sql   Run one: wd.py sql @NAME")


def cmd_save(args):
    con = connect(args.db)
    if args.what == "import":
        cmd_save_import(con, [x for x in [args.name, *(args.value or [])] if x],
                        getattr(args, "dry_run", False))
        return
    if args.what == "test":
        passed, failed = run_query_tests([x for x in [args.name, *(args.value or [])] if x] or None)
        for f in failed:
            print(f"  FAIL {f}")
        if not passed and not failed:
            sys.exit("No '-- test:' lines found.")
        print(f"{passed} passed, {len(failed)} failed.")
        if failed:
            sys.exit(1)
        return
    if args.what in SAVE_KINDS:
        if not args.name or not args.value:
            usage = {"place": "LAT,LON", "query": '"SELECT ..."'}.get(args.what, "WORDS...")
            sys.exit(f"usage: wd.py save {args.what} NAME {usage}")
        value = " ".join(shlex.quote(v) for v in args.value)
        if args.what == "query":
            value = " ".join(args.value).strip().rstrip(";")
            try:
                con.execute(f"EXPLAIN {resolve_query(con, value, (args.name,), {args.name: value})}")
            except duckdb.Error as e:
                sys.exit(f"Not saved: {e}")
        elif args.what in ("filter", "watch", "mine"):
            try:
                terms_sql(con, args.value)  # check it parses before saving
            except ValueError as e:
                sys.exit(f"Not saved: {e}\nSee: python wd.py fields")
        else:
            parts = [p.strip() for p in "".join(args.value).split(",")]
            if len(parts) != 2:
                sys.exit("a place is LAT,LON, e.g. 51.5007,-0.1246")
            float(parts[0]), float(parts[1])
            value = f"{parts[0]},{parts[1]}"
        con.execute("INSERT OR REPLACE INTO saved VALUES (?, ?, ?)", [args.what, args.name, value])
        shown = query_title(value) if args.what == "query" else value
        print(f"Saved {args.what} '{args.name}': {shown}")
    elif args.what == "rm":
        if not args.name:
            sys.exit("usage: wd.py save rm NAME")
        n = con.execute("SELECT count(*) FROM saved WHERE name = ? AND kind <> 'setting'",
                        [args.name]).fetchone()[0]
        con.execute("DELETE FROM saved WHERE name = ? AND kind <> 'setting'", [args.name])
        print(f"Removed '{args.name}'." if n else f"Nothing saved as '{args.name}'.")
    else:  # list (saving or removing one thing just says so: a script saving ten stays readable)
        rows = con.execute("SELECT kind, name, value FROM saved WHERE kind <> 'setting' "
                           "ORDER BY kind, name").fetchall()
        print_rows("saved", ["kind", "name", "value"],
                   [(k, n, query_title(v) if k == "query" else v) for k, n, v in rows])


# --------------------------------------------------------------------------- check

CHECKS = ["new", "followers", "twins", "changes", "watch"]


def latest_drive_label(con) -> str:
    # matches x_latest: only located sightings make a drive, so a bench test doesn't count
    r = con.execute("""
        SELECT coalesce(session, strftime(seen_at, '%Y-%m-%d')) AS drive, min(seen_at) AS t0
        FROM sightings
        WHERE seen_at IS NOT NULL AND lat IS NOT NULL AND lon IS NOT NULL AND NOT (lat = 0 AND lon = 0)
        GROUP BY 1 ORDER BY t0 DESC LIMIT 1""").fetchone()
    return f"{r[0]}, started {fmt(r[1])}" if r else "none"


def check_new(con, top: int) -> int:
    n = con.execute("SELECT count(*) FROM nets WHERE is_new").fetchone()[0]
    print_table(con, f"New on the latest drive ({latest_drive_label(con)})", """
        SELECT type, count(*) AS devices, count(tags) AS tagged, count(*) FILTER (WHERE twin_with
               IS NOT NULL) AS twins, count(est_lat) AS located
        FROM nets WHERE is_new GROUP BY type ORDER BY devices DESC""")
    if n:
        print_table(con, f"Notable new devices (signature matches first, then strongest; top {top})", f"""
            SELECT type, coalesce(ssid, '') AS name, mac, coalesce(vendor, bt_company, '') AS maker,
                   coalesce(security, device_class, '') AS kind, best_rssi AS rssi,
                   coalesce(array_to_string(tags, ', '), '') AS tags
            FROM nets WHERE is_new
            ORDER BY tags IS NULL, best_rssi DESC NULLS LAST LIMIT {top}""")
    return n


FOLLOWER_KINDS = {   # what a follower's pattern over your drives suggests, most worth a look first
    "crossing": "keeps crossing your path",
    "place": "where you start or end",
    "with_you": "with you the whole drive",
}


def follower_patterns(con, where: str = "TRUE") -> list[dict]:
    """Possible followers, each with how it behaves across your drives: heard for most of each
    drive from start to finish (yours, or a passenger's), only around where drives start or end
    (home, work, a regular stop), or something else: crossing your path on the road, the case
    worth watching. A drive is an OUI SPY session, or a day; only located sightings count."""
    follower = term_sql(con, "follower")
    cur = con.execute(f"""
        WITH f AS (SELECT type, mac FROM networks WHERE {follower} AND {where}),
        s0 AS (SELECT type, mac, seen_at, coalesce(session, strftime(seen_at, '%Y-%m-%d')) AS drive
               FROM sightings
               WHERE seen_at IS NOT NULL AND lat IS NOT NULL AND NOT (lat = 0 AND lon = 0)),
        d AS (SELECT drive, min(seen_at) AS d0, max(seen_at) AS d1 FROM s0 GROUP BY drive),
        p AS (SELECT type, mac, drive, min(seen_at) AS t0, max(seen_at) AS t1
              FROM s0 SEMI JOIN f USING (type, mac) GROUP BY ALL),
        q AS (SELECT p.type, p.mac,
                     least(date_diff('second', t0, t1) / greatest(date_diff('second', d0, d1), 1), 1) AS share,
                     date_diff('second', d0, t0) <= 300 AS at_start,
                     date_diff('second', t1, d1) <= 300 AS at_end
              FROM p JOIN d USING (drive))
        SELECT n.type, coalesce(n.ssid, '') AS name, n.mac, coalesce(n.vendor, n.bt_company, '') AS maker,
               n.drives, n.drive_days AS days, n.spread_km, n.travel_km,
               median(q.share) AS share, count(*) FILTER (WHERE at_start) AS starts,
               count(*) FILTER (WHERE at_end) AS ends, count(q.mac) AS on_drives,
               coalesce(array_to_string(n.tags, ', '), '') AS tags, CAST(n.last_seen AS DATE) AS last
        FROM networks n SEMI JOIN f USING (type, mac)
        LEFT JOIN q USING (type, mac)
        GROUP BY ALL""")
    cols = [c[0] for c in cur.description]
    out = []
    for row in cur.fetchall():
        r = dict(zip(cols, row))
        k = max(r["on_drives"] or 0, 1)
        share = r["share"] or 0.0
        if share >= 0.5 and r["starts"] / k >= 0.6 and r["ends"] / k >= 0.6:
            r["kind"] = "with_you"
        elif share < 0.25 and (r["starts"] / k >= 0.6 or r["ends"] / k >= 0.6):
            r["kind"] = "place"
        else:
            r["kind"] = "crossing"
        out.append(r)
    order = list(FOLLOWER_KINDS)
    out.sort(key=lambda r: (order.index(r["kind"]), -(r["drives"] or 0), -(r["spread_km"] or 0)))
    return out


def mine_name(r: dict) -> str:
    """A short name for `save mine`: from the device's name, else its maker, plus the address end."""
    base = re.sub(r"[^A-Za-z0-9]+", "-", r["name"] or r["maker"] or r["type"]).strip("-").lower()[:20]
    return f"{base or 'device'}-{r['mac'].replace(':', '')[-4:].lower()}"


def check_followers(con, top: int) -> int:
    rows = follower_patterns(con, "mac IN (SELECT mac FROM nets)")
    print("\n== Possible followers: on 3+ drives over 2+ days, heard 1+ km apart or carried 2+ km "
          "within a drive (your own devices excluded: `save mine`) ==")
    if not rows:
        print("  (none)")
        return 0
    shown = rows[:top]
    print_rows("", ["looks like", "type", "name", "mac", "maker", "drives", "days", "spread_km",
                    "travel_km", "heard", "at start", "at end", "tags"],
               [[FOLLOWER_KINDS[r["kind"]], r["type"], r["name"], r["mac"], r["maker"], r["drives"],
                 r["days"], r["spread_km"], r["travel_km"], f"{round(100 * (r['share'] or 0))}% of drive",
                 f"{r['starts']}/{r['on_drives']}", f"{r['ends']}/{r['on_drives']}", r["tags"]]
                for r in shown])
    counts = collections.Counter(r["kind"] for r in rows)
    print(f"  {counts['crossing']} keep crossing your path (worth watching), {counts['place']} sit where "
          f"drives start or end, {counts['with_you']} ride along the whole drive.")
    ride = [r for r in rows if r["kind"] == "with_you"]
    if ride:
        print("  Riding along start to finish usually means yours or a passenger's. If they're yours:")
        for r in ride[:8]:
            print(f"    wd.py save mine {mine_name(r)} mac={r['mac']}")
    print("  \"heard\" is the typical share of a drive it was in range; a drive is an OUI SPY session or a day.")
    return len(rows)


def check_twins(con, top: int) -> int:
    n = con.execute("SELECT count(DISTINCT ssid) FROM nets WHERE twin_with IS NOT NULL").fetchone()[0]
    print_table(con, "Same name, another kind of security within 300 m (possible evil twins or "
                     "misconfigured APs)", f"""
        SELECT ssid, string_agg(DISTINCT security, ' / ') AS security,
               count(*) AS bssids, string_agg(DISTINCT coalesce(vendor, '?'), ', ') AS vendors,
               round(avg(est_lat), 4) AS lat, round(avg(est_lon), 4) AS lon,
               CAST(max(last_seen) AS DATE) AS last
        FROM nets WHERE twin_with IS NOT NULL
        GROUP BY ssid, round(est_lat, 2), round(est_lon, 2)
        ORDER BY bssids DESC LIMIT {top}""")
    return n


def check_changes(con, top: int) -> int:
    n = con.execute("SELECT count(*) FROM nets WHERE ssid_history IS NOT NULL "
                    "OR security_history IS NOT NULL").fetchone()[0]
    print_table(con, "Wi-Fi that changed name or kind of security between sightings", f"""
        SELECT mac, coalesce(array_to_string(ssid_history, ' | '), ssid) AS names,
               coalesce(array_to_string(security_history, ' / '), '') AS security_changed,
               coalesce(vendor, '') AS vendor, drives, CAST(last_seen AS DATE) AS last
        FROM nets WHERE ssid_history IS NOT NULL OR security_history IS NOT NULL
        ORDER BY security_history IS NULL, drives DESC LIMIT {top}""")
    return n


def watch_hits(con, since_file_id: int | None = None) -> list[tuple]:
    """(name, words, devices, sightings, last seen) per saved watch; only sightings from files
    after since_file_id when given."""
    out = []
    file_cond = f"AND s.file_id > {int(since_file_id)}" if since_file_id is not None else ""
    for name, value in con.execute("SELECT name, value FROM saved WHERE kind = 'watch' "
                                   "ORDER BY name").fetchall():
        try:
            where = terms_sql(con, shlex.split(value))
        except ValueError as e:
            out.append((name, value, None, None, f"bad filter: {e}"))
            continue
        devices, sightings, last = con.execute(f"""
            SELECT count(DISTINCT s.type || s.mac), count(*), max(s.seen_at)
            FROM sightings s SEMI JOIN (SELECT type, mac FROM networks WHERE {where}) n
                 ON n.type = s.type AND n.mac = s.mac
            WHERE TRUE {file_cond}""").fetchone()
        out.append((name, value, devices, sightings, last))
    return out


def check_watch(con, top: int) -> int:
    hits = watch_hits(con)
    if not hits:
        print("\n== Watchlist ==\n  Nothing on it. Add one:  wd.py save watch NAME WORDS...  "
              "(e.g. mac=AA:BB:CC:DD:EE:FF or ssid~\"AXIS\")")
        return 0
    print("\n== Watchlist (all time) ==")
    for name, value, devices, sightings, last in hits:
        if devices is None:
            print(f"  {name:<16} {value}   ({last})")
        else:
            print(f"  {name:<16} {value:<32} {devices:,} device(s), {sightings:,} sightings, "
                  f"last {fmt(last) if last else 'never'}")
    return sum(h[2] or 0 for h in hits)


def make_nets(con, where: str) -> None:
    """The filtered networks as `nets`. Filtered, it is materialised once: a filter word that runs
    a saved query (@moving-wifi) would otherwise be re-run by every section that reads it."""
    kind = con.execute("SELECT table_type FROM information_schema.tables "
                       "WHERE table_catalog = 'temp' AND table_name = 'nets'").fetchone()
    if kind:
        con.execute(f"DROP {'VIEW' if kind[0] == 'VIEW' else 'TABLE'} temp.nets")
    if where.strip() == "TRUE":
        con.execute("CREATE TEMP VIEW nets AS SELECT * FROM main.networks")
    else:
        con.execute(f"CREATE TEMP TABLE nets AS SELECT * FROM networks WHERE {where}")


def cmd_check(args):
    con = connect(args.db)
    require_networks(con)
    which = [t.lower() for t in (args.terms or []) if t.lower() in CHECKS]
    args.terms = [t for t in (args.terms or []) if t.lower() not in CHECKS]
    where = filter_sql(args, con)
    make_nets(con, where)
    if where != "TRUE":
        print(f"Checking only: {describe_filters(args)}")
    run = {"new": check_new, "followers": check_followers, "twins": check_twins,
           "changes": check_changes, "watch": check_watch}
    for name in which or CHECKS:
        run[name](con, int(args.top))


def ingest_digest(con, first_new_file: int) -> dict:
    """Short summary after an ingest that built: what's new, followers, watchlist hits, and
    camera-like devices nobody has mapped. Returns the numbers, for notifications."""
    new = con.execute("SELECT count(*), count(tags), count(*) FILTER (WHERE twin_with IS NOT NULL) "
                      "FROM networks WHERE is_new").fetchone()
    pats = follower_patterns(con)
    crossing = sum(1 for r in pats if r["kind"] == "crossing")
    out = {"drive": latest_drive_label(con), "new": new[0], "tagged": new[1], "twins": new[2],
           "followers": len(pats), "crossing": crossing, "watch": [], "unmapped": None}
    print(f"\nLatest drive ({out['drive']}): {new[0]:,} new devices"
          + (f", {new[1]:,} matching signatures" if new[1] else "")
          + (f", {new[2]:,} in possible evil twins" if new[2] else "") + ".")
    if pats:
        print(f"Possible followers: {len(pats):,}, {crossing:,} of them crossing your path  "
              "(wd.py check followers)")
    for name, value, devices, sightings, last in watch_hits(con, first_new_file - 1):
        if devices:
            out["watch"].append((name, devices))
            print(f"Watchlist hit: {name} ({value}): {devices:,} device(s), {sightings:,} sightings, "
                  f"last {fmt(last)}")
    surv = query_by_name(con, "surveillance")
    if surv and con.execute("SELECT count(*) FROM known_cameras").fetchone()[0]:
        try:
            q = resolve_query(con, surv, ("surveillance",))
            out["unmapped"] = con.execute(f"""
                SELECT count(*) FROM networks
                WHERE is_new AND (camera_m IS NULL OR camera_m > {CAMERA_FAR_M})
                  AND mac IN (SELECT mac FROM ({q}\n))""").fetchone()[0]
        except (duckdb.Error, SystemExit):
            out["unmapped"] = None
        if out["unmapped"]:
            print(f"New camera-like devices with no known camera nearby: {out['unmapped']:,}  "
                  "(wd.py report @surveillance unmapped new)")
    print("Details: wd.py check   This drive: wd.py drive")
    return out


def notify(title: str, body: str, urgent: bool = False) -> None:
    """A desktop notification (notify-send, from libnotify); printed instead when there's none."""
    import shutil
    import subprocess
    exe = shutil.which("notify-send")
    if exe:
        cmd = [exe, "--app-name=wd", "--urgency=" + ("critical" if urgent else "normal"), title, body]
    elif shutil.which("osascript"):                                    # macOS
        def q(t):
            return '"' + t.replace("\\", "\\\\").replace('"', '\\"') + '"'
        cmd = ["osascript", "-e", f"display notification {q(body)} with title {q(title)}"]
    else:
        print(f"\n[notification] {title}: {body}\n(desktop notifications need notify-send on Linux "
              "or osascript on macOS; elsewhere they're printed like this)")
        return
    try:
        subprocess.run(cmd, check=False, timeout=10)
    except (OSError, subprocess.SubprocessError) as e:
        print(f"(notification failed: {e})")


def notify_ingest(result: dict) -> None:
    files, rows, d = result.get("files", 0), result.get("rows", 0), result.get("digest")
    title = f"wd: imported {files} file{'s' if files != 1 else ''} ({rows:,} rows)"
    lines = []
    urgent = False
    if d:
        lines.append(f"{d['new']:,} new devices on {d['drive']}"
                     + (f", {d['tagged']:,} matching signatures" if d["tagged"] else ""))
        for name, n in d["watch"]:
            lines.append(f"Watch {name}: {n:,} device(s)")
            urgent = True
        if d["crossing"]:
            lines.append(f"{d['crossing']:,} possible follower(s) crossing your path")
            urgent = True
        if d["unmapped"]:
            lines.append(f"{d['unmapped']:,} new camera-like device(s) not on DeFlock")
    notify(title, "\n".join(lines) or "Nothing new to build.", urgent)


def snapshot(paths: list[str]) -> frozenset:
    """(path, size, mtime) of every log file under paths that exist now."""
    found = []
    for p in expand([x for x in paths if Path(x).expanduser().exists()]):
        try:
            st = p.stat()
            found.append((str(p), st.st_size, int(st.st_mtime)))
        except OSError:
            continue
    return frozenset(found)


def cmd_ingest_watch(args) -> None:
    """--wait / --watch: import when the card or folder shows up (and, with --watch, whenever
    new or changed files appear), once the files have stopped changing."""
    import time
    interval = max(1.0, float(args.interval))
    done: frozenset = frozenset()
    print(("Watching " if args.watch else "Waiting for ") + ", ".join(args.paths)
          + "  (Ctrl-C to stop)", flush=True)
    last = None
    try:
        while True:
            snap = snapshot(args.paths)
            if snap and snap == last and not snap <= done:
                print(f"\n{datetime.now():%H:%M:%S} {len(snap - done):,} new or changed file(s); importing",
                      flush=True)
                args.result = None
                try:
                    cmd_ingest(args)
                except SystemExit as e:
                    if e.code not in (None, 0):
                        print(e.code if isinstance(e.code, str) else f"(stopped: {e.code})")
                except duckdb.Error as e:
                    print(f"Couldn't import now ({str(e).splitlines()[0]}); trying again shortly.")
                    last = None
                    time.sleep(interval)
                    continue
                if args.notify and args.result and args.result.get("files"):
                    notify_ingest(args.result)
                done = snap
                if not args.watch:
                    return
                print("Watching again...", flush=True)
            last = snap
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nStopped.")


# --------------------------------------------------------------------------- home

def cmd_home(args, sub) -> None:
    """Bare `wd.py`: one line per command, then a short status of the database."""
    print(f"wd.py {__version__} - local analysis for wardriving logs.  wd.py -h for everything, "
          "wd.py COMMAND -h for one.\n\nCommands:")
    acts = [a for a in sub._choices_actions]
    w = max(len(a.dest) for a in acts)
    for a in acts:
        print(f"  {a.dest.ljust(w)}  {a.help}")
    print()
    if not Path(args.db).exists():
        print(f"No database yet ({args.db}). Start with:  wd.py ingest <files or folder>")
        return
    try:
        con = duckdb.connect(args.db, read_only=True)
    except duckdb.Error:
        print(f"Status: {args.db} is open in another program (the TUI?), so it can't be read now.")
        return
    try:
        home_status(con, args.db)
    except duckdb.Error:
        print(f"Status: nothing built yet in {args.db}. Run:  wd.py ingest <files or folder>")


def home_status(con, db: str) -> None:
    files, sightings = con.execute("SELECT (SELECT count(*) FROM files WHERE forgotten IS NULL), "
                                   "(SELECT count(*) FROM sightings)").fetchone()
    by_type = con.execute("SELECT type, count(*) FROM networks GROUP BY 1 ORDER BY 2 DESC").fetchall()
    if not by_type:
        print(f"Status: {files:,} files loaded but no devices built yet. Run:  wd.py build")
        return
    names = {"WIFI": "Wi-Fi", "BLE": "BLE", "BT": "Bluetooth Classic"}
    print(f"Status ({db}):")
    print(f"  Devices    {sum(n for _, n in by_type):,}  ("
          + ", ".join(f"{names.get(t, t)} {n:,}" for t, n in by_type)
          + f") from {sightings:,} sightings in {files:,} files")
    drives = con.execute("""
        SELECT count(DISTINCT coalesce(session, strftime(seen_at, '%Y-%m-%d'))),
               CAST(min(seen_at) AS DATE), CAST(max(seen_at) AS DATE)
        FROM sightings WHERE seen_at IS NOT NULL AND lat IS NOT NULL AND NOT (lat = 0 AND lon = 0)""").fetchone()
    if drives[0]:
        print(f"  Drives     {drives[0]:,}, {drives[1]} to {drives[2]}")
    new = con.execute("SELECT count(*), count(tags) FROM networks WHERE is_new").fetchone()
    print(f"  Latest     {latest_drive_label(con)}: {new[0]:,} new devices"
          + (f", {new[1]:,} matching signatures" if new[1] else ""))
    pats = follower_patterns(con)
    followers = len(pats)
    crossing = sum(1 for r in pats if r["kind"] == "crossing")
    mine = con.execute(f"SELECT count(*) FROM networks WHERE {term_sql(con, 'mine')}").fetchone()[0] \
        if con.execute("SELECT count(*) FROM saved WHERE kind = 'mine'").fetchone()[0] else 0
    print(f"  Followers  {followers:,} possible" + (f", {crossing:,} crossing your path" if crossing else "")
          + ("  (wd.py check followers)" if followers else "")
          + (f"; {mine:,} of your own devices left out" if mine else "; mark your own with: wd.py save mine"))
    saved = dict(con.execute("SELECT kind, count(*) FROM saved WHERE kind <> 'setting' GROUP BY 1").fetchall())
    if saved:
        label = {"filter": ("filter", "filters"), "place": ("place", "places"), "query": ("query", "queries"),
                 "watch": ("watch", "watches"), "mine": ("of your devices", "of your devices")}
        print("  Saved      " + ", ".join(f"{n:,} {label.get(k, (k, k))[n != 1]}" for k, n in sorted(saved.items())))
    latest = con.execute("""
        SELECT min(file_id) FROM sightings WHERE coalesce(session, strftime(seen_at, '%Y-%m-%d')) = (
            SELECT coalesce(session, strftime(seen_at, '%Y-%m-%d')) FROM sightings
            WHERE seen_at IS NOT NULL AND lat IS NOT NULL AND NOT (lat = 0 AND lon = 0)
            ORDER BY seen_at DESC LIMIT 1)""").fetchone()[0]
    for name, value, devices, n_sight, last in watch_hits(con, latest - 1 if latest else None):
        if devices:
            print(f"  Watch      {name} ({value}): {devices:,} device(s) on the latest drive, last {fmt(last)}")
    cams = con.execute("SELECT count(*) FROM known_cameras").fetchone()[0]
    if cams:
        near = con.execute(f"SELECT count(*) FROM networks WHERE camera_m <= {CAMERA_NEAR_M}").fetchone()[0]
        print(f"  Cameras    {cams:,} known (DeFlock / OSM); {near:,} of your devices within {CAMERA_NEAR_M} m of one")
    if not saved.get("query") and QUERY_DIR.is_dir():
        print("  Queries    none saved yet; load the collection (cars, surveillance, smart home...): "
              "wd.py save import")
    print("\nNext: wd.py drive (the latest drive), wd.py check, wd.py changes, wd.py map -s, wd.py tui")


# --------------------------------------------------------------------------- WiGLE export
# WiGLE takes Wi-Fi, Bluetooth Classic, Bluetooth LE and cell towers in its CSV format; this
# writes the first three (nothing here logs cells), in the 1.4 layout WiGLE documents, one row
# per located sighting. Each sighting is marked once written, so the next run only has new ones.

WIGLE_HEADER = ["MAC", "SSID", "AuthMode", "FirstSeen", "Channel", "RSSI", "CurrentLatitude",
                "CurrentLongitude", "AltitudeMeters", "AccuracyMeters", "Type"]
WIGLE_SOURCES = {"all": None, "cyd": "btclassic", "oui-spy": "oui-spy", "wigle": "wigle"}


def cmd_wigle(args):
    con = connect(args.db)
    src = WIGLE_SOURCES[args.source]
    conds = ["s.seen_at IS NOT NULL AND s.lat IS NOT NULL AND s.lon IS NOT NULL",
             "NOT (s.lat = 0 AND s.lon = 0)", "s.type IN ('WIFI', 'BLE', 'BT')", "f.forgotten IS NULL"]
    if src:
        conds.append(f"s.source = {sql_str(src)}")
    if args.drive:
        drives = drive_table(con)
        if not drives:
            sys.exit("No located drives yet.")
        d = pick_drive(drives, args.drive)
        conds.append(f"coalesce(s.session, strftime(s.seen_at, '%Y-%m-%d')) = {sql_str(d['drive'])}")
        print(f"Drive #{d['n']}: {d['drive']}")
    elif not args.all:
        conds.append("s.wigle_at IS NULL")
    if args.mark_done:
        # only what's located now: rows a route places later still count as not uploaded
        before = (f" AND f.imported_at < TIMESTAMP {sql_str(args.mark_done)}"
                  if args.mark_done != "all" else "")
        n = con.execute(f"""
            UPDATE sightings AS s SET wigle_at = now() FROM files f
            WHERE f.file_id = s.file_id AND s.wigle_at IS NULL AND f.forgotten IS NULL
              AND s.lat IS NOT NULL AND s.lon IS NOT NULL AND NOT (s.lat = 0 AND s.lon = 0){before}
            """).fetchone()[0]
        print(f"Marked {n:,} located sightings as already on WiGLE; `wd.py wigle` will skip them. "
              "Ones that get a location later (CYD rows placed on a route) still go out.")
        return
    # privacy: leave out spots near saved places (home by default) and your own devices
    zones = []
    for z in (args.exclude or (["home"] if saved_get(con, "place", "home") else [])):
        if z.lower() == "none":
            zones = []
            break
        parts = [x.strip() for x in z.split(",")]
        named = not re.fullmatch(r"-?\d+(\.\d+)?", parts[0])
        has_radius = len(parts) == (2 if named else 3)
        try:
            la, lo, m = parse_near(con, parts)
        except ValueError as e:
            sys.exit(f"--exclude {z}: {e}")
        if not has_radius:
            place = saved_get(con, "place", parts[0]) if named else None
            m = float(place.split(",")[2]) if place and len(place.split(",")) == 3 else 300.0
        zones.append((z, la, lo, m))
    for z, la, lo, m in zones:
        conds.append(f"NOT ({1000} * {km_between(str(la), str(lo), 's.lat', 's.lon')} <= {m})")
    mine_n = con.execute("SELECT count(*) FROM saved WHERE kind = 'mine'").fetchone()[0]
    if mine_n and not args.keep_mine and has_networks(con):
        mine = saved_terms_sql(con, "mine", 0)
        conds.append(f"(s.type || '|' || s.mac) NOT IN (SELECT type || '|' || mac FROM networks WHERE {mine})")
    where = " AND ".join(conds)
    rows = con.execute(f"""
        SELECT DISTINCT s.mac, coalesce(s.ssid, '') AS ssid,
               CASE WHEN s.type = 'BT' AND coalesce(s.auth_mode, '') IN ('', 'Classic [BT]') THEN 'Misc [BT]'
                    ELSE coalesce(nullif(s.auth_mode, ''), CASE s.type WHEN 'BLE' THEN 'Misc [LE]'
                                                                     WHEN 'BT' THEN 'Misc [BT]' ELSE '[ESS]' END)
               END AS auth,
               strftime(s.seen_at, '%Y-%m-%d %H:%M:%S') AS seen, coalesce(s.channel, 0) AS ch,
               coalesce(s.rssi, -100) AS rssi, round(s.lat, 7) AS lat, round(s.lon, 7) AS lon,
               coalesce(s.alt_m, 0) AS alt, coalesce(s.acc_m, 10) AS acc, s.type
        FROM sightings s JOIN files f USING (file_id)
        WHERE {where}
        ORDER BY seen""").fetchall()
    files = [r[0] for r in con.execute(f"""
        SELECT DISTINCT s.file_id FROM sightings s JOIN files f USING (file_id) WHERE {where}""").fetchall()]
    by_type = collections.Counter(r[10] for r in rows)
    kept = ", ".join(f"{n:,} {t}" for t, n in by_type.most_common()) or "nothing"
    print(f"{len(rows):,} sightings from {len(files)} file(s): {kept}.")
    for z, la, lo, m in zones:
        print(f"  Leaving out everything within {m:g} m of {z.split(',')[0]}.")
    if mine_n and not args.keep_mine:
        print(f"  Leaving out your own devices ({mine_n} `save mine` entries).")
    if not zones and not args.exclude:
        print("  Tip: save your home (wd.py save place home LAT,LON) and it's left out automatically.")
    if not rows:
        if not args.all and not args.drive:
            print("Nothing new since the last export. Everything again: wd.py wigle --all")
        return
    if args.dry_run:
        print("(dry run: nothing written)")
        return
    out = Path(args.output or f"wd-wigle-{datetime.now():%Y%m%d-%H%M}.csv")
    with open(out, "w", encoding="utf-8", newline="") as f:
        f.write(f"WigleWifi-1.4,appRelease=wd-{__version__},model=wd.py,release={__version__},"
                "device=wd,display=,board=,brand=wd\n")
        w = csv.writer(f, lineterminator="\n")             # one line ending throughout, like WiGLE's app
        w.writerow(WIGLE_HEADER)
        w.writerows(rows)
    if not args.all:
        con.execute(f"UPDATE sightings AS s SET wigle_at = now() FROM files f "
                    f"WHERE f.file_id = s.file_id AND {where}")
        con.execute(f"UPDATE files SET wigle_at = now() WHERE file_id IN ({', '.join(map(str, files))})")
    print(f"Wrote {out}. Upload it at https://wigle.net/uploads"
          + ("" if args.all else "; those sightings are now marked as exported."))


# --------------------------------------------------------------------------- drives

DRIVE_KEY = "coalesce(session, strftime(seen_at, '%Y-%m-%d'))"
GOOD_FIX = "lat IS NOT NULL AND lon IS NOT NULL AND NOT (lat = 0 AND lon = 0)"


def drive_table(con) -> list[dict]:
    """Every drive, oldest first: number, key (an OUI SPY session, or a day), start, end,
    distance (km along the fixes, skipping jumps faster than 250 km/h), devices, new devices."""
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE d_fix AS
        SELECT DISTINCT {DRIVE_KEY} AS drive, seen_at, round(lat, 5) AS lat, round(lon, 5) AS lon
        FROM sightings WHERE seen_at IS NOT NULL AND {GOOD_FIX}""")
    cur = con.execute(f"""
        WITH g AS (SELECT drive, seen_at, lat, lon,
                          lag(lat) OVER w AS pla, lag(lon) OVER w AS plo, lag(seen_at) OVER w AS pt
                   FROM d_fix WINDOW w AS (PARTITION BY drive ORDER BY seen_at, lat, lon)),
        h AS (SELECT drive, {km_between("pla", "plo", "lat", "lon")} AS km,
                     date_diff('second', pt, seen_at) AS dt
              FROM g WHERE pla IS NOT NULL),
        dist AS (SELECT drive, coalesce(sum(km) FILTER (WHERE (dt > 0 AND km / dt * 3600 < 250)
                                                       OR (dt = 0 AND km < 0.03)), 0) AS km
                 FROM h GROUP BY drive),
        span AS (SELECT drive, min(seen_at) AS t0, max(seen_at) AS t1 FROM d_fix GROUP BY drive),
        dev AS (SELECT {DRIVE_KEY} AS drive, count(DISTINCT type || mac) AS devices,
                       count(DISTINCT file_id) AS files
                FROM sightings WHERE seen_at IS NOT NULL GROUP BY 1),
        firsts AS (SELECT type, mac, arg_min({DRIVE_KEY}, seen_at) AS drive
                   FROM sightings WHERE seen_at IS NOT NULL AND {GOOD_FIX} GROUP BY type, mac),
        new AS (SELECT drive, count(*) AS new FROM firsts GROUP BY drive)
        SELECT row_number() OVER (ORDER BY span.t0) AS n, span.drive, span.t0, span.t1,
               round(coalesce(dist.km, 0), 1) AS km, coalesce(dev.devices, 0) AS devices,
               coalesce(new.new, 0) AS new, coalesce(dev.files, 0) AS files
        FROM span LEFT JOIN dist USING (drive) LEFT JOIN dev USING (drive) LEFT JOIN new USING (drive)
        ORDER BY span.t0""")
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def looks_like_bench(d: dict) -> bool:
    return d["km"] < 0.5 or d["devices"] < 10


def fmt_duration(t0, t1) -> str:
    mins = int(round((t1 - t0).total_seconds() / 60)) if t0 and t1 else 0
    return f"{mins // 60} h {mins % 60:02d} min" if mins >= 60 else f"{mins} min"


def pick_drive(drives: list[dict], which: str) -> dict:
    """'latest', 'previous', a number from `wd.py drive list` (negative counts back from the
    latest), an OUI SPY session ID, or a date."""
    w = which.strip().lower()
    if w in ("latest", "last"):
        return drives[-1]
    if w in ("previous", "prev"):
        if len(drives) < 2:
            sys.exit("There's only one drive.")
        return drives[-2]
    if re.fullmatch(r"-?\d+", w):
        i = int(w)
        if 1 <= i <= len(drives):
            return drives[i - 1]
        if -len(drives) <= i <= -1:
            return drives[i]
        sys.exit(f"No drive {which}: there are {len(drives)} (wd.py drive list)")
    hits = [d for d in drives if d["drive"].lower() == w or d["drive"].lower().startswith(w)
            or (d["t0"] and str(d["t0"].date()) == w)]
    if len(hits) == 1:
        return hits[0]
    if not hits:
        sys.exit(f"No drive matches {which!r}. List them: wd.py drive list")
    sys.exit(f"{which!r} matches {len(hits)} drives (" + ", ".join(f"#{d['n']}" for d in hits[:8])
             + "); give the number from: wd.py drive list")


def cmd_drive(args):
    con = connect(args.db)
    require_networks(con)
    drives = drive_table(con)
    if not drives:
        sys.exit("No located drives yet.")
    if (args.which or "").lower() == "list":
        top = int(args.top)
        shown = drives[-top:]
        print_rows(f"Drives (latest {len(shown)} of {len(drives)}; wd.py drive NUMBER for one)",
                   ["#", "drive", "date", "start", "length", "km", "devices", "new", "per km", "note"],
                   [[d["n"], d["drive"], str(d["t0"].date()), d["t0"].strftime("%H:%M"),
                     fmt_duration(d["t0"], d["t1"]), d["km"], d["devices"], d["new"],
                     round(d["devices"] / d["km"]) if d["km"] >= 0.5 else None,
                     "bench test?" if looks_like_bench(d) else ""] for d in shown])
        bench = [d for d in drives if looks_like_bench(d)]
        if bench:
            print(f"\n{len(bench)} look like bench tests (under 0.5 km or 10 devices). To drop them: "
                  "wd.py forget --bench  (shows what it would remove first)")
        return
    d = pick_drive(drives, args.which or "latest")
    key = sql_str(d["drive"])
    in_drive = (f"(type || '|' || mac) IN (SELECT type || '|' || mac FROM sightings "     # one key: DuckDB 1.1
                f"WHERE {DRIVE_KEY} = {key})")
    by_type = con.execute(f"""
        SELECT type, count(DISTINCT mac) FROM sightings WHERE {DRIVE_KEY} = {key} GROUP BY 1 ORDER BY 2 DESC
        """).fetchall()
    names = {"WIFI": "Wi-Fi", "BLE": "BLE", "BT": "Bluetooth Classic"}
    print(f"Drive #{d['n']} of {len(drives)}: {d['drive']}")
    print(f"  When      {d['t0']:%Y-%m-%d %H:%M} to {d['t1']:%H:%M} ({fmt_duration(d['t0'], d['t1'])})")
    hours = (d["t1"] - d["t0"]).total_seconds() / 3600 if d["t0"] and d["t1"] else 0
    print(f"  Distance  {d['km']:g} km" + (f", averaging {d['km'] / hours:.0f} km/h" if hours > 0.05 else ""))
    print(f"  Devices   {d['devices']:,} (" + ", ".join(f"{names.get(t, t)} {n:,}" for t, n in by_type) + ")"
          + (f", {d['devices'] / d['km']:.0f} per km" if d["km"] >= 0.5 else ""))
    print(f"  New       {d['new']:,} first heard on this drive")
    files = [r[0] for r in con.execute(f"""
        SELECT DISTINCT f.path FROM files f JOIN sightings s USING (file_id)
        WHERE {DRIVE_KEY.replace('session', 's.session').replace('seen_at', 's.seen_at')} = {key}
        ORDER BY 1""").fetchall()]
    print(f"  Files     {len(files)}: " + ", ".join(Path(f).name for f in files[:4])
          + (f" and {len(files) - 4} more" if len(files) > 4 else ""))
    if looks_like_bench(d):
        print("  Note      looks like a bench test (under 0.5 km or 10 devices); "
              "wd.py forget --bench can remove it")
    tagged = con.execute(f"""
        SELECT coalesce(ssid, '') AS name, mac, coalesce(vendor, bt_company, '') AS maker,
               array_to_string(tags, ', ') AS tags, camera_m
        FROM networks WHERE tags IS NOT NULL AND {in_drive}
        ORDER BY best_rssi DESC NULLS LAST LIMIT {int(args.top)}""").fetchall()
    if tagged:
        cams = con.execute("SELECT count(*) FROM known_cameras").fetchone()[0]
        print_rows("Signature matches on this drive", ["name", "mac", "maker", "tags"]
                   + (["known camera"] if cams else []),
                   [[n, m, mk, t] + ([f"{c:.0f} m" if c is not None else "none within 1 km"] if cams else [])
                    for n, m, mk, t, c in tagged])
    pats = [r for r in follower_patterns(con, in_drive)]
    if pats:
        k = collections.Counter(r["kind"] for r in pats)
        print(f"\nPossible followers on this drive: {len(pats)} ({k['crossing']} crossing your path, "
              f"{k['place']} where you start or end, {k['with_you']} riding along). wd.py check followers")
    hits = [h for h in watch_hits(con) if h[2]]
    for name, value, *_ in hits:
        n = con.execute(f"SELECT count(*) FROM networks WHERE {terms_sql(con, shlex.split(value))} "
                        f"AND {in_drive}").fetchone()[0]
        if n:
            print(f"Watch {name} ({value}): {n} device(s) on this drive")
    if args.map is not None:
        firsts = {(t, m) for t, m in con.execute(f"""
            SELECT type, mac FROM sightings WHERE seen_at IS NOT NULL AND {GOOD_FIX}
            GROUP BY type, mac HAVING arg_min({DRIVE_KEY}, seen_at) = {key}""").fetchall()}
        rows = con.execute(f"SELECT type, mac FROM networks WHERE {in_drive}").fetchall()
        args.categories = {(t, m): ("new on this drive" if (t, m) in firsts else "seen before")
                           for t, m in rows}
        slug = re.sub(r"[^A-Za-z0-9._-]+", "-", d["drive"]).strip("-")
        write_map(con, in_drive, args.map or f"map-drive-{slug}.html", args)


# --------------------------------------------------------------------------- changes

CHANGE_KINDS = {"appeared": "appeared", "gone": "gone", "security": "security changed",
                "renamed": "renamed"}


def when_spec(v: str, ref: datetime) -> datetime:
    """'2026-12-01', or a span back from ref: '30d', '2w', '3m', '1y'."""
    v = v.strip().lower()
    m = re.fullmatch(r"(\d+)\s*([dwmy])", v)
    if m:
        days = int(m.group(1)) * {"d": 1, "w": 7, "m": 30, "y": 365}[m.group(2)]
        return ref - timedelta(days=days)
    try:
        return datetime.fromisoformat(v)
    except ValueError:
        sys.exit(f"Not a date or a span: {v!r} (use 2026-12-01, or 30d, 2w, 3m, 1y back from the latest drive)")


def find_changes(con, where: str, since: datetime, until: datetime) -> dict:
    """Devices that appeared, went missing, changed security or name between before `since` and
    since..until, only where you drove in both periods: appeared means you'd passed its spot on 2+
    earlier drives without hearing it; gone means it was on 2+ earlier drives and you've passed its
    spot on 2+ recent drives without hearing it."""
    lat0 = con.execute("SELECT avg(lat) FROM sightings WHERE lat IS NOT NULL AND NOT (lat = 0 AND lon = 0)"
                       ).fetchone()[0] or 0
    dy = 0.00225                                            # ~250 m cells
    dx = dy / max(math.cos(math.radians(lat0)), 0.1)
    fam = sec_family("(" + SECURITY_CASE.strip() + ")")
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE c_s AS
        SELECT a.type, a.mac, nullif(trim(a.ssid), '') AS ssid, {fam} AS fam,
               coalesce(a.session, strftime(a.seen_at, '%Y-%m-%d')) AS drive,
               CASE WHEN a.seen_at >= TIMESTAMP '{since:%Y-%m-%d %H:%M:%S}' THEN 'r' ELSE 'e' END AS period,
               CAST(floor(a.lat / {dy}) AS BIGINT) AS cy, CAST(floor(a.lon / {dx}) AS BIGINT) AS cx
        FROM sightings a
        WHERE a.seen_at IS NOT NULL AND a.seen_at <= TIMESTAMP '{until:%Y-%m-%d %H:%M:%S}'
          AND a.lat IS NOT NULL AND NOT (a.lat = 0 AND a.lon = 0)""")
    con.execute("""
        CREATE OR REPLACE TEMP TABLE c_cov AS
        SELECT cy, cx, count(DISTINCT drive) FILTER (WHERE period = 'e') AS e_drives,
               count(DISTINCT drive) FILTER (WHERE period = 'r') AS r_drives
        FROM c_s GROUP BY cy, cx""")
    con.execute("""
        CREATE OR REPLACE TEMP TABLE c_dev AS
        SELECT type, mac,
               count(DISTINCT drive) FILTER (WHERE period = 'e') AS e_drives,
               count(DISTINCT drive) FILTER (WHERE period = 'r') AS r_drives,
               mode(fam) FILTER (WHERE period = 'e') AS e_fam, mode(fam) FILTER (WHERE period = 'r') AS r_fam,
               mode(ssid) FILTER (WHERE period = 'e') AS e_ssid, mode(ssid) FILTER (WHERE period = 'r') AS r_ssid
        FROM c_s GROUP BY type, mac""")
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE c_changes AS
        WITH n AS (SELECT n.*, CAST(floor(est_lat / {dy}) AS BIGINT) AS cy, CAST(floor(est_lon / {dx}) AS BIGINT) AS cx
                   FROM networks n WHERE est_lat IS NOT NULL AND {where})
        SELECT n.type, n.mac, coalesce(n.ssid, '') AS name, coalesce(n.vendor, n.bt_company, '') AS maker,
               n.security, n.best_rssi, n.tags, n.first_seen, n.last_seen, d.e_drives, d.r_drives,
               d.e_fam, d.r_fam, d.e_ssid, d.r_ssid, c.e_drives AS spot_e, c.r_drives AS spot_r,
               CASE WHEN d.e_drives = 0 AND d.r_drives > 0 AND c.e_drives >= 2 THEN 'appeared'
                    WHEN d.e_drives >= 2 AND d.r_drives = 0 AND c.r_drives >= 2 THEN 'gone'
                    WHEN n.type = 'WIFI' AND d.e_fam IS NOT NULL AND d.r_fam IS NOT NULL
                         AND d.e_fam <> d.r_fam THEN 'security'
                    WHEN d.e_ssid IS NOT NULL AND d.r_ssid IS NOT NULL AND d.e_ssid <> d.r_ssid THEN 'renamed'
               END AS change
        FROM n JOIN c_dev d USING (type, mac)
        JOIN (SELECT n.type, n.mac, max(v.e_drives) AS e_drives, max(v.r_drives) AS r_drives
              FROM n JOIN c_cov v ON v.cy BETWEEN n.cy - 1 AND n.cy + 1 AND v.cx BETWEEN n.cx - 1 AND n.cx + 1
              GROUP BY n.type, n.mac) c USING (type, mac)""")
    con.execute("DELETE FROM c_changes WHERE change IS NULL")
    counts = dict(con.execute("SELECT change, count(*) FROM c_changes GROUP BY 1").fetchall())
    both = con.execute("SELECT count(*) FROM c_cov WHERE e_drives > 0 AND r_drives > 0").fetchone()[0]
    return {"counts": counts, "shared_cells": both}


def cmd_changes(args):
    con = connect(args.db)
    require_networks(con)
    ref = con.execute("SELECT max(seen_at) FROM sightings WHERE lat IS NOT NULL").fetchone()[0]
    if ref is None:
        sys.exit("No located sightings yet.")
    until = when_spec(args.window_to, ref) if args.window_to else ref
    if args.window_to and re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.window_to.strip()):
        until += timedelta(days=1) - timedelta(seconds=1)      # a date means the whole day
    since = (when_spec(args.window_from, until) if args.window_from
             else until - timedelta(days=int(args.days)))
    where = filter_sql(args, con)
    early = con.execute(f"SELECT count(*) FROM sightings WHERE seen_at < TIMESTAMP '{since:%Y-%m-%d %H:%M:%S}' "
                        "AND lat IS NOT NULL").fetchone()[0]
    print(f"Comparing {since:%Y-%m-%d} to {until:%Y-%m-%d} with everything before, on roads you drove "
          "in both" + (f"; only: {describe_filters(args)}" if where != "TRUE" else "") + ".")
    if not early:
        sys.exit(f"Nothing earlier than {since:%Y-%m-%d} to compare with. Try a shorter window: "
                 "wd.py changes --days 7  (or --from 2026-12-01)")
    res = find_changes(con, where, since, until)
    if not res["shared_cells"]:
        print("  You haven't driven the same roads in both periods, so there's nothing to compare.")
        return
    top = int(args.top)
    cols = ("type, name, mac, maker, coalesce(security, '') AS security, best_rssi AS rssi, "
            "coalesce(array_to_string(tags, ', '), '') AS tags")
    print_table(con, f"Appeared: new where you'd driven by 2+ times before (top {top})", f"""
        SELECT {cols}, r_drives AS drives_since, CAST(first_seen AS DATE) AS first
        FROM c_changes WHERE change = 'appeared'
        ORDER BY tags IS NULL, best_rssi DESC NULLS LAST LIMIT {top}""")
    print_table(con, f"Gone: on 2+ earlier drives, not heard on 2+ recent drives past the spot (top {top})", f"""
        SELECT {cols}, e_drives AS drives_before, CAST(last_seen AS DATE) AS last
        FROM c_changes WHERE change = 'gone'
        ORDER BY tags IS NULL, e_drives DESC, best_rssi DESC NULLS LAST LIMIT {top}""")
    print_table(con, "Security changed", f"""
        SELECT type, name, mac, maker, e_fam AS before, r_fam AS now, CAST(last_seen AS DATE) AS last
        FROM c_changes WHERE change = 'security'
        ORDER BY r_fam = 'open' DESC, last_seen DESC LIMIT {top}""")
    print_table(con, "Renamed", f"""
        SELECT type, mac, maker, e_ssid AS before, r_ssid AS now, CAST(last_seen AS DATE) AS last
        FROM c_changes WHERE change = 'renamed' ORDER BY last_seen DESC LIMIT {top}""")
    c = res["counts"]
    print(f"\n{c.get('appeared', 0):,} appeared, {c.get('gone', 0):,} gone, {c.get('security', 0):,} changed "
          f"security, {c.get('renamed', 0):,} renamed.")
    if args.map is not None and sum(c.values()):
        cats = {(t, m): CHANGE_KINDS[k] for t, m, k in
                con.execute("SELECT type, mac, change FROM c_changes").fetchall()}
        args.categories = cats
        con.execute("CREATE OR REPLACE TEMP TABLE c_keys AS SELECT type, mac FROM c_changes")
        write_map(con, "(type || '|' || mac) IN (SELECT type || '|' || mac FROM c_keys)",
                  args.map or f"map-changes-{since:%Y%m%d}.html", args)


# --------------------------------------------------------------------------- known cameras
# Cameras other people have mapped (DeFlock writes ALPRs to OpenStreetMap as
# man_made=surveillance + surveillance:type=ALPR), loaded from a file you export yourself, so a
# camera-like device can be checked against them: mapped already, or worth reporting.

CAMERA_NEAR_M = 150    # "mapped": a known camera within this of the device's estimated spot
CAMERA_FAR_M = 400     # "unmapped": none within this (in between, the estimate can't tell)

OVERPASS_QUERY = """[out:json][timeout:90];
nwr["surveillance:type"~"^ALPR$",i]({s},{w},{n},{e});
out center;"""


def camera_rows_from(path: Path) -> list[tuple]:
    """(id, lat, lon, kind, brand, operator, direction) from an Overpass JSON export, GeoJSON,
    GPX (overpass turbo's Export menu has all three) or a CSV with lat/lon columns."""
    text = path.read_text(encoding="utf-8", errors="replace")
    head = text.lstrip()[:200].lower()
    out = []

    def tagged(t: dict, ident, lat, lon):
        if lat is None or lon is None:
            return
        t = {str(k).lower(): v for k, v in (t or {}).items()}
        out.append((str(ident) if ident is not None else f"{float(lat):.6f},{float(lon):.6f}",
                    float(lat), float(lon),
                    t.get("surveillance:type") or t.get("surveillance") or None,
                    t.get("manufacturer") or t.get("brand") or None, t.get("operator") or None,
                    t.get("camera:direction") or t.get("direction") or None))
    if head.startswith("{") or head.startswith("["):
        data = json.loads(text)
        if isinstance(data, dict) and "elements" in data:                       # Overpass JSON
            for el in data["elements"]:
                c = el.get("center") or {}
                tagged(el.get("tags"), f"{el.get('type', 'node')}/{el.get('id')}",
                       el.get("lat", c.get("lat")), el.get("lon", c.get("lon")))
        else:                                                                   # GeoJSON
            feats = data.get("features", []) if isinstance(data, dict) else data
            for ft in feats:
                g = ft.get("geometry") or {}
                if g.get("type") != "Point":
                    continue
                props = ft.get("properties") or {}
                tagged(props.get("tags", props), props.get("@id") or ft.get("id") or props.get("id"),
                       g["coordinates"][1], g["coordinates"][0])
    elif "<gpx" in head or "<?xml" in head:                                     # GPX waypoints
        import xml.etree.ElementTree as ET
        root = ET.fromstring(text)
        for wpt in root.iter():
            if wpt.tag.rsplit("}", 1)[-1] != "wpt":
                continue
            name = next((c.text for c in wpt if c.tag.rsplit("}", 1)[-1] == "name"), None)
            tagged({}, name, wpt.get("lat"), wpt.get("lon"))
    else:                                                                       # CSV
        rows = list(csv.DictReader(text.splitlines()))
        for r in rows:
            r = {k.strip().lower(): (v or "").strip() for k, v in r.items() if k}
            lat = r.get("lat") or r.get("latitude") or r.get("y")
            lon = r.get("lon") or r.get("lng") or r.get("longitude") or r.get("x")
            try:
                tagged(r, r.get("id") or r.get("@id") or r.get("osm_id"), float(lat), float(lon))
            except (TypeError, ValueError):
                continue
    return out


def apply_cameras(con) -> None:
    """Give each located device the nearest known camera within 1 km (camera_m and its spot)."""
    for col, typ in (("camera_m", "DOUBLE"), ("camera_id", "VARCHAR"),
                     ("camera_lat", "DOUBLE"), ("camera_lon", "DOUBLE")):
        con.execute(f"ALTER TABLE networks ADD COLUMN IF NOT EXISTS {col} {typ}")
    con.execute("UPDATE networks SET camera_m = NULL, camera_id = NULL, camera_lat = NULL, camera_lon = NULL "
                "WHERE camera_m IS NOT NULL OR camera_id IS NOT NULL")
    if not con.execute("SELECT count(*) FROM known_cameras").fetchone()[0]:
        return
    con.execute(f"""
        UPDATE networks n SET camera_m = c.m, camera_id = c.id, camera_lat = c.lat, camera_lon = c.lon
        FROM (
            SELECT type, mac, min(d) AS m, arg_min(id, d) AS id, arg_min(lat, d) AS lat,
                   arg_min(lon, d) AS lon
            FROM (SELECT n.type, n.mac, k.id, k.lat, k.lon,
                         1000 * {km_between("n.est_lat", "n.est_lon", "k.lat", "k.lon")} AS d
                  FROM networks n
                  JOIN known_cameras k ON abs(k.lat - n.est_lat) < 0.01 AND abs(k.lon - n.est_lon) < 0.02
                  WHERE n.est_lat IS NOT NULL)
            WHERE d <= 1000
            GROUP BY type, mac
        ) c
        WHERE n.type = c.type AND n.mac = c.mac""")


def camera_html(r: dict, loaded: bool = True) -> str:
    """A popup line on the nearest known camera, with links to check it; once cameras are
    loaded, a device with none within 1 km says so rather than saying nothing."""
    if r.get("camera_m") is None:
        return ('<div style="margin-top:4px"><b>Nearest known camera</b>: none within 1 km</div>'
                if loaded else "")
    ident = html.escape(str(r["camera_id"] or ""))
    osm = ""
    if re.fullmatch(r"(node|way)/\d+", r["camera_id"] or ""):
        osm = (f' · <a href="https://www.openstreetmap.org/{ident}" target="_blank" '
               f'rel="noopener">{ident}</a>')
    return (f'<div style="margin-top:4px"><b>Nearest known camera</b>: {r["camera_m"]:.0f} m'
            f'{osm}<br>{coord_links(r["camera_lat"], r["camera_lon"])}</div>')


def data_bbox(con) -> tuple[float, float, float, float] | None:
    """(south, west, north, east) around where you've driven, padded a little."""
    r = con.execute("""
        SELECT quantile_cont(lat, 0.01), quantile_cont(lon, 0.01),
               quantile_cont(lat, 0.99), quantile_cont(lon, 0.99)
        FROM sightings WHERE lat IS NOT NULL AND NOT (lat = 0 AND lon = 0)""").fetchone()
    if r is None or r[0] is None:
        return None
    pad = 0.03
    return (round(r[0] - pad, 4), round(r[1] - pad, 4), round(r[2] + pad, 4), round(r[3] + pad, 4))


def cmd_cameras(args):
    con = connect(args.db)
    what = args.what or "status"
    if what == "query":
        bb = data_bbox(con)
        if not bb:
            sys.exit("No located sightings yet, so there's no area to ask about. Ingest a drive first.")
        print("Paste this into https://overpass-turbo.eu and press Run. The map doesn't move to the\n"
              "results: click the magnifying glass (zoom to data), or check the Data tab. Then\n"
              "Export > raw OSM data (JSON; GeoJSON or GPX work too) and:  wd.py cameras import FILE\n")
        print(OVERPASS_QUERY.format(s=bb[0], w=bb[1], n=bb[2], e=bb[3]))
        print('\nEvery kind of surveillance camera instead: nwr["man_made"="surveillance"](...).  '
              "Just a count: change the last line to  out count;")
        return
    if what == "import":
        if not args.files:
            sys.exit("Which file? wd.py cameras import FILE...   (wd.py cameras query shows how to get one)")
        rows = []
        for f in args.files:
            path = Path(f).expanduser()
            if not path.is_file():
                sys.exit(f"No such file: {f}")
            try:
                got = camera_rows_from(path)
            except (ValueError, json.JSONDecodeError) as e:
                sys.exit(f"Couldn't read {f}: {e}")
            print(f"  {path.name}: {len(got):,} cameras")
            rows += [(*r, path.name) for r in got]
        if not rows:
            sys.exit("No camera locations found in that. Export raw OSM data (JSON), GeoJSON or GPX "
                     "from overpass turbo, or a CSV with lat and lon columns.")
        con.execute("BEGIN")
        if not args.add:
            con.execute("DELETE FROM known_cameras")
        now = datetime.now()
        con.executemany("INSERT INTO known_cameras VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        [(*r, now) for r in rows])
        con.execute("DELETE FROM known_cameras WHERE rowid NOT IN "
                    "(SELECT min(rowid) FROM known_cameras GROUP BY id)")         # the same camera twice
        con.execute("COMMIT")
        n = con.execute("SELECT count(*) FROM known_cameras").fetchone()[0]
        print(f"{'Added; now' if args.add else 'Loaded'} {n:,} known cameras.")
        if has_networks(con):
            apply_cameras(con)
            near = con.execute(f"SELECT count(*) FROM networks WHERE camera_m <= {CAMERA_NEAR_M}").fetchone()[0]
            print(f"{near:,} of your devices are within {CAMERA_NEAR_M} m of one.")
            if query_by_name(con, "surveillance"):
                print("Camera-like devices nobody has mapped yet:  wd.py report @surveillance unmapped\n"
                      "On a map, each with its nearest known camera:  wd.py sql @surveillance -m -p")
        return
    if what == "clear":
        con.execute("DELETE FROM known_cameras")
        if has_networks(con):
            apply_cameras(con)
        print("Removed the known cameras.")
        return
    n, src, when = con.execute("SELECT count(*), string_agg(DISTINCT source, ', '), max(imported_at) "
                               "FROM known_cameras").fetchone()
    if not n:
        print("No known cameras loaded. To check camera-like devices against DeFlock's map:\n"
              "  1. wd.py cameras query    prints an Overpass query for the area you've driven\n"
              "  2. run it at https://overpass-turbo.eu and Export the result (JSON, GeoJSON or GPX)\n"
              "  3. wd.py cameras import FILE\n"
              "Then the filter words `mapped` and `unmapped`, and `camera=..150` (metres), work, and map\n"
              "popups show the nearest known camera.")
        return
    print(f"{n:,} known cameras from {src}, loaded {fmt(when)}.")
    print_table(con, "By kind and maker", """
        SELECT coalesce(kind, '?') AS kind, coalesce(brand, '?') AS maker, count(*) AS cameras
        FROM known_cameras GROUP BY ALL ORDER BY cameras DESC LIMIT 12""")
    if has_networks(con) and networks_current(con):
        print_table(con, "Your devices near them", f"""
            SELECT count(*) FILTER (WHERE camera_m <= {CAMERA_NEAR_M}) AS within_{CAMERA_NEAR_M}m,
                   count(*) FILTER (WHERE camera_m <= 1000) AS within_1km
            FROM networks""")


# --------------------------------------------------------------------------- report

def cmd_report(args):
    con = connect(args.db)
    require_networks(con)
    top = int(args.top)
    where = filter_sql(args, con)
    # Every section reads these views, so the whole report follows the filters.
    make_nets(con, where)
    con.execute("""CREATE OR REPLACE TEMP VIEW sights AS
                   SELECT s.* FROM sightings s SEMI JOIN nets n ON n.mac = s.mac AND n.type = s.type""")
    if where != "TRUE":
        n = con.execute("SELECT count(*) FROM nets").fetchone()[0]
        print(f"Filtered to {n:,} devices: {describe_filters(args)}")
        if n == 0:
            hint = no_match_hint(getattr(args, "terms", None))
            sys.exit(hint or "Nothing matches those filters.")
    pct = "round(100.0 * count(*) / sum(count(*)) OVER (), 1) AS pct"
    bt_types = "('BLE', 'BT')"

    print_table(con, "Overview", """
        SELECT type, count(*) AS devices, sum(n_sightings) AS sightings,
               count(est_lat) AS located,
               CAST(min(first_seen) AS DATE) AS first, CAST(max(last_seen) AS DATE) AS last
        FROM nets GROUP BY type ORDER BY devices DESC""")
    print_table(con, "Logs imported", """
        SELECT count(*) AS files, sum(n_rows) AS rows,
               string_agg(DISTINCT coalesce(model, '?'), ', ') AS devices
        FROM files""")

    print_table(con, "Wi-Fi security", f"""
        SELECT security, count(*) AS networks, {pct}
        FROM nets WHERE type = 'WIFI' GROUP BY 1 ORDER BY networks DESC""")
    print_table(con, "Wi-Fi legacy / notable configs", """
        SELECT count(*) FILTER (WHERE security = 'Open')                 AS open,
               count(*) FILTER (WHERE security = 'WEP')                  AS wep,
               count(*) FILTER (WHERE tkip_only)                         AS tkip_only,
               count(*) FILTER (WHERE wps)                               AS wps_advertised,
               count(*) FILTER (WHERE security = 'WPA2/WPA3 transition') AS wpa3_transition,
               count(*) FILTER (WHERE ssid IS NULL)                      AS hidden_ssid
        FROM nets WHERE type = 'WIFI'""")
    print_table(con, "Wi-Fi bands", f"""
        SELECT coalesce(band, 'unknown') AS band, count(*) AS networks, {pct}
        FROM nets WHERE type = 'WIFI' GROUP BY 1 ORDER BY networks DESC""")
    print_table(con, "2.4 GHz channels", f"""
        SELECT channel, count(*) AS networks, {pct}
        FROM nets WHERE type = 'WIFI' AND band = '2.4 GHz' GROUP BY 1 ORDER BY channel""")
    print_table(con, "Top 5 GHz channels", f"""
        SELECT channel, count(*) AS networks, {pct}
        FROM nets WHERE type = 'WIFI' AND band = '5 GHz'
        GROUP BY 1 ORDER BY networks DESC LIMIT {top}""")
    print_table(con, "Locally administered BSSIDs (virtual APs, hotspots, mesh)", f"""
        SELECT locally_administered, count(*) AS networks, {pct}
        FROM nets WHERE type = 'WIFI' GROUP BY 1 ORDER BY 1""")
    print_table(con, f"Top {top} Wi-Fi vendors (globally unique BSSIDs)", f"""
        SELECT coalesce(vendor, '(unknown)') AS vendor, count(*) AS networks, {pct}
        FROM nets WHERE type = 'WIFI' AND NOT locally_administered
        GROUP BY 1 ORDER BY networks DESC LIMIT {top}""")
    print_table(con, f"Top {top} SSIDs by BSSID count", f"""
        SELECT ssid, count(*) AS bssids, mode(security) AS security
        FROM nets WHERE type = 'WIFI' AND ssid IS NOT NULL
        GROUP BY 1 ORDER BY bssids DESC LIMIT {top}""")

    if con.execute(f"SELECT count(*) FROM nets WHERE type IN {bt_types}").fetchone()[0]:
        print_table(con, f"Top {top} Bluetooth manufacturers (advertised company ID)", f"""
            SELECT coalesce(bt_company, 'ID ' || mfgr_id, '(none advertised)') AS manufacturer,
                   count(*) AS devices, {pct}
            FROM nets WHERE type IN {bt_types}
            GROUP BY 1 ORDER BY devices DESC LIMIT {top}""")
        print_table(con, "Bluetooth address types", f"""
            SELECT CASE random_addr WHEN TRUE THEN 'random (rotates)' WHEN FALSE THEN 'fixed'
                   ELSE 'unknown (not from OUI SPY)' END AS address, count(*) AS devices, {pct}
            FROM nets WHERE type IN {bt_types} GROUP BY 1 ORDER BY devices DESC""")
        print_table(con, f"Top {top} Bluetooth device classes (advertised appearance)", f"""
            SELECT coalesce(device_class, '(not advertised)') AS class, count(*) AS devices, {pct}
            FROM nets WHERE type IN {bt_types} GROUP BY 1 ORDER BY devices DESC LIMIT {top}""")
        print_table(con, f"Top {top} Bluetooth device names", f"""
            SELECT ssid AS name, count(*) AS devices
            FROM nets WHERE type IN {bt_types} AND ssid IS NOT NULL
            GROUP BY 1 ORDER BY devices DESC LIMIT {top}""")

    if con.execute("SELECT count(*) FROM nets WHERE tags IS NOT NULL").fetchone()[0]:
        print_table(con, f"Top {top} signature matches", f"""
            SELECT t.tag, (SELECT string_agg(DISTINCT category, '; ') FROM signatures
                           WHERE family = t.tag) AS category,
                   count(*) FILTER (WHERE type = 'WIFI') AS wifi,
                   count(*) FILTER (WHERE type <> 'WIFI') AS bluetooth,
                   CAST(max(last_seen) AS DATE) AS last_seen
            FROM (SELECT unnest(tags) AS tag, type, last_seen
                  FROM nets WHERE tags IS NOT NULL) t
            GROUP BY t.tag ORDER BY wifi + bluetooth DESC LIMIT {top}""")

    if con.execute("SELECT count(*) FROM device_svc SEMI JOIN nets USING (type, mac)").fetchone()[0]:
        print_table(con, f"Top {top} advertised Bluetooth services", f"""
            SELECT d.svc AS uuid, coalesce(u.name, '') AS name, count(DISTINCT d.mac) AS devices
            FROM (SELECT d.* FROM device_svc d SEMI JOIN nets n ON n.mac = d.mac AND n.type = d.type) d LEFT JOIN bt_uuid u ON u.uuid16 = d.svc16
            GROUP BY ALL ORDER BY devices DESC LIMIT {top}""")

    if con.execute("SELECT count(*) FROM ray_recordings").fetchone()[0]:
        print_table(con, f"Most recent {top} Rayhunter recordings", f"""
            SELECT r.name, r.first_ts AS started, r.last_ts AS ended, r.n_rows AS packets,
                   count(a.level) FILTER (WHERE a.level_n >= 1) AS alerts,
                   count(a.lat) FILTER (WHERE a.level_n >= 1) AS located,
                   (SELECT count(*) FROM ray_gps g WHERE g.recording = r.name) AS gps_fixes,
                   r.rayhunter_version AS version
            FROM ray_recordings r LEFT JOIN ray_alerts a ON a.recording = r.name
            GROUP BY ALL ORDER BY r.first_ts DESC NULLS LAST LIMIT {top}""")
        print_table(con, "Rayhunter alerts by analyzer (all recordings; filters don't apply)", """
            SELECT analyzer, level, count(*) AS alerts, count(lat) AS located,
                   CAST(max(coalesce(real_ts, packet_ts)) AS DATE) AS last
            FROM ray_alerts GROUP BY ALL ORDER BY max(level_n) DESC, alerts DESC""")
        print_table(con, f"Latest {top} Rayhunter alerts, Low and above", f"""
            SELECT coalesce(real_ts, packet_ts) AS time_utc, level, analyzer, message,
                   coalesce(loc_source, 'not located') AS located_by
            FROM ray_alerts WHERE level_n >= 1
            ORDER BY packet_ts DESC NULLS LAST LIMIT {top}""")

    if con.execute("SELECT count(*) FROM wardrives").fetchone()[0]:
        print_table(con, f"Most recent {top} OUI SPY wardrives", f"""
            WITH p AS (
                SELECT session, node, lat, lon,
                       lag(lat) OVER w AS plat, lag(lon) OVER w AS plon
                FROM tracks WINDOW w AS (PARTITION BY session, node, segment ORDER BY seq)),
            km AS (
                SELECT session, max(km) AS km FROM (
                    SELECT session, node, sum({km_between("plat", "plon", "lat", "lon")}) AS km
                    FROM p WHERE plat IS NOT NULL GROUP BY ALL)
                GROUP BY session)
            SELECT w.id, w.label, w.start_ts AS started, w.end_ts AS ended,
                   round(any_value(km.km), 1) AS km,
                   count(s.mac) AS sightings, count(DISTINCT s.mac) AS devices,
                   count(DISTINCT s.mac) FILTER (WHERE s.type = 'WIFI') AS wifi,
                   string_agg(DISTINCT s.node, ', ') AS nodes
            FROM wardrives w JOIN sights s ON s.session = w.id
            LEFT JOIN km ON km.session = w.id
            GROUP BY w.id, w.label, w.start_ts, w.end_ts
            ORDER BY w.start_ts DESC NULLS LAST LIMIT {top}""")

    print_table(con, f"Most recent {top} days", f"""
        SELECT CAST(seen_at AS DATE) AS day, count(*) AS sightings,
               count(DISTINCT mac) AS unique_devices
        FROM sights WHERE seen_at IS NOT NULL
        GROUP BY 1 ORDER BY 1 DESC LIMIT {top}""")

    if args.map is not None:
        write_map(con, where, args.map or auto_map_name(args), args)



# --------------------------------------------------------------------------- channels

UNII = [("UNII-1 (36-48)", 36, 48, False), ("UNII-2 DFS (52-64)", 52, 64, True),
        ("UNII-2e DFS (100-144)", 100, 144, True), ("UNII-3 (149-165)", 149, 165, False)]


def cmd_channels(args):
    """How crowded each Wi-Fi channel is (within the filters, e.g. near=home,300), and the
    quietest channels to pick for your own access point."""
    con = connect(args.db)
    require_networks(con)
    where = filter_sql(args, con)
    if where == "TRUE":
        print("Tip: narrow it to one place, e.g.  wd.py channels near=home,300")
    else:
        print(f"Networks matching: {describe_filters(args)}")
    rows = con.execute(f"""
        SELECT band, channel, count(*) AS n,
               count(*) FILTER (WHERE best_rssi >= -70) AS strong
        FROM networks WHERE type = 'WIFI' AND channel > 0 AND band IS NOT NULL AND {where}
        GROUP BY ALL""").fetchall()
    if not rows:
        sys.exit("No Wi-Fi networks with a channel match those filters.")
    by = {}
    for band, ch, n, strong in rows:
        by.setdefault(band, {})[ch] = (n, strong)

    def load(n, strong):           # strong signals (-70 dBm or better) count double
        return n + strong

    two = by.get("2.4 GHz", {})
    if two:
        print("\n== 2.4 GHz ==")
        print("  channel  networks  strong  overlap load")
        scores = {}
        for ch in range(1, 15):
            # 20 MHz channels 5 MHz apart: anything within 4 channels overlaps, more if closer
            score = sum(load(*two[c]) * (1 - abs(c - ch) / 5) for c in two if abs(c - ch) <= 4)
            scores[ch] = score
            if ch in two or ch in (1, 6, 11):
                n, strong = two.get(ch, (0, 0))
                print(f"  {ch:>7}  {n:>8}  {strong:>6}  {score:>12.1f}")
        best = min((1, 6, 11), key=lambda c: scores[c])
        print(f"  Quietest of 1 / 6 / 11 (the non-overlapping ones): channel {best}")
    five = by.get("5 GHz", {})
    if five:
        print("\n== 5 GHz ==")
        print("  block                   networks  strong  busiest channels")
        for name, lo, hi, _dfs in UNII:
            chans = {c: v for c, v in five.items() if lo <= c <= hi}
            n = sum(v[0] for v in chans.values())
            strong = sum(v[1] for v in chans.values())
            busiest = ", ".join(f"{c} ({v[0]})" for c, v in sorted(chans.items(), key=lambda kv: -kv[1][0])[:4])
            print(f"  {name:<22}  {n:>8}  {strong:>6}  {busiest or '-'}")
        # Wide (40/80 MHz) networks cover their whole block, not just their primary channel,
        # so pick the quieter block first, then the emptiest channel in it.
        blocks = {(name, lo, hi): sum(load(*v) for c, v in five.items() if lo <= c <= hi)
                  for name, lo, hi, dfs in UNII if not dfs}
        name, lo, hi = min(blocks, key=blocks.get)
        mid = (lo + hi) / 2
        best = min(range(lo, hi + 1, 4), key=lambda c: (load(*five.get(c, (0, 0))), abs(c - mid)))
        print(f"  Quieter non-DFS block: {name}; its emptiest channel is {best}."
              "\n  DFS channels (52-144) are often emptier still, if your router supports them.")
    six = by.get("6 GHz", {})
    if six:
        print(f"\n== 6 GHz ==\n  {sum(v[0] for v in six.values())} networks on "
              f"{len(six)} channels: plenty of room; any preferred scanning channel (5, 21, 37, ...) works.")


# --------------------------------------------------------------------------- map

COLORS = {
    "Open": "#d62728", "WEP": "#ff7f0e", "WPA (legacy)": "#e377c2",
    "WPA2-Personal": "#1f77b4", "WPA2/WPA3 transition": "#17becf",
    "WPA3-Personal": "#2ca02c", "OWE (Enhanced Open)": "#bcbd22",
    "Enterprise": "#9467bd", "BLE": "#8c564b", "BT": "#7f7f7f",
}
# for a query's own categories (sql --map with a kind or category column), in order of size
QUERY_COLORS = ["#1f77b4", "#d62728", "#2ca02c", "#ff7f0e", "#9467bd", "#17becf", "#e377c2",
                "#8c564b", "#bcbd22", "#393b79", "#ad494a", "#637939", "#7f7f7f"]


def query_categories(con, q: str, cols: set) -> dict | None:
    """{(type, mac) or mac: label} from a query's kind or category column, so its map lists
    those categories (one layer each) instead of security types."""
    col = next((c for c in ("category", "kind") if c in cols), None)
    if not col:
        return None
    typed = "type" in cols
    rows = con.execute(f"SELECT {'type, ' if typed else ''}mac, CAST({col} AS VARCHAR) "
                       f"FROM ({q}\n) q WHERE mac IS NOT NULL").fetchall()
    out: dict = {}
    for r in rows:
        key = (r[0], r[1]) if typed else r[0]
        out.setdefault(key, r[-1] or "other")
    return out


SHORT_FLAGS = "mscpg"     # -m --map, -s --serve, -c --coverage, -p --coords, -g --group-ssid


def expand_short_flags(argv: list[str]) -> list[str]:
    """-scp -> -s -c -p, so bundled map flags work even though -m and -g take optional values."""
    out = []
    for a in argv:
        if re.fullmatch(rf"-[{SHORT_FLAGS}]{{2,}}", a) and len(set(a[1:])) == len(a) - 1:
            out += [f"-{ch}" for ch in a[1:]]
        else:
            out.append(a)
    return out


def auto_map_name(args, query: str | None = None) -> str:
    """A map file name from what was asked: map-car-devices-list.html, map-not-near-home.html,
    or map.html when there is nothing to go on."""
    if query is not None:
        q = query.strip()
        words = [q[1:]] if re.fullmatch(r"@[A-Za-z0-9][A-Za-z0-9_-]*", q) else ["sql"]
    else:
        words = list(getattr(args, "terms", None) or [])
    if getattr(args, "where", None):
        words.append("where")
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", " ".join(words)).strip("-.")[:60].rstrip("-.")
    return f"map-{slug}.html" if slug else "map.html"


def cmd_map(args):
    con = connect(args.db)
    require_networks(con)
    write_map(con, filter_sql(args, con), args.output or auto_map_name(args), args)


def metres(lat1, lon1, lat2, lon2) -> float:
    from math import asin, cos, radians, sin, sqrt
    a = (sin(radians(lat2 - lat1) / 2) ** 2 +
         cos(radians(lat1)) * cos(radians(lat2)) * sin(radians(lon2 - lon1) / 2) ** 2)
    return 6371000 * 2 * asin(sqrt(min(1.0, a)))


def add_routes(con, m, sessions, zones, step_m: float = 15.0):
    """Draw the OUI SPY routes of these wardrives (one node each, the one with the most
    points). Points are thinned to one per ~15 m. Routes obey near= / not near= filters,
    so a map that leaves out home doesn't show the drive leaving it either."""
    import folium
    if not sessions:
        return
    lst = ",".join(sql_str(x) for x in sessions)
    best = dict(con.execute(f"""
        SELECT session, arg_max(node, n) FROM (
            SELECT session, node, count(*) AS n FROM tracks WHERE session IN ({lst}) GROUP BY ALL)
        GROUP BY session""").fetchall())
    if not best:
        return
    labels = dict(con.execute(f"SELECT id, label FROM wardrives WHERE id IN ({lst})").fetchall())
    pts = con.execute(f"""
        SELECT session, node, segment, lat, lon FROM tracks WHERE session IN ({lst})
        ORDER BY session, node, segment, seq""").fetchall()

    def allowed(la, lo):
        return zone_ok(zones, la, lo)

    lines, cur, key = [], [], None
    for sess, node, seg, la, lo in pts:
        if best.get(sess) != node:
            continue
        if (sess, seg) != key or not allowed(la, lo):
            if len(cur) > 1:
                lines.append((key[0], cur))
            cur, key = [], (sess, seg)
            if not allowed(la, lo):
                continue
        if not cur or metres(cur[-1][0], cur[-1][1], la, lo) >= step_m:
            cur.append((la, lo))
    if len(cur) > 1:
        lines.append((key[0], cur))
    if not lines:
        return
    fg = folium.FeatureGroup(name=f"Drive routes ({len(best)})")
    for sess, line in lines:
        folium.PolyLine(line, color="#444444", weight=3, opacity=0.6,
                        tooltip=html.escape(f"{sess}: {labels.get(sess) or ''}")).add_to(fg)
    fg.add_to(m)


def zone_ok(zones, la: float, lo: float) -> bool:
    """False if a point falls inside a `not near=` zone or outside a `near=` zone."""
    for kind, zl, zo, r in zones or []:
        inside = metres(la, lo, zl, zo) <= r
        if (kind == "out" and inside) or (kind == "in" and not inside):
            return False
    return True


def convex_hull(pts: list[tuple[float, float]]) -> list[tuple[float, float]]:
    """Monotone-chain convex hull of (x, y) points, counter-clockwise."""
    pts = sorted(set(pts))
    if len(pts) <= 2:
        return pts

    def cross(o, a, b):
        return (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0])
    lower, upper = [], []
    for pt in pts:
        while len(lower) >= 2 and cross(lower[-2], lower[-1], pt) <= 0:
            lower.pop()
        lower.append(pt)
    for pt in reversed(pts):
        while len(upper) >= 2 and cross(upper[-2], upper[-1], pt) <= 0:
            upper.pop()
        upper.append(pt)
    return lower[:-1] + upper[:-1]


COVERAGE_PLACE_M = 300     # fixes within this of each other are one place


def coverage_places(xy: list[tuple[float, float]], link_m: float,
                    drop_lone_m: float | None = None) -> list[list[tuple[float, float]]]:
    """Single-linkage groups of points (metres): two points within link_m share a group, so a road
    heard end to end stays one place. Near-linear: points are bucketed into cells half link_m wide
    (everything in one cell is within link_m, so a cell joins as a whole), and neighbouring cells
    are only compared point by point when their bounding boxes can't settle it. With drop_lone_m,
    a group of one fix with no other fix within that distance (a GPS jump) is dropped, unless
    that would drop everything."""
    import math
    if not xy:
        return []
    s = link_m / 2.0
    cells: dict = {}
    for p in xy:
        cells.setdefault((math.floor(p[0] / s), math.floor(p[1] / s)), []).append(p)
    keys = list(cells)
    index = {k: i for i, k in enumerate(keys)}
    box = []
    for k in keys:
        ps = cells[k]
        box.append((min(p[0] for p in ps), max(p[0] for p in ps), min(p[1] for p in ps), max(p[1] for p in ps)))
    parent = list(range(len(keys)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i
    lim2 = link_m * link_m
    for a, (gx, gy) in enumerate(keys):
        ax0, ax1, ay0, ay1 = box[a]
        for dx in range(-2, 3):
            for dy in range(-2, 3):
                b = index.get((gx + dx, gy + dy))
                if b is None or b <= a or find(a) == find(b):
                    continue
                bx0, bx1, by0, by1 = box[b]
                gapx, gapy = max(0.0, bx0 - ax1, ax0 - bx1), max(0.0, by0 - ay1, ay0 - by1)
                if gapx * gapx + gapy * gapy > lim2:
                    continue                    # too far apart anywhere
                spanx, spany = max(ax1, bx1) - min(ax0, bx0), max(ay1, by1) - min(ay0, by0)
                if spanx * spanx + spany * spany <= lim2 or any(
                        (p[0] - q[0]) ** 2 + (p[1] - q[1]) ** 2 <= lim2
                        for p in cells[keys[a]] for q in cells[keys[b]]):
                    parent[find(b)] = find(a)
    groups: dict = {}
    for i, k in enumerate(keys):
        groups.setdefault(find(i), []).extend(cells[k])
    out = list(groups.values())
    if drop_lone_m is not None and len(out) > 1:
        r = math.ceil(drop_lone_m / s)
        far2 = drop_lone_m * drop_lone_m

        def lone(g):
            if len(g) != 1:
                return False
            (x, y), (gx, gy) = g[0], (math.floor(g[0][0] / s), math.floor(g[0][1] / s))
            return not any((p[0] - x) ** 2 + (p[1] - y) ** 2 <= far2 and p is not g[0]
                           for dx in range(-r, r + 1) for dy in range(-r, r + 1)
                           for p in cells.get((gx + dx, gy + dy), ()))
        out = [g for g in out if not lone(g)] or out
    return out


def coverage_area(fixes, centre: tuple[float, float], pad_m: float = 20.0):
    """Where a network was heard: one padded convex hull per place, where a place is a set of
    GPS fixes within COVERAGE_PLACE_M of each other (a tag seen on three drives gets three
    areas, not a sliver joining them). With 10+ fixes, a lone fix more than a kilometre from
    all the others is treated as a GPS jump and dropped, and so are fixes far beyond the rest
    of their place. Returns (rings as [[(lat, lon), ...], ...], reach in metres from centre,
    fixes used, number of places)."""
    import math
    clat, clon = centre
    kx = 111320.0 * math.cos(math.radians(clat))
    ky = 110540.0
    xy = [((f[1] - clon) * kx, (f[0] - clat) * ky) for f in fixes]
    if not xy:
        return None, 0.0, 0, 0
    groups = coverage_places(xy, COVERAGE_PLACE_M, drop_lone_m=1000.0 if len(xy) >= 10 else None)
    rings, used = [], []
    for g in groups:
        if len(g) >= 10:  # within a place: drop fixes beyond 1.5 x its 90th percentile distance
            mx, my = sum(p[0] for p in g) / len(g), sum(p[1] for p in g) / len(g)
            d = sorted(math.hypot(p[0] - mx, p[1] - my) for p in g)
            cutoff = max(d[int(0.9 * (len(d) - 1))] * 1.5, 50.0)
            g = [p for p in g if math.hypot(p[0] - mx, p[1] - my) <= cutoff]
        used += g
        hull = convex_hull(g)
        ring = convex_hull([(x + pad_m * math.cos(t), y + pad_m * math.sin(t))
                            for x, y in hull for t in (i * math.pi / 4 for i in range(8))])
        rings.append([(clat + y / ky, clon + x / kx) for x, y in ring])
    reach = max(math.hypot(x, y) for x, y in used)
    return rings, reach, len(used), len(rings)


def heard_over_text(reach: float, n_fix: int, n_places: int, ref: str) -> str:
    fixes = f"{n_fix:,} GPS fix{'es' if n_fix != 1 else ''}"
    if n_places > 1:
        avg = ", which is their weighted average" if ref == "the dot" else ""
        return (f"{n_places} separate places, up to {reach:,.0f} m from {ref}{avg} "
                f"({fixes}; shaded areas)")
    return f"up to {reach:,.0f} m from {ref} ({fixes}; shaded area)"


def area_clear_of_zones(rings, zones) -> bool:
    """False if any coverage area overlaps a `not near=` zone (it could span across home even
    though the fixes there were dropped)."""
    for kind, zl, zo, r in zones or []:
        if kind != "out":
            continue
        for poly in rings:
            if any(metres(la, lo, zl, zo) <= r for la, lo in poly):
                return False
            inside = False   # ray casting: is the zone's centre inside the polygon?
            for (y1, x1), (y2, x2) in zip(poly, poly[1:] + poly[:1]):
                if (y1 > zl) != (y2 > zl) and zo < (x2 - x1) * (zl - y1) / (y2 - y1) + x1:
                    inside = not inside
            if inside:
                return False
    return True


def load_fixes(con, where: str, limit: int, zones) -> dict:
    """GPS fixes of the networks a map shows: {(type, mac): [(lat, lon, rssi, unix time), ...]},
    one per ~1 m spot (strongest signal, latest time), using the same accuracy limit as
    `build`, without fixes inside `not near=` zones."""
    max_acc = build_settings(con)["max_accuracy"]
    rows = con.execute(f"""
        SELECT s.type, s.mac, round(s.lat, 5) AS la, round(s.lon, 5) AS lo,
               max(s.rssi), CAST(max(epoch(s.seen_at)) AS BIGINT)
        FROM sightings s
        JOIN (SELECT type, mac FROM networks WHERE est_lat IS NOT NULL AND {where}
              ORDER BY last_seen DESC NULLS LAST LIMIT {int(limit)}) n USING (type, mac)
        WHERE s.lat IS NOT NULL AND s.lon IS NOT NULL AND NOT (s.lat = 0 AND s.lon = 0)
          AND (s.acc_m IS NULL OR s.acc_m <= {float(max_acc)})
        GROUP BY ALL""").fetchall()
    out: dict = {}
    for typ, mac, la, lo, rssi, t in rows:
        if zone_ok(zones, la, lo):
            out.setdefault((typ, mac), []).append((la, lo, rssi, t))
    return out


def mac_family(mac: str) -> str | None:
    """Key shared by the BSSIDs of one access point. APs give each radio and each extra
    network (hidden backhaul, guest, IoT) a neighbouring address: usually only the last byte
    changes, and some also set the low bits of the first byte ('locally administered'). So
    the first byte's top half plus the middle four bytes identify the AP."""
    parts = (mac or "").upper().replace("-", ":").split(":")
    if len(parts) != 6:
        return None
    try:
        first = int(parts[0], 16) & 0xF0     # APs vary the low bits (02, 04, 08) of byte one
    except ValueError:
        return None
    return f"{first:02X}:" + ":".join(parts[1:5])


def leader_clusters(items: list, pos, meters: float) -> list[list]:
    """Greedy clusters: each item joins the first cluster whose seed is within `meters`.
    Items should come strongest-first so seeds are the best-placed ones. Seeds are kept in a
    grid with cells at least `meters` wide, so each item only measures against seeds in its
    own and the eight neighbouring cells (a chain SSID seen across a county has thousands)."""
    import math
    if not items:
        return []
    ps = [pos(it) for it in items]
    widest = max(abs(la) for la, _ in ps)
    dlat = meters / 110000.0 + 1e-9                     # a degree is 110.6-111.7 km: cells >= meters
    dlon = meters / (110000.0 * max(math.cos(math.radians(min(widest, 89.0))), 0.01)) + 1e-9
    seeds: list[tuple[float, float]] = []
    clusters: list[list] = []
    grid: dict = {}
    for it, (la, lo) in zip(items, ps):
        gy, gx = math.floor(la / dlat), math.floor(lo / dlon)
        best = None
        for cy in (gy - 1, gy, gy + 1):
            for cx in (gx - 1, gx, gx + 1):
                for ci in grid.get((cy, cx), ()):
                    if (best is None or ci < best) and metres(seeds[ci][0], seeds[ci][1], la, lo) <= meters:
                        best = ci
                        break                            # a cell's list is in creation order
        if best is None:
            grid.setdefault((gy, gx), []).append(len(clusters))
            seeds.append((la, lo))
            clusters.append([it])
        else:
            clusters[best].append(it)
    return clusters


def group_by_ssid(rows: list[dict], meters: float):
    """Split rows into (singles, groups) of Wi-Fi networks to draw as one bubble:
      1. BSSIDs of one access point (neighbouring MACs, see mac_family) close together,
         hidden networks included;
      2. networks sharing an SSID within `meters` of each other.
    Groups seeded on the strongest signal keep a group's spread to about 2 x meters, so a
    chain SSID (xfinitywifi, a store's guest network) gets one bubble per place."""
    wifi = [r for r in rows if r["type"] == "WIFI"]
    singles = [r for r in rows if r["type"] != "WIFI"]
    wifi.sort(key=lambda r: -(r["best_rssi"] if r["best_rssi"] is not None else -200))

    # 1. access points: lists of rows
    by_fam: dict[str, list[dict]] = {}
    units: list[list[dict]] = []
    for r in wifi:
        fam = mac_family(r["mac"])
        if fam:
            by_fam.setdefault(fam, []).append(r)
        else:
            units.append([r])
    for members in by_fam.values():
        units += leader_clusters(members, lambda r: (r["est_lat"], r["est_lon"]), min(meters, 150))

    # 2. join access points that share an SSID nearby (union-find over units)
    parent = list(range(len(units)))
    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i
    by_ssid: dict[str, list[int]] = {}
    for i, u in enumerate(units):
        for name in {r["ssid"] for r in u if r["ssid"]}:
            by_ssid.setdefault(name, []).append(i)
    for idx in by_ssid.values():
        if len(idx) < 2:
            continue
        seed_pos = lambda i: (units[i][0]["est_lat"], units[i][0]["est_lon"])
        for c in leader_clusters(idx, seed_pos, meters):
            for i in c[1:]:
                parent[find(i)] = find(c[0])

    merged: dict[int, list[dict]] = {}
    for i, u in enumerate(units):
        merged.setdefault(find(i), []).extend(u)
    groups = []
    for g in merged.values():
        (groups.append(g) if len(g) > 1 else singles.append(g[0]))
    return singles, groups


class MapData:
    """Everything a map draws per device, as plain data. The page draws it with Leaflet
    directly (MAP_DRAW_JS): building a folium object per marker took ~2 ms each, so 15,000
    devices meant half a minute and a 40+ MB file."""

    def __init__(self):
        self.popups: list[str] = []
        self._popup_ix: dict[str, int] = {}
        self.layers: list[dict] = []
        self.hits: dict[str, list] = {}     # map item id -> flat [lat, lon, rssi, time, ...]
        self.filter: dict | None = None     # {"title", "vals", "n"}: the security filter, if any
        self.layer_title: str = ""          # what the colours mean, shown over the layer list

    def add_hits(self, wd_id: str, fixes) -> None:
        flat = []
        for la, lo, rssi, t in fixes:
            flat += [la, lo, rssi, t]
        if flat:
            self.hits[wd_id] = flat

    def popup(self, body: str) -> int:
        """Store a popup once; a bubble's dot, circle and area share one."""
        ix = self._popup_ix.get(body)
        if ix is None:
            ix = self._popup_ix[body] = len(self.popups)
            self.popups.append(body)
        return ix

    def layer(self, fg_name: str, cluster_name: str, color: str, kind: str) -> dict:
        lay = {"fg": fg_name, "cl": cluster_name, "c": color, "k": kind, "d": [], "s": []}
        self.layers.append(lay)
        return lay

    def json(self) -> str:
        # ensure_ascii and "<\/" keep the data from ever closing the <script> it sits in
        return json.dumps({"popups": self.popups, "layers": self.layers, "hits": self.hits,
                           "filter": self.filter, "layerTitle": self.layer_title},
                          ensure_ascii=True, separators=(",", ":")).replace("</", "<\\/")


def ll(la: float, lo: float) -> list[float]:
    return [round(la, 6), round(lo, 6)]


def add_coverage_shape(lay: dict, poly, popup_ix: int, wd_id: str, f: int = -1) -> None:
    """The area a network was heard over: light fill, dashed outline, drawn behind its dot."""
    lay["s"].append({"t": "cov", "id": wd_id, "p": popup_ix, "f": f,     # one ring per place; ~1 m is plenty
                     "ll": [[[round(a, 5), round(b, 5)] for a, b in ring] for ring in poly]})


def add_ssid_bubble(data: MapData, lay: dict, g: list[dict], fixes: dict | None = None,
                    zones=None, wd_id: str = "", fv: int = -1) -> None:
    """One circle around every network in a group, with a combined popup, plus (with
    --coverage) the area the group was heard over."""
    lat = sum(r["est_lat"] for r in g) / len(g)
    lon = sum(r["est_lon"] for r in g) / len(g)
    radius = max(metres(lat, lon, r["est_lat"], r["est_lon"]) for r in g) + 30
    poly, reach, n_fix, n_places = None, 0.0, 0, 0
    if fixes is not None:
        pts = [pt for r in g for pt in fixes.get((r["type"], r["mac"]), [])]
        if pts:
            poly, reach, n_fix, n_places = coverage_area(pts, (lat, lon))
            if not area_clear_of_zones(poly, zones):
                poly = None

    def tally(values, top=4):
        c = collections.Counter(v for v in values if v not in (None, ""))
        return ", ".join(f"{k} ({n})" if n > 1 else str(k) for k, n in c.most_common(top)) or None

    firsts = [r["first_seen"] for r in g if r["first_seen"]]
    lasts = [r["last_seen"] for r in g if r["last_seen"]]
    tags = sorted({t for r in g for t in (r["tags"] or [])})
    sessions = sorted({x for r in g for x in (r["sessions"] or [])})
    macs = [r["mac"] for r in sorted(g, key=lambda r: -(r["best_rssi"] or -200))]
    names = collections.Counter(r["ssid"] or "(hidden)" for r in g)
    label = " + ".join(n for n, _ in names.most_common(3)) + (" + ..." if len(names) > 3 else "")
    n_aps = len({mac_family(r["mac"]) or r["mac"] for r in g})
    best = max((r["best_rssi"] for r in g if r["best_rssi"] is not None), default=None)
    fields = [
        ("Signatures", ", ".join(tags) if tags else None),
        ("SSID", tally((r["ssid"] or "(hidden)" for r in g), top=6)),
        ("Networks", f"{len(g)} BSSIDs from about {n_aps} access point{'s' if n_aps != 1 else ''}, "
                     f"within {radius:,.0f} m"),
        ("Heard over", heard_over_text(reach, n_fix, n_places, "the middle") if poly else None),
        ("Security", tally(r["security"] for r in g)),
        ("Maker", tally(r["vendor"] for r in g)),
        ("Bands", tally(r["band"] for r in g)),
        ("WPS", f"{sum(1 for r in g if r['wps'])} of {len(g)}" if any(r["wps"] for r in g) else None),
        ("Best RSSI", best),
        ("Sightings", sum(r["n_sightings"] or 0 for r in g)),
        ("First seen", fmt(min(firsts)) if firsts else None),
        ("Last seen", fmt(max(lasts)) if lasts else None),
        ("Wardrives", ", ".join(sessions) if sessions else None),
        ("MACs", ", ".join(macs[:12]) + (f" +{len(macs) - 12} more" if len(macs) > 12 else "")),
    ]
    pix = data.popup(popup_html(fields))
    if fixes is not None:
        data.add_hits(wd_id, [f for r in g for f in fixes.get((r["type"], r["mac"]), [])])
    if poly:
        add_coverage_shape(lay, poly, pix, wd_id, fv)
    lay["s"].append({"t": "bub", "id": wd_id, "p": pix, "c": ll(lat, lon), "r": round(radius, 1),
                     "tip": f"{label} ({len(g)} BSSIDs)", "f": fv})
    # [lat, lon, id, label, rssi, n, popup, is_bubble, security-filter index]
    lay["d"].append(ll(lat, lon) + [wd_id, label, best, len(g), pix, 1, fv])


def popup_html(fields) -> str:
    return "<br>".join(f"<b>{k}:</b> {html.escape(str(v))}" for k, v in fields if v not in (None, ""))


def coord_links(lat: float, lon: float) -> str:
    """Coordinates plus links to OpenStreetMap's "query features" at the spot (which lists
    mapped objects there, DeFlock's ALPR entries included) and to DeFlock's map."""
    a, b = f"{float(lat):.6f}", f"{float(lon):.6f}"
    return (f'{a}, {b} · <a href="https://www.openstreetmap.org/query?lat={a}&amp;lon={b}#map=19/{a}/{b}" '
            f'target="_blank" rel="noopener">OSM</a> · <a href="https://maps.deflock.org/?lat={a}&amp;lng={b}&amp;zoom=18" '
            f'target="_blank" rel="noopener">DeFlock</a>')


def strongest_html(lat, lon, rssi, n_spots: int) -> str:
    sig = f" ({int(rssi)} dBm)" if rssi is not None else ""
    return (f"<br><b>Strongest signal{sig}:</b> {coord_links(lat, lon)}"
            f"<br><i>{n_spots:,} spot{'s' if n_spots != 1 else ''} heard: select the dot to show them</i>")


# Draws the devices from MapData (runs before MAP_UI_JS, on the same load event).
MAP_DRAW_JS = r"""
window.addEventListener("load", function () {
  var D = __DATA__, P = D.popups;
  // "Estimated position: lat, lon · OSM · DeFlock", built here rather than stored in every popup
  function coordLinks(la, lo) {
    var a = la.toFixed(6), b = lo.toFixed(6);
    return a + ", " + b + ' · <a href="https://www.openstreetmap.org/query?lat=' + a + "&amp;lon=" + b +
      "#map=19/" + a + "/" + b + '" target="_blank" rel="noopener">OSM</a> · ' +
      '<a href="https://maps.deflock.org/?lat=' + a + "&amp;lng=" + b + '&amp;zoom=18" target="_blank" rel="noopener">DeFlock</a>';
  }
  function coordLine(dot) {
    var ll = dot.getLatLng();
    return "<br><b>" + (dot.options.wdBub ? "Group centre" : "Estimated position") + ":</b> " +
      coordLinks(ll.lat, ll.lng);
  }
  window.wdCoordLinks = coordLinks;
  window.wdCoordLine = coordLine;
  function esc(t) {
    return String(t).replace(/[&<>"']/g, function (c) {
      return {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c];
    });
  }
  function size(s) {                // rough area, to draw big shapes first and small ones on top
    if (s.t === "bub") return s.r * s.r * 3.14;
    return s.ll.reduce(function (sum, ring) {   // one ring per place
      var la = ring.map(function (p) { return p[0]; }), lo = ring.map(function (p) { return p[1]; });
      return sum + (Math.max.apply(null, la) - Math.min.apply(null, la)) *
                   (Math.max.apply(null, lo) - Math.min.apply(null, lo)) * 1.2e10;
    }, 0);
  }
  var recs = [], off = {};            // per layer: its shapes and dots, for the security filter
  function shown(f) { return f == null || f < 0 || !off[f]; }
  D.layers.forEach(function (lay) {
    var fg = window[lay.fg], cl = window[lay.cl], c = lay.c;
    var rec = {fg: fg, cl: cl, shapes: [], dots: []};
    recs.push(rec);
    lay.s.forEach(function (s) { s.z = size(s); });
    lay.s.sort(function (a, b) { return b.z - a.z; });
    lay.s.forEach(function (s) {
      var o = s.t === "cov"
        ? {color: c, weight: 1.5, dashArray: "5 4", fill: true, fillColor: c, fillOpacity: 0.08}
        : {color: c, weight: 2, fill: true, fillColor: c, fillOpacity: 0.2, radius: s.r};
      o.wdId = s.id; o.wdRole = s.t; o.wdPopup = s.p; o.wdSize = s.z; o.wdF = s.f;
      var l = s.t === "cov" ? L.polygon(s.ll, o) : L.circle(s.c, o);
      if (s.tip) l.bindTooltip(esc(s.tip));
      fg.addLayer(l);
      rec.shapes.push({l: l, f: s.f});
    });
    var clustered = [];
    lay.d.forEach(function (d) {      // [lat, lon, id, label, rssi, n, popup, is_bubble, filter]
      var bub = d[7] === 1;
      var o = bub ? {radius: 4, weight: 0, fill: true, fillColor: c, fillOpacity: 0.9}
                  : {radius: 5, weight: 1, color: c, fill: true, fillColor: c, fillOpacity: 0.8};
      o.wdId = d[2]; o.wdRole = "dot"; o.wdLabel = d[3]; o.wdKind = lay.k; o.wdRssi = d[4]; o.wdN = d[5];
      o.wdBub = bub; o.wdF = d[8];
      var ix = d[6], m = L.circleMarker([d[0], d[1]], o);
      m.bindPopup(function () { return P[ix] + coordLine(m); }, {maxWidth: 340});
      if (bub) fg.addLayer(m);
      else { m.bindTooltip(esc(d[3])); clustered.push(m); }
      rec.dots.push({m: m, f: d[8], bub: bub});
    });
    cl.addLayers(clustered);          // one bulk add: far faster than adding one by one
  });
  // Re-add only what the security filter shows, in the original order (big areas underneath).
  window.wdFilter = D.filter;
  window.wdLayerTitle = D.layerTitle || "";
  window.wdFilterOff = off;
  window.wdFilterApply = function () {
    recs.forEach(function (rec) {
      rec.shapes.forEach(function (x) { rec.fg.removeLayer(x.l); });
      rec.dots.forEach(function (x) { if (x.bub) rec.fg.removeLayer(x.m); });
      rec.shapes.forEach(function (x) { if (shown(x.f)) rec.fg.addLayer(x.l); });
      rec.dots.forEach(function (x) { if (x.bub && shown(x.f)) rec.fg.addLayer(x.m); });
      rec.cl.clearLayers();
      rec.cl.addLayers(rec.dots.filter(function (x) { return !x.bub && shown(x.f); })
                               .map(function (x) { return x.m; }));
    });
  };
  window.wdPopups = P;
  window.wdHits = D.hits || {};
});
"""

# Click a network to fade the rest; zoom in to list the networks in view.
MAP_UI_CSS = """<style>
.wd-panel{background:rgba(255,255,255,.95);padding:6px 8px;border-radius:6px;
  box-shadow:0 1px 5px rgba(0,0,0,.35);font:12px/1.35 system-ui,sans-serif;width:320px}
.wd-panel .hint{color:#555}
.wd-panel ol{list-style:none;margin:4px 0 0;padding:0;max-height:38vh;overflow:auto}
.wd-panel li{display:flex;gap:6px;align-items:baseline;padding:2px 3px;cursor:pointer;border-radius:3px}
.wd-panel li:hover{background:#eef}
.wd-panel li.sel{background:#dde4ff;font-weight:600}
.wd-panel .sw{width:9px;height:9px;border-radius:2px;flex:none;align-self:center}
.wd-panel .nm{flex:1 1 auto;min-width:45%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.wd-panel .mt{flex:0 1 auto;color:#666;font-size:11px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.wd-panel .clear{float:right;cursor:pointer;color:#33c}
.wd-lhead{font-weight:600;margin:0 0 2px}
.wd-all{font-weight:400;margin-left:6px;font-size:.9em}
.wd-filter label{display:block;margin:0;cursor:pointer}
.leaflet-control-layers-list{max-height:70vh;overflow:auto}
.wd-panel .hits{color:#444;margin:2px 0}
.wd-focus .marker-cluster{opacity:.15 !important}
.wd-panel .bar{display:inline-block;width:60px;height:8px;border-radius:2px;vertical-align:middle;
  background:linear-gradient(90deg,hsl(120,85%,42%),hsl(60,85%,42%),hsl(0,85%,42%))}
.wd-pick{font:12px/1.35 system-ui,sans-serif;width:300px}
.wd-pick .hd{color:#555;margin-bottom:3px}
.wd-pick ol{list-style:none;margin:0;padding:0;max-height:240px;overflow:auto}
.wd-pick li{display:flex;gap:6px;align-items:baseline;padding:2px 3px;cursor:pointer;border-radius:3px}
.wd-pick li:hover{background:#eef}
.wd-pick .sw{width:9px;height:9px;border-radius:2px;flex:none;align-self:center}
.wd-pick .nm{flex:1 1 auto;min-width:45%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.wd-pick .mt{flex:0 1 auto;color:#666;font-size:11px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
</style>"""

MAP_UI_JS = r"""
window.addEventListener("load", function () {   // after folium has built the map and layers
  var map = __MAP__, LIST_ZOOM = 16, MAX_ROWS = 80;
  var items = {}, seen = {}, selected = null;

  // Find every tagged dot / area / bubble, remembering its layer group and cluster.
  function walk(layer, top, cluster) {
    var id = L.stamp(layer);
    if (seen[id]) return;
    seen[id] = true;
    var o = layer.options || {};
    if (o.wdId) {
      var it = items[o.wdId] || (items[o.wdId] = {id: o.wdId, layers: [], dot: null});
      layer._wdOrig = {opacity: o.opacity, fillOpacity: o.fillOpacity};
      it.layers.push(layer);
      if (o.wdRole === "cov" || o.wdRole === "bub") {
        it.shapes = (it.shapes || []).concat([layer]);
        it.size = Math.min(it.size || Infinity, o.wdSize || Infinity);
      }
      if (o.wdRole === "dot") {
        it.dot = layer; it.top = top; it.cluster = cluster;
        it.label = o.wdLabel || ""; it.kind = o.wdKind || ""; it.rssi = o.wdRssi;
        it.n = o.wdN || 1; it.color = o.fillColor;
      }
      layer.on("click", function (e) {
        L.DomEvent.stopPropagation(e);
        if (o.wdRole === "dot") select(o.wdId);       // a dot is precise: its popup opens as usual
        else pick(e.latlng, o.wdId);                  // areas overlap: offer every network here
      });
    }
    if (layer.getLayers) {
      var isCluster = !!layer.zoomToShowLayer;
      layer.getLayers().forEach(function (c) { walk(c, top || layer, isCluster ? layer : cluster); });
    }
  }
  map.eachLayer(function (l) { walk(l, null, null); });

  // The list of networks in view, once zoomed in close enough.
  var Panel = L.Control.extend({
    options: {position: "bottomleft"},
    onAdd: function () {
      var d = L.DomUtil.create("div", "wd-panel");
      L.DomEvent.disableClickPropagation(d);
      L.DomEvent.disableScrollPropagation(d);
      return d;
    }
  });
  var panel = new Panel().addTo(map), box = panel.getContainer();

  function style(it, on) {
    it.layers.forEach(function (l) {
      if (!l.setStyle || !l._wdOrig) return;
      var o = l._wdOrig, r = l.options.wdRole;
      if (on === null) l.setStyle({opacity: o.opacity, fillOpacity: o.fillOpacity});
      else if (on) {
        var f = r === "cov" ? 0.22 : r === "dot" ? Math.max(o.fillOpacity, 0.9) : Math.max(o.fillOpacity, 0.25);
        l.setStyle({opacity: 1, fillOpacity: f});
        if (l.bringToFront && r !== "cov") l.bringToFront();
      } else l.setStyle({opacity: (o.opacity == null ? 1 : o.opacity) * 0.12,
                         fillOpacity: o.fillOpacity * 0.12});
    });
  }
  // Every place the selected network was heard: small dots coloured by signal strength.
  map.createPane("wdHits").style.zIndex = 640;      // above markers and cluster icons
  var hitRenderer = L.canvas({pane: "wdHits"});
  var hitLayer = L.layerGroup().addTo(map);
  function hitColor(rssi) {          // -45 dBm or stronger: green ... -95 or weaker: red
    if (rssi == null) return "#888";
    var f = Math.max(0, Math.min(1, (rssi + 95) / 50));
    return "hsl(" + Math.round(f * 120) + ", 85%, 42%)";
  }
  function showHits(id) {
    hitLayer.clearLayers();
    var h = id && window.wdHits[id];
    if (!h) return 0;
    for (var i = 0; i < h.length; i += 4) {
      var when = h[i + 3] ? new Date(h[i + 3] * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC" : "";
      var sig = h[i + 2] == null ? "" : h[i + 2] + " dBm";
      L.circleMarker([h[i], h[i + 1]], {renderer: hitRenderer, pane: "wdHits",
                     radius: 3.5, weight: 1, color: "#222", opacity: 0.7, bubblingMouseEvents: false,
                     fill: true, fillColor: hitColor(h[i + 2]), fillOpacity: 0.95, interactive: true})
        .bindTooltip(sig + (when ? " · " + when : "") + " · " + h[i].toFixed(6) + ", " + h[i + 1].toFixed(6))
        .bindPopup("<b>Heard here" + (sig ? " at " + sig : "") + "</b>" + (when ? "<br>" + when : "") +
                   "<br>" + window.wdCoordLinks(h[i], h[i + 1]), {maxWidth: 340})
        .addTo(hitLayer);
    }
    return h.length / 4;
  }
  function select(id) {
    selected = id;
    for (var k in items) style(items[k], id === null ? null : k === id);
    map.getContainer().classList.toggle("wd-focus", id !== null);   // fades cluster icons
    showHits(id);
    render();
  }
  function focus(ids) {             // highlight several (the chooser's candidates) at once
    showHits(ids.length === 1 ? ids[0] : null);
    map.getContainer().classList.add("wd-focus");
    var set = {};
    ids.forEach(function (i) { set[i] = true; });
    for (var k in items) style(items[k], !!set[k]);
  }

  // Which networks cover a point: inside a coverage area or bubble, or right on a dot.
  function inRing(pts, ll) {
    var x = ll.lng, y = ll.lat, hit = false;
    for (var i = 0, j = pts.length - 1; i < pts.length; j = i++) {
      var a = pts[i], b = pts[j];
      if ((a.lat > y) !== (b.lat > y) && x < (b.lng - a.lng) * (y - a.lat) / (b.lat - a.lat) + a.lng) hit = !hit;
    }
    return hit;
  }
  function inside(poly, ll) {        // a polygon, or several (one per place)
    var r = poly.getLatLngs();
    var rings = L.LineUtil.isFlat(r) ? [r] : (L.LineUtil.isFlat(r[0]) ? r : r.map(function (p) { return p[0]; }));
    return rings.some(function (ring) { return inRing(ring, ll); });
  }
  function filteredOut(it) {          // hidden by the security filter
    var l = it.dot || (it.shapes || [])[0], f = l && l.options.wdF;
    return f != null && f >= 0 && !!(window.wdFilterOff || {})[f];
  }
  function networksAt(ll) {
    var out = [], p = map.latLngToContainerPoint(ll);
    for (var k in items) {
      var it = items[k];
      if ((it.top && !map.hasLayer(it.top)) || filteredOut(it)) continue;   // layer or security off
      var hit = (it.shapes || []).some(function (l) {
        return l.options.wdRole === "bub" ? map.distance(l.getLatLng(), ll) <= l.getRadius() : inside(l, ll);
      });
      if (!hit && it.dot && it.dot._map) hit = map.latLngToContainerPoint(it.dot.getLatLng()).distanceTo(p) <= 8;
      if (hit) out.push(it);
    }
    return out.sort(function (a, b) { return (a.size || 0) - (b.size || 0); });   // smallest first
  }
  function showPopupFor(it, ll) {
    select(it.id);
    var shape = (it.shapes || [])[0], ix = shape ? shape.options.wdPopup : null;
    var html = null;
    if (ix != null) html = window.wdPopups[ix] + (it.dot ? window.wdCoordLine(it.dot) : "");
    else if (it.dot && it.dot.getPopup()) {
      html = it.dot.getPopup().getContent();
      if (typeof html === "function") html = html(it.dot);
    }
    if (html) L.popup({maxWidth: 340}).setLatLng(ll).setContent(html).openOn(map);
  }
  function pick(ll, clickedId) {
    var cands = networksAt(ll);
    if (cands.length <= 1) { showPopupFor(items[clickedId], ll); return; }
    var ids = cands.map(function (c) { return c.id; });
    var div = L.DomUtil.create("div", "wd-pick");
    var h = L.DomUtil.create("div", "hd", div);
    h.textContent = cands.length + " networks here: pick one";
    var ol = L.DomUtil.create("ol", "", div);
    cands.slice(0, 40).forEach(function (it) {
      var li = L.DomUtil.create("li", "", ol);
      var sw = L.DomUtil.create("span", "sw", li); sw.style.background = it.color || "#888";
      var nm = L.DomUtil.create("span", "nm", li); nm.textContent = it.label; nm.title = it.label;
      var mt = L.DomUtil.create("span", "mt", li);
      mt.textContent = [it.kind, it.rssi == null ? "" : it.rssi + " dBm",
                        it.n > 1 ? it.n + " BSSIDs" : ""].filter(Boolean).join(" · ");
      li.addEventListener("mouseenter", function () { focus([it.id]); });
      li.addEventListener("mouseleave", function () { focus(ids); });
      li.addEventListener("click", function (e) { L.DomEvent.stop(e); showPopupFor(it, ll); });
    });
    if (cands.length > 40) L.DomUtil.create("div", "hd", div).textContent = "+" + (cands.length - 40) + " more";
    selected = null;
    focus(ids);
    render();
    L.popup({maxWidth: 360, className: "wd-pick-popup"}).setLatLng(ll).setContent(div).openOn(map);
  }
  map.on("click", function (e) {
    // the list redraws on selection, so a click from it can arrive from a removed element
    var t = e.originalEvent && e.originalEvent.target;
    if (t && (!t.isConnected || box.contains(t))) return;
    if (selected) select(null);
  });
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") { map.closePopup(); select(null); } });
  map.on("popupclose", function (e) {
    if (e.popup.options.className === "wd-pick-popup" && selected === null) select(null);
  });

  function openItem(it) {
    select(it.id);
    if (!it.dot) return;
    if (it.cluster && !it.dot._map) it.cluster.zoomToShowLayer(it.dot, function () { it.dot.openPopup(); });
    else it.dot.openPopup();
  }

  function render() {
    var b = map.getBounds(), rows = [];
    for (var k in items) {
      var it = items[k];
      if (!it.dot || (it.top && !map.hasLayer(it.top)) || filteredOut(it)) continue;
      if (b.contains(it.dot.getLatLng())) rows.push(it);
    }
    box.textContent = "";
    var head = L.DomUtil.create("div", "hint", box);
    if (selected) {
      var c = L.DomUtil.create("span", "clear", box.firstChild);
      c.textContent = "show all";
      c.addEventListener("click", function (e) { L.DomEvent.stop(e); select(null); });
      var nh = window.wdHits[selected] ? window.wdHits[selected].length / 4 : 0;
      var hk = L.DomUtil.create("div", "hits", box);
      if (nh) {
        hk.appendChild(document.createTextNode(nh + (nh === 1 ? " hit" : " hits") + "; signal: "));
        var bar = L.DomUtil.create("span", "bar", hk);
        bar.title = "strong (green) to weak (red)";
        hk.appendChild(document.createTextNode(" strong → weak"));
      } else {
        hk.textContent = "Individual hits are drawn with --coords or --coverage (or M in the TUI).";
      }
    }
    if (map.getZoom() < LIST_ZOOM) {
      head.appendChild(document.createTextNode(rows.length + " networks in view. Zoom in to list them; click one to highlight it."));
      return;
    }
    rows.sort(function (a, b2) {
      if (a.id === selected) return -1;
      if (b2.id === selected) return 1;
      return (b2.rssi == null ? -999 : b2.rssi) - (a.rssi == null ? -999 : a.rssi);
    });
    head.appendChild(document.createTextNode(rows.length + " networks in view (strongest first)"));
    var ol = L.DomUtil.create("ol", "", box);
    rows.slice(0, MAX_ROWS).forEach(function (it) {
      var li = L.DomUtil.create("li", it.id === selected ? "sel" : "", ol);
      var sw = L.DomUtil.create("span", "sw", li); sw.style.background = it.color || "#888";
      var nm = L.DomUtil.create("span", "nm", li); nm.textContent = it.label; nm.title = it.label;
      var mt = L.DomUtil.create("span", "mt", li);
      mt.textContent = [it.kind, it.rssi == null ? "" : it.rssi + " dBm",
                        it.n > 1 ? it.n + " BSSIDs" : ""].filter(Boolean).join(" · ");
      li.addEventListener("click", function (e) { L.DomEvent.stop(e); openItem(it); });
    });
    if (rows.length > MAX_ROWS) {
      var more = L.DomUtil.create("div", "hint", box);
      more.textContent = "+" + (rows.length - MAX_ROWS) + " more: zoom in further";
    }
  }
  map.on("moveend zoomend overlayadd overlayremove", render);
  render();

  // Headings in the layer box, and the security filter as a second section of the same box,
  // so both read alike and it's clear which list does what.
  var lbox = document.querySelector(".leaflet-control-layers-list");
  var overlays = lbox && lbox.querySelector(".leaflet-control-layers-overlays");
  if (overlays && window.wdLayerTitle) {
    var th = document.createElement("div");
    th.className = "wd-lhead";
    th.textContent = window.wdLayerTitle;
    overlays.insertBefore(th, overlays.firstChild);
  }
  if (window.wdFilter) {
    var F = window.wdFilter, offs = window.wdFilterOff, boxes = [];
    var sec = document.createElement("div");
    sec.className = "wd-filter";
    if (lbox) lbox.appendChild(Object.assign(document.createElement("div"),
                                             {className: "leaflet-control-layers-separator"}));
    var h = L.DomUtil.create("div", "wd-lhead", sec);
    h.textContent = F.title + " (all layers) ";
    var all = L.DomUtil.create("a", "wd-all", h);
    all.href = "#"; all.textContent = "all / none";
    F.vals.forEach(function (v, i) {
      var row = L.DomUtil.create("label", "", sec), span = L.DomUtil.create("span", "", row);
      var cb = L.DomUtil.create("input", "leaflet-control-layers-selector", span);
      cb.type = "checkbox"; cb.checked = true;
      var t = L.DomUtil.create("span", "", span);
      t.textContent = " " + v + " (" + F.n[i].toLocaleString() + ")";
      cb.addEventListener("change", function () { offs[i] = !cb.checked; window.wdFilterApply(); render(); });
      boxes.push(cb);
    });
    all.addEventListener("click", function (e) {
      e.preventDefault();
      var on = boxes.some(function (b) { return !b.checked; });
      boxes.forEach(function (b, i) { b.checked = on; offs[i] = !on; });
      window.wdFilterApply(); render();
    });
    if (lbox) lbox.appendChild(sec);
    else {                                     // no layer box (shouldn't happen): a box of its own
      var Own = L.Control.extend({options: {position: "topright"}, onAdd: function () {
        sec.className += " leaflet-control-layers leaflet-control-layers-expanded";
        L.DomEvent.disableClickPropagation(sec);
        return sec;
      }});
      new Own().addTo(map);
    }
  }
  window.wdUI = {select: select, items: items, selected: function () { return selected; },
                  networksAt: networksAt, pick: pick, hitCount: function () { return hitLayer.getLayers().length; }};
});
"""


LAYER_MODES = {
    "auto": "chosen from what you asked for",
    "kind": "one per category",
    "security": "by security",
    "type": "by device type (Wi-Fi, BLE, Bluetooth Classic)",
    "vendor": "by maker (the 12 commonest; the rest together)",
    "class": "by Bluetooth device class",
    "tag": "by signature tag",
    "camera": "by distance to the nearest known camera (wd.py cameras)",
    "none": "one layer for everything",
}
LAYER_TITLES = {"kind": "Layers: colour = category", "security": "Layers: colour = security",
                "type": "Layers: colour = device type", "vendor": "Layers: colour = maker",
                "class": "Layers: colour = device class", "tag": "Layers: colour = signature",
                "camera": "Layers: colour = known camera nearby",
                "none": "Layers"}
CAMERA_LAYERS = {   # label -> colour, nearest first
    f"known camera within {CAMERA_NEAR_M} m": "#2e7d32",
    f"known camera {CAMERA_NEAR_M}-{CAMERA_FAR_M} m: can't tell": "#f9a825",
    f"no known camera within {CAMERA_FAR_M} m": "#c62828",
}
LAYER_REST = {"other", "other makers", "unknown maker", "unknown class", "no signature"}
TYPE_LABELS = {"WIFI": "Wi-Fi", "BLE": "BLE", "BT": "Bluetooth Classic"}


def security_label(r: dict) -> str:
    """What the security filter calls a device: its Wi-Fi security, or its kind of Bluetooth."""
    if r["type"] == "WIFI":
        return r["security"] or "Unknown"
    return TYPE_LABELS.get(r["type"], r["type"] or "other")


def choose_layers(asked: str, rows: list[dict], cats, terms, cameras_loaded: bool = False) -> str:
    """The map's layers: what was asked for, else a query's categories, else whatever fits:
    signature tags when the filter is about tags, device class for Bluetooth-only maps (or maker
    when few have a class), security for Wi-Fi."""
    if asked != "auto":
        if asked == "kind" and not cats:
            print("--layers kind needs a query with a kind or category column; using security.")
            return "security"
        if asked == "camera" and not cameras_loaded:
            print("--layers camera needs known cameras: see wd.py cameras. Using the usual layers.")
            return choose_layers("auto", rows, cats, terms)
        return asked
    if cats:
        return "kind"
    words = [t.lower() for t in terms or []]
    if any(w == "tagged" or w.startswith(("tag=", "tag~", "tags=", "tags~")) for w in words):
        return "tag"
    if rows and all(r["type"] != "WIFI" for r in rows):
        with_class = sum(1 for r in rows if r["device_class"])
        return "class" if with_class >= 0.3 * len(rows) else "vendor"
    return "security"


def layer_labeller(mode: str, rows: list[dict], cats):
    """A function giving each device's layer name for the chosen mode."""
    if mode == "kind":
        return lambda r: cats.get((r["type"], r["mac"])) or cats.get(r["mac"]) or "other"
    if mode == "type":
        return lambda r: TYPE_LABELS.get(r["type"], r["type"] or "other")
    if mode == "class":
        return lambda r: r["device_class"] or ("Wi-Fi" if r["type"] == "WIFI" else "unknown class")
    if mode == "tag":
        return lambda r: r["tags"][0] if r["tags"] else "no signature"
    if mode == "camera":
        near, mid, far = CAMERA_LAYERS
        return lambda r: (far if r["camera_m"] is None or r["camera_m"] > CAMERA_FAR_M
                          else near if r["camera_m"] <= CAMERA_NEAR_M else mid)
    if mode == "none":
        return lambda r: "devices"
    if mode == "vendor":
        def maker(r):
            return r["vendor"] if r["type"] == "WIFI" else r["bt_company"]
        top = {v for v, _ in collections.Counter(maker(r) for r in rows if maker(r)).most_common(12)}
        return lambda r: (maker(r) if maker(r) in top else "other makers") if maker(r) else "unknown maker"
    return lambda r: (r["security"] if r["type"] == "WIFI" else r["type"]) or "other"


def write_map(con, where: str, output: str, args):
    """Map the devices in `networks` matching `where`. Used by map, report --map and sql --map."""
    try:
        import folium
        from folium.plugins import HeatMap, MarkerCluster
    except ImportError:
        sys.exit("The map needs folium:  pip install folium")
    limit = int(args.limit)
    cur = con.execute(f"""
        SELECT type, mac, ssid, security, vendor, bt_company, mfgr_id, channel, band,
               best_rssi, first_seen, last_seen, n_sightings, wps, sessions, tags, device_class,
               random_addr, est_lat, est_lon, drives, spread_km, twin_with, ssid_history,
               security_history, is_new, camera_m, camera_id, camera_lat, camera_lon
        FROM networks
        WHERE est_lat IS NOT NULL AND {where}
        ORDER BY last_seen DESC NULLS LAST
        LIMIT {limit + 1}""")
    cols = [d[0] for d in cur.description]
    rows = [dict(zip(cols, r)) for r in cur.fetchall()]
    if not rows:
        print("Nothing to map with those filters (or none of the devices has a location).")
        hint = no_match_hint(getattr(args, "terms", None))
        if hint:
            print(hint)
        return
    if len(rows) > limit:
        rows = rows[:limit]
        print(f"Showing the {limit:,} most recently seen devices (raise with --limit).")

    center = [statistics.median(r["est_lat"] for r in rows),
              statistics.median(r["est_lon"] for r in rows)]
    if args.tiles == "osm":
        m = folium.Map(location=center, zoom_start=14, tiles="OpenStreetMap", prefer_canvas=True)
    elif args.tiles == "none":
        m = folium.Map(location=center, zoom_start=14, tiles=None, prefer_canvas=True)
        m.get_root().header.add_child(folium.Element(
            "<style>.leaflet-container{background:#f4f4f2}</style>"))
    else:  # URL template, e.g. http://localhost:8080/styles/basic/{z}/{x}/{y}.png
        m = folium.Map(location=center, zoom_start=14, tiles=args.tiles,
                       attr=args.attr or "custom tiles", prefer_canvas=True)

    m.options["maxZoom"] = 19   # marker clustering needs it, and folium only sets it on tile layers
    group_m = getattr(args, "group_ssid", None)
    singles, ssid_groups = group_by_ssid(rows, group_m) if group_m else (rows, [])

    fixes = None
    zones = getattr(args, "zones", None) or []
    coverage = getattr(args, "coverage", False)
    coords = getattr(args, "coords", False)
    if coverage or coords:
        fixes = load_fixes(con, where, limit, zones)
    if coverage:
        if len(rows) > 3000:
            print(f"Coverage for {len(rows):,} networks will be a blur: filter to a few "
                  f"(e.g. ssid~NAME or mac=...) to see each one's reach.")

    cats = getattr(args, "categories", None)    # a query's own kind / category column
    if cats is None:
        cats = categories_from_terms(con, getattr(args, "terms", None))
    cams_loaded = bool(con.execute("SELECT count(*) FROM known_cameras").fetchone()[0])
    mode = choose_layers(getattr(args, "layers", None) or "auto", rows, cats, getattr(args, "terms", None),
                         cams_loaded)
    category = layer_labeller(mode, rows, cats)
    # A second, independent choice: hide or show dots by security, whatever the layers are.
    filt = None
    if mode != "security":
        vals = collections.Counter(security_label(r) for r in rows)
        if len(vals) > 1:
            filt = [v for v, _ in vals.most_common()]
    data = MapData()
    data.layer_title = LAYER_TITLES.get(mode, "")
    if filt:
        data.filter = {"title": "Security filter", "vals": filt, "n": [vals[v] for v in filt]}
    fidx = {v: i for i, v in enumerate(filt or [])}

    def fval(rs) -> int:
        return fidx.get(collections.Counter(security_label(r) for r in rs).most_common(1)[0][0], -1) if filt else -1
    print(f"Layers: {LAYER_MODES[mode]}" + ("; plus a security filter in the layer box" if filt else "") + ".")

    groups: dict[str, list] = {}
    bubbles: dict[str, list] = {}
    for r in singles:
        groups.setdefault(category(r), []).append(r)
    for g in ssid_groups:
        cat = collections.Counter(category(r) for r in g).most_common(1)[0][0]
        bubbles.setdefault(cat, []).append(g)

    def n_in(cat):
        return len(groups.get(cat, [])) + sum(len(g) for g in bubbles.get(cat, []))

    n_ids = 0
    for i, cat in enumerate(sorted(set(groups) | set(bubbles), key=lambda c: -n_in(c))):
        color = COLORS.get(cat, "#555555") if mode == "security" else CAMERA_LAYERS.get(cat) or (
            "#9e9e9e" if cat in LAYER_REST else QUERY_COLORS[i % len(QUERY_COLORS)])
        fg = folium.FeatureGroup(name=f'<span style="color:{color}">&#9679;</span> '   # layer names are HTML
                                      f"{html.escape(str(cat))} ({n_in(cat):,})")
        cluster = MarkerCluster(disableClusteringAtZoom=18).add_to(fg)
        fg.add_to(m)
        lay = data.layer(fg.get_name(), cluster.get_name(), color, cat)
        for g in bubbles.get(cat, []):
            n_ids += 1
            add_ssid_bubble(data, lay, g, fixes if coverage else None, zones, wd_id=f"g{n_ids}", fv=fval(g))
        for r in groups.get(cat, []):
            n_ids += 1
            wd_id = f"n{n_ids}"
            maker = r["vendor"] if r["type"] == "WIFI" else (
                r["bt_company"] or (f"ID {r['mfgr_id']}" if r["mfgr_id"] is not None else None))
            fields = [
                ("Category", (cats.get((r["type"], r["mac"])) or cats.get(r["mac"])) if cats else None),
                ("Signatures", ", ".join(r["tags"]) if r["tags"] else None),
                ("SSID / name", r["ssid"] or "(hidden)"), ("MAC", r["mac"]),
                ("Type", r["type"]), ("Security", r["security"]), ("Maker", maker),
                ("Class", r["device_class"]),
                ("Address", {True: "random", False: "fixed"}.get(r["random_addr"])),
                ("Channel", f"{r['channel']} ({r['band']})" if r["channel"] else None),
                ("WPS", "yes" if r["wps"] else None), ("Best RSSI", r["best_rssi"]),
                ("Sightings", r["n_sightings"]),
                ("First seen", fmt(r["first_seen"])), ("Last seen", fmt(r["last_seen"])),
                ("Wardrives", ", ".join(r["sessions"]) if r["sessions"] else None),
                ("Drives", f"{r['drives']} over {r['spread_km']:g} km" if (r["drives"] or 0) > 1
                 and r["spread_km"] is not None else None),
                ("New", "first seen on the latest drive" if r["is_new"] else None),
                ("Same name nearby", "with " + " and ".join(r["twin_with"]) + " security"
                 if r["twin_with"] else None),
                ("Names seen", " | ".join(r["ssid_history"]) if r["ssid_history"] else None),
                ("Security seen", " / ".join(r["security_history"]) if r["security_history"] else None),
            ]
            poly = None
            mine = (fixes or {}).get((r["type"], r["mac"]))
            if coverage and mine:
                poly, reach, n_fix, n_places = coverage_area(mine, (r["est_lat"], r["est_lon"]))
                if not area_clear_of_zones(poly, zones):
                    poly = None
            if poly:
                fields.append(("Heard over", heard_over_text(reach, n_fix, n_places, "the dot")))
            extra = camera_html(r, cams_loaded)
            if coords and mine:
                best = max(mine, key=lambda f: -999 if f[2] is None else f[2])
                extra += strongest_html(best[0], best[1], best[2], len(mine))
            pix = data.popup(popup_html(fields) + extra)
            if fixes is not None:
                data.add_hits(wd_id, fixes.get((r["type"], r["mac"]), []))
            if poly:
                add_coverage_shape(lay, poly, pix, wd_id, fval([r]))
            lay["d"].append(ll(r["est_lat"], r["est_lon"]) +
                            [wd_id, r["ssid"] or f"(hidden) {r['mac']}", r["best_rssi"], 1, pix, 0, fval([r])])

    if args.heatmap:
        HeatMap([[r["est_lat"], r["est_lon"]] for r in rows], name="Density heatmap",
                show=False, radius=12).add_to(m)
    add_ray_layer(con, m, args)
    if not getattr(args, "no_routes", False):
        add_routes(con, m, {x for r in rows for x in (r["sessions"] or [])},
                   getattr(args, "zones", []) or [])
    folium.LayerControl(collapsed=False).add_to(m)
    m.get_root().header.add_child(folium.Element(MAP_UI_CSS))
    m.get_root().script.add_child(folium.Element(MAP_DRAW_JS.replace("__DATA__", data.json())))
    m.get_root().script.add_child(folium.Element(MAP_UI_JS.replace("__MAP__", m.get_name())))
    m.save(output)
    extra = (f", {sum(len(g) for g in ssid_groups):,} of them in {len(ssid_groups):,} bubbles"
             if ssid_groups else "")
    print(f"Wrote {output} ({len(rows):,} devices{extra})")
    if args.serve:
        serve(Path(output), args.port)


def map_only_handler():
    """A handler that serves the folder's .html pages only: no listing, no database."""
    import http.server

    class MapOnlyHandler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send_head(self):
            path = self.path.split("?", 1)[0].split("#", 1)[0].lstrip("/")
            if not path.lower().endswith(".html") or "/" in path or "\\" in path or ".." in path:
                self.send_error(404)
                return None
            return super().send_head()
    return MapOnlyHandler


def serve(page: Path, port: int):
    """Serve the map over http://localhost. Tile servers such as OSM's refuse
    requests without a Referer, which is what a page opened from file:// sends."""
    import functools
    import http.server
    import webbrowser
    page = page.resolve()
    handler = functools.partial(map_only_handler(), directory=str(page.parent))
    with http.server.ThreadingHTTPServer(("127.0.0.1", port), handler) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/{page.name}"
        print(f"Serving {url}  (Ctrl-C to stop)")
        webbrowser.open(url)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass


# --------------------------------------------------------------------------- export

def json_default(v):
    if isinstance(v, (datetime, date)):
        return v.isoformat()
    return str(v)


FORMULA_RE = sql_str("^[=+@\t\r-]")   # leading characters a spreadsheet treats as a formula
APOS = sql_str("'")


def export_networks(con, where: str, out: Path, fmt_: str | None = None) -> tuple[str, int]:
    """Write the networks matching `where` as CSV, GeoJSON or Parquet (from the extension
    unless fmt_ is given). Used by `export` and the TUI. Returns (format, rows matched)."""
    fmt_ = fmt_ or ("geojson" if out.suffix.lower() in (".geojson", ".json") else
                    "parquet" if out.suffix.lower() == ".parquet" else "csv")
    query = f"SELECT * FROM networks WHERE {where}"
    if fmt_ == "csv":
        # Anyone can name a network "=HYPERLINK(...)": prefix text that a spreadsheet would
        # run as a formula with ' so it opens as plain text.
        cols = con.execute(f"DESCRIBE {query}").fetchall()
        sel = ", ".join(
            (f"CASE WHEN regexp_matches({q}, {FORMULA_RE}) THEN {APOS} || {q} ELSE {q} END AS {q}"
             if typ == "VARCHAR" else q)
            for name, typ, *_ in cols for q in ['"' + name.replace('"', '""') + '"'])
        con.execute(f"COPY (SELECT {sel} FROM ({query})) TO {sql_str(out)} (HEADER, DELIMITER ',')")
    elif fmt_ == "parquet":
        con.execute(f"COPY ({query}) TO {sql_str(out)} (FORMAT parquet)")
    else:
        cur = con.execute(query + " AND est_lat IS NOT NULL")
        cols = [d[0] for d in cur.description]
        feats = []
        for r in cur.fetchall():
            props = dict(zip(cols, r))
            lat, lon = props.pop("est_lat"), props.pop("est_lon")
            feats.append({"type": "Feature",
                          "geometry": {"type": "Point", "coordinates": [lon, lat]},
                          "properties": props})
        with open(out, "w", encoding="utf-8") as f:
            json.dump({"type": "FeatureCollection", "features": feats}, f, default=json_default)
    return fmt_, con.execute(f"SELECT count(*) FROM ({query})").fetchone()[0]


def cmd_export(args):
    con = connect(args.db)
    require_networks(con)
    out = Path(args.output).expanduser()
    fmt_, n = export_networks(con, filter_sql(args, con), out, args.format)
    print(f"Wrote {out} ({fmt_}, {n:,} rows matched)")


# --------------------------------------------------------------------------- sql

def cmd_tui(args):
    try:
        import wd_tui
    except ImportError as e:
        sys.exit(f"The TUI needs Textual (pip install textual) and wd_tui.py next to wd.py: {e}")
    wd_tui.run(sys.modules[__name__], args.db, args.theme)


def bench_recordings(con, min_devices: int, min_move_m: float) -> list:
    """Recordings that look like bench tests: fewer than min_devices devices heard, or no more
    than min_move_m of movement (or no location at all). A recording is an OUI SPY session
    (one export can hold several), or a whole file for logs without sessions (WiGLE, the CYD).
    Rayhunter recordings are never included. Movement is measured across the 5th-95th
    percentile of positions, so a single GPS jump doesn't count as going somewhere."""
    locate_by_route(con)                    # CYD rows from a real drive count as located
    span = lambda: km_between("la0", "lo0", "la1", "lo1")
    q = lambda grp, pts, dev, extra: f"""
        WITH pts AS ({pts}),
        span AS (SELECT {grp} AS k, quantile_cont(lat, 0.05) AS la0, quantile_cont(lat, 0.95) AS la1,
                        quantile_cont(lon, 0.05) AS lo0, quantile_cont(lon, 0.95) AS lo1
                 FROM pts GROUP BY 1),
        dev AS ({dev})
        {extra}"""
    good = "lat IS NOT NULL AND lon IS NOT NULL AND NOT (lat = 0 AND lon = 0)"
    sessions = con.execute(q(
        "session",
        f"""SELECT session, lat, lon FROM sightings WHERE session IS NOT NULL AND {good}
            UNION ALL SELECT session, lat, lon FROM tracks WHERE {good}""",
        """SELECT session AS k, count(DISTINCT type || mac) AS n, min(seen_at) AS t0
           FROM sightings WHERE session IS NOT NULL GROUP BY 1""",
        f"""SELECT 'session' AS kind, r.k, coalesce(dev.n, 0) AS devices,
                   round(1000 * {span()}) AS moved_m,
                   coalesce(dev.t0, (SELECT min(ts) FROM tracks t WHERE t.session = r.k), w.start_ts) AS t0,
                   coalesce(w.label, r.k) AS name
            FROM (SELECT session AS k FROM sightings WHERE session IS NOT NULL
                  UNION SELECT session FROM tracks WHERE session IS NOT NULL
                  UNION SELECT id FROM wardrives) r
            LEFT JOIN dev USING (k) LEFT JOIN span USING (k) LEFT JOIN wardrives w ON w.id = r.k""")).fetchall()
    files = con.execute(q(
        "file_id",
        f"SELECT file_id, lat, lon FROM sightings WHERE session IS NULL AND {good}",
        """SELECT file_id AS k, count(DISTINCT type || mac) AS n, min(seen_at) AS t0
           FROM sightings WHERE session IS NULL GROUP BY 1""",
        f"""SELECT 'file' AS kind, f.file_id, coalesce(dev.n, 0), round(1000 * {span()}),
                   coalesce(dev.t0, f.imported_at), f.path
            FROM files f LEFT JOIN dev ON dev.k = f.file_id LEFT JOIN span ON span.k = f.file_id
            WHERE f.format NOT ILIKE 'rayhunter%' AND f.forgotten IS NULL
              AND NOT EXISTS (SELECT 1 FROM sightings s WHERE s.file_id = f.file_id AND s.session IS NOT NULL)
              AND NOT EXISTS (SELECT 1 FROM wardrives w WHERE w.file_id = f.file_id)
              AND (dev.n IS NOT NULL OR f.n_rows = 0)""")).fetchall()
    out = []
    for kind, key, n, moved, t0, name in sessions + files:
        why = [w for w in ["few devices" if n < min_devices else "",
                           "no location" if moved is None else
                           "didn't move" if moved <= min_move_m else ""] if w]
        if why:
            out.append((kind, key, n, moved, t0, name, ", ".join(why)))
    return sorted(out, key=lambda r: (r[4] is None, r[4] or datetime.min))


def cmd_forget_bench(con, args) -> None:
    rows = bench_recordings(con, args.min_devices, args.min_move)
    if not rows:
        sys.exit(f"No recordings with under {args.min_devices} devices or "
                 f"{args.min_move:g} m of movement. Nothing to do.")
    print_rows(f"Recordings that look like bench tests (< {args.min_devices} devices, or "
               f"<= {args.min_move:g} m moved)",
               ["started", "devices", "moved", "why", "recording"],
               [(fmt(t0) if t0 else "", n, "" if m is None else f"{m:,.0f} m", why,
                 f"OUI SPY session {name}" if kind == "session"
                 else f"{Path(name).parent.name}/{Path(name).name}")
                for kind, key, n, m, t0, name, why in rows])
    if not args.yes:
        if input(f"Forget these {len(rows)} recording(s)? [y/N] ").strip().lower() not in ("y", "yes"):
            sys.exit("Nothing changed.")
    ses = [r[1] for r in rows if r[0] == "session"]
    fids = [r[1] for r in rows if r[0] == "file"]
    con.begin()
    touched = set(fids)
    if ses:
        marks = ", ".join("?" for _ in ses)
        touched |= {r[0] for r in con.execute(
            f"SELECT DISTINCT file_id FROM sightings WHERE session IN ({marks}) "
            f"UNION SELECT file_id FROM wardrives WHERE id IN ({marks})", ses + ses).fetchall()}
        con.execute(f"DELETE FROM sightings WHERE session IN ({marks})", ses)
        con.execute(f"DELETE FROM tracks WHERE session IN ({marks})", ses)
        con.execute(f"DELETE FROM wardrives WHERE id IN ({marks})", ses)
    if fids:
        marks = ", ".join("?" for _ in fids)
        con.execute(f"DELETE FROM sightings WHERE file_id IN ({marks})", fids)
        con.execute(f"UPDATE files SET forgotten = now() WHERE file_id IN ({marks})", fids)
    # The file records stay, with their new row counts, so ingesting the same card or
    # export again skips them instead of bringing the bench tests back.
    for fid in touched - {None}:
        con.execute("UPDATE files SET n_rows = (SELECT count(*) FROM sightings WHERE file_id = ?) "
                    "WHERE file_id = ?", [fid, fid])
    con.commit()
    print(f"Forgot {len(rows)} recording(s). Their files stay listed as imported, so "
          "ingesting them again won't bring them back.")
    auto_build(con, args)


UNLOCATED = "(lat IS NULL OR lon IS NULL OR (lat = 0 AND lon = 0))"
# CYD rows with a time but no GPS of their own get placed on an OUI SPY route on every build,
# so one imported later can still locate them.
PLACEABLE = "(source = 'btclassic' AND acc_m IS NULL AND seen_at IS NOT NULL)"


def cmd_forget_unlocated(con, args) -> None:
    """Delete sightings with no location. CYD rows a later OUI SPY route could still place are
    kept unless --include-cyd. Devices left with no sightings drop out of networks."""
    cond = UNLOCATED if args.include_cyd else f"{UNLOCATED} AND NOT {PLACEABLE}"
    rows = con.execute(f"""
        SELECT source, type, count(*) AS sightings, count(DISTINCT mac) AS devices
        FROM sightings WHERE {cond} GROUP BY ALL ORDER BY sightings DESC""").fetchall()
    kept = 0 if args.include_cyd else con.execute(
        f"SELECT count(*) FROM sightings WHERE {UNLOCATED} AND {PLACEABLE}").fetchone()[0]
    if not rows:
        print("No sightings without a location" + (" (other than CYD rows a route could still place)"
                                                    if kept else "") + ". Nothing to do.")
        if kept:
            print(f"  {kept:,} CYD sightings have a time but no position yet. A later OUI SPY export "
                  "with its route can place them; --include-cyd removes them anyway.")
        return
    gone = con.execute(f"""
        SELECT count(*) FROM (SELECT type, mac FROM sightings GROUP BY type, mac
                              HAVING bool_and({cond}))""").fetchone()[0]
    total = sum(r[2] for r in rows)
    print_rows("Sightings with no location", ["source", "type", "sightings", "devices"], rows)
    print(f"\n{total:,} sightings; {gone:,} device(s) were only ever heard without a location and "
          "will disappear.")
    if kept:
        print(f"Kept: {kept:,} CYD sightings with a time but no position yet, which a later OUI SPY "
              "export's route can still place (--include-cyd removes them too).")
    print("Their files stay listed as imported, so ingesting them again won't bring these rows back.")
    if args.dry_run:
        print("(dry run: nothing changed)")
        return
    if not args.yes:
        if input(f"Delete these {total:,} sightings? [y/N] ").strip().lower() not in ("y", "yes"):
            sys.exit("Nothing changed.")
    con.begin()
    fids = [r[0] for r in con.execute(f"SELECT DISTINCT file_id FROM sightings WHERE {cond}").fetchall()]
    con.execute(f"DELETE FROM sightings WHERE {cond}")
    for fid in fids:
        con.execute("UPDATE files SET n_rows = (SELECT count(*) FROM sightings WHERE file_id = ?) "
                    "WHERE file_id = ?", [fid, fid])
    con.commit()
    con.execute("CHECKPOINT")               # let DuckDB reuse the space
    print(f"Deleted {total:,} sightings.")
    auto_build(con, args)


def cmd_forget(args):
    """Remove imported files (and their rows) whose path contains a pattern."""
    con = connect(args.db)
    if args.bench or args.unlocated:
        if args.patterns or args.format or (args.bench and args.unlocated):
            sys.exit("forget: --bench and --unlocated each work on their own, without path patterns "
                     "or --format.")
        return cmd_forget_bench(con, args) if args.bench else cmd_forget_unlocated(con, args)
    if not args.patterns and not args.format:
        sys.exit("forget: give part of a file path (wd.py report lists imported files), "
                 "--format (e.g. rayhunter), --bench or --unlocated.")
    pats = list(args.patterns)
    conds, params = [], []
    if pats:
        conds.append("(" + " OR ".join("contains(path, ?)" for _ in pats) + ")")
        params += pats
    if args.format:
        conds.append("contains(lower(format), lower(?))")
        params.append(args.format)
    rows = con.execute(f"SELECT file_id, path, format, n_rows FROM files WHERE {' AND '.join(conds)} "
                       "ORDER BY file_id", params).fetchall()
    if not rows:
        sys.exit("No imported files match. `python wd.py report` lists what's been imported.")
    for fid, path, fmt, n in rows:
        print(f"  {n or 0:>9,} rows  {path}  [{fmt}]")
    if not args.yes:
        if input(f"Forget these {len(rows)} file(s)? [y/N] ").strip().lower() not in ("y", "yes"):
            sys.exit("Nothing changed.")
    ids = [r[0] for r in rows]
    marks = ", ".join("?" for _ in ids)
    # Rayhunter alerts and GPS are keyed by recording name, not file: the names of the
    # recordings these files hold, and of separate GPS files (NAME-gps.ndjson)
    rec_names = {r[0] for r in con.execute(
        f"SELECT name FROM ray_recordings WHERE file_id IN ({marks})", ids).fetchall()}
    rec_names |= {Path(path).name.split(".")[0].removesuffix("-gps")
                  for _, path, fmt, _ in rows if fmt and fmt.lower().startswith("rayhunter")}
    con.begin()
    if rec_names:
        nm = ", ".join("?" for _ in rec_names)
        for t in ("ray_alerts", "ray_gps"):
            con.execute(f"DELETE FROM {t} WHERE recording IN ({nm})", list(rec_names))
    for t in ("sightings", "ray_alerts", "ray_gps", "ray_recordings"):
        has = con.execute("SELECT 1 FROM information_schema.columns WHERE table_name = ? "
                          "AND column_name = 'file_id'", [t]).fetchone()
        if has:
            con.execute(f"DELETE FROM {t} WHERE file_id IN ({marks})", ids)
    con.execute(f"DELETE FROM files WHERE file_id IN ({marks})", ids)
    con.commit()
    print(f"Forgot {len(rows)} file(s).")
    auto_build(con, args)


BUILTIN_QUERIES = {
    "wpa3-by-vendor": ("share of each maker's Wi-Fi with WPA3 (makers with 20+ networks)", """
        SELECT vendor, count(*) AS total,
               round(100.0 * count(*) FILTER (WHERE security LIKE '%WPA3%') / count(*), 1) AS pct_wpa3
        FROM networks WHERE type = 'WIFI' AND vendor IS NOT NULL
        GROUP BY vendor HAVING total >= 20 ORDER BY pct_wpa3 DESC"""),
    "open-networks": ("open Wi-Fi names with the most access points", """
        SELECT ssid, count(*) AS bssids, round(avg(est_lat), 4) AS lat, round(avg(est_lon), 4) AS lon,
               CAST(max(last_seen) AS DATE) AS last_seen
        FROM networks WHERE type = 'WIFI' AND security = 'Open' AND ssid IS NOT NULL
        GROUP BY ssid ORDER BY bssids DESC LIMIT 40"""),
    "wps-by-vendor": ("makers whose access points still advertise WPS", """
        SELECT coalesce(vendor, '(unknown)') AS vendor, count(*) FILTER (WHERE wps) AS wps,
               count(*) AS total, round(100.0 * count(*) FILTER (WHERE wps) / count(*), 1) AS pct
        FROM networks WHERE type = 'WIFI' GROUP BY 1 HAVING wps > 0 ORDER BY wps DESC"""),
    "hidden-by-vendor": ("makers of hidden (no SSID) networks", """
        SELECT coalesce(vendor, '(unknown)') AS vendor, count(*) AS hidden
        FROM networks WHERE type = 'WIFI' AND ssid IS NULL GROUP BY 1 ORDER BY hidden DESC LIMIT 30"""),
    "devices-per-drive": ("devices and new devices on each drive", """
        SELECT coalesce(session, strftime(seen_at, '%Y-%m-%d')) AS drive,
               min(seen_at) AS started, count(DISTINCT mac) AS devices,
               count(DISTINCT mac) FILTER (WHERE type = 'WIFI') AS wifi
        FROM sightings GROUP BY 1 ORDER BY started DESC NULLS LAST LIMIT 30"""),
    "followers": ("devices on 3+ drives over 1+ km (possible trackers; includes your own)", f"""
        SELECT type, mac, coalesce(ssid, '') AS name, coalesce(vendor, bt_company) AS maker,
               device_class, drives, drive_days, spread_km, CAST(last_seen AS DATE) AS last_seen
        FROM networks WHERE {FOLLOWER_SQL} ORDER BY drives DESC, spread_km DESC"""),
    "twins": ("same-named Wi-Fi networks with another kind of security within 300 m", """
        SELECT ssid, security, mac, coalesce(vendor, '(unknown)') AS vendor, twin_with,
               round(est_lat, 4) AS lat, round(est_lon, 4) AS lon
        FROM networks WHERE twin_with IS NOT NULL ORDER BY ssid, security"""),
}


def query_title(sql: str) -> str:
    """A saved query's description: its leading '-- comment' line, or else the start of the SQL."""
    first = sql.strip().splitlines()[0].strip() if sql.strip() else ""
    if first.startswith("--"):
        return first.lstrip("-").strip()
    return " ".join(sql.split())[:70] + ("…" if len(" ".join(sql.split())) > 70 else "")


def queries_text(saved: list | None, note: str = "") -> str:
    """The built-in and saved queries, one per line, for `wd.py sql` and -h."""
    names = list(BUILTIN_QUERIES) + [n for n, _ in saved or []]
    w = max(len(k) for k in names) + 1
    out = ["Built-in queries (wd.py sql @NAME):"]
    out += [f"  {'@' + k:<{w}}  {d}" for k, (d, _) in BUILTIN_QUERIES.items()]
    if saved:
        out += ["", "Your saved queries:"]
        out += [f"  {'@' + n:<{w}}  {query_title(v)}" for n, v in saved]
    if note:
        out += ["", note]
    out += ["", 'Save your own:  wd.py save query NAME "-- what it shows', 'SELECT ..."']
    return "\n".join(out)


def saved_queries(con) -> list:
    return con.execute("SELECT name, value FROM saved WHERE kind = 'query' ORDER BY name").fetchall()


def list_queries(con) -> None:
    print(queries_text(saved_queries(con)))


def queries_help(argv: list) -> str:
    """For -h: the query list, with your saved ones if the database can be read right now."""
    db = DEFAULT_DB
    for i, a in enumerate(argv):
        if a == "--db" and i + 1 < len(argv):
            db = argv[i + 1]
        elif a.startswith("--db="):
            db = a.split("=", 1)[1]
    saved, note = None, ""
    if Path(db).exists():
        try:
            con = duckdb.connect(db, read_only=True)
            try:
                saved = saved_queries(con)
            finally:
                con.close()
        except duckdb.Error:
            note = "(Your saved queries aren't shown: the database is in use, e.g. by the TUI.)"
    return queries_text(saved, note)


def query_by_name(con, name: str) -> str | None:
    """A saved query (yours first) or a built-in one, or None."""
    mine = saved_get(con, "query", name)
    if mine:
        return mine
    return BUILTIN_QUERIES[name][1] if name in BUILTIN_QUERIES else None


# quoted strings and comments are matched first so an @ inside them is left alone
QUERY_REF = re.compile(r"'(?:[^']|'')*'|--[^\n]*|/\*.*?\*/|@([A-Za-z0-9][A-Za-z0-9_-]*)", re.S)


def resolve_query(con, query: str, _chain: tuple = (), _pending: dict | None = None) -> str:
    """'@name' -> a saved or built-in query. Inside a longer query, each @name becomes that
    query as a subquery, so you can filter or join one:
        SELECT * FROM @car-devices-list WHERE kind = 'dashcam'
    (an @ inside 'quotes' is left alone, as is a name that isn't a query). A query that reaches
    itself again through its @names stops with the loop spelled out. _pending holds a query
    being saved, so the check sees its new text rather than the stored one."""
    def lookup(name):
        if _pending and name in _pending:
            return _pending[name]
        return query_by_name(con, name)

    def expand(name, found):
        if name in _chain:
            loop = " -> ".join("@" + n for n in (*_chain[_chain.index(name):], name))
            sys.exit(f"@{name} refers back to itself: {loop}")
        return resolve_query(con, found, (*_chain, name), _pending)

    q = query.strip()
    if re.fullmatch(r"@[A-Za-z0-9][A-Za-z0-9_-]*", q):
        found = lookup(q[1:])
        if found is None:
            names = [n for (n,) in con.execute("SELECT name FROM saved WHERE kind = 'query'").fetchall()]
            hint = did_you_mean(q[1:], [*names, *BUILTIN_QUERIES]).replace("did you mean ", "did you mean @")
            sys.exit(f"No saved or built-in query {q}" + (hint.replace(" or ", " or @") or ". List them: wd.py sql"))
        return expand(q[1:], found)

    def sub(m):
        if not m.group(1):
            return m.group(0)                       # a quoted string or a comment
        found = lookup(m.group(1))
        if found is None:
            return m.group(0)
        if re.sub(r"^(\s*--[^\n]*\n)*", "", found).lstrip().upper().startswith("COPY"):
            sys.exit(f"@{m.group(1)} writes a file (COPY), so it can't be used inside another query.")
        return "(" + expand(m.group(1), found).strip().rstrip(";") + "\n)"   # newline ends a trailing -- comment
    return QUERY_REF.sub(sub, q) if "@" in q else q


def cmd_sql(args):
    con = connect(args.db)
    args.query = " ".join(args.query or []).strip()
    if not args.query:
        list_queries(con)
        return
    asked = args.query.strip()
    args.query = resolve_query(con, args.query)
    print_table(con, "result", args.query)
    if args.map is not None:
        require_networks(con)
        q = args.query.strip().rstrip(";")
        cols = {r[0].lower() for r in con.execute(f"DESCRIBE {q}").fetchall()}
        if "mac" not in cols:
            hint = (f" This one counts devices; @{asked[1:]}-list has one row per device."
                    if asked.startswith("@") and query_by_name(con, asked[1:] + "-list") else "")
            sys.exit("--map needs a 'mac' column in the result (add it to your SELECT)." + hint)
        match = "q.mac = networks.mac" + (" AND q.type = networks.type" if "type" in cols else "")
        args.categories = query_categories(con, q, cols)
        write_map(con, f"EXISTS (SELECT 1 FROM ({q}\n) q WHERE {match})", args.map or auto_map_name(args, asked), args)


# --------------------------------------------------------------------------- main

def utf8_output() -> None:
    """Print UTF-8 whatever the console or pipe expects (Windows often expects a legacy code
    page), so a name with an emoji in it can't stop a command."""
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError):
            if (stream.encoding or "").lower().replace("-", "") != "utf8":
                stream.reconfigure(encoding="utf-8", errors="replace")


def main():
    utf8_output()
    # the query list only when help is asked for: it reads the database
    qhelp = queries_help(sys.argv) if {"-h", "--help"} & set(sys.argv) else None
    ap = argparse.ArgumentParser(description=__doc__, epilog=qhelp,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=DEFAULT_DB, help=f"DuckDB file (default: {DEFAULT_DB})")
    ap.add_argument("-V", "--version", action="version", version=f"wd.py {__version__}")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("ingest", help="load WiGLE CSV(.gz), OUI SPY JSON and Rayhunter zip/ndjson files, or folders")
    p.add_argument("--no-build", action="store_true", help="don't rebuild the networks table afterwards")
    p.add_argument("paths", nargs="+")
    p.add_argument("--oui-spy-csv", action="store_true",
                   help="import OUI SPY's per-drive WiGLE CSVs too (normally skipped: they duplicate "
                        "the JSON export and have no wardrive info)")
    p.add_argument("--ray-offset", type=float, metavar="SECONDS",
                   help="Rayhunter only: seconds to add to the modem clock to get real time, if "
                        "its clock was off and the recording has no GPS file to work it out from")
    p.add_argument("--reimport", action="store_true",
                   help="re-read OUI SPY JSON files already imported (adds only what's missing, "
                        "e.g. service UUIDs); WiGLE CSVs are never re-imported")
    p.add_argument("--wait", action="store_true",
                   help="wait for the path to appear (an SD card being mounted), import, then stop")
    p.add_argument("--watch", action="store_true",
                   help="keep watching: import whenever the card comes back or new files appear")
    p.add_argument("--notify", action="store_true",
                   help="desktop notification with the summary (needs notify-send)")
    p.add_argument("--interval", type=float, default=5, metavar="SECONDS",
                   help="--wait/--watch: how often to look (default 5)")
    p.set_defaults(func=cmd_ingest)

    p = sub.add_parser("lookups", help="download OUI vendor and Bluetooth company ID tables")
    p.add_argument("--no-build", action="store_true", help="don't rebuild the networks table afterwards")
    p.add_argument("--oui-file", action="append",
                   help="local Wireshark manuf or IEEE oui.csv / mam.csv / oui36.csv instead of "
                        "downloading; repeat to merge several (later files win on the same prefix)")
    p.add_argument("--bt-file", action="append",
                   help="local company_identifiers.yaml (repeatable, later files win)")
    p.set_defaults(func=cmd_lookups)

    p = sub.add_parser("signatures", help="manage device signature lists (OUI SPY library.json, OUI CSVs)")
    p.add_argument("--no-build", action="store_true", help="don't rebuild the networks table afterwards")
    p.add_argument("action", choices=["add", "list", "clear"])
    p.add_argument("files", nargs="*")
    p.add_argument("--source", help="name for this list (default: file name); re-adding replaces it")
    p.add_argument("--category", help="category for lists that don't carry one")
    p.set_defaults(func=cmd_signatures)

    p = sub.add_parser("update-lists", help="fetch and load every vendor and signature list")
    p.add_argument("--no-build", action="store_true", help="don't rebuild the networks table afterwards")
    p.add_argument("--only", help="comma-separated subset: vendors,bluetooth,nite,flock-you,oui-spy")
    p.add_argument("--apk", help="read OUI SPY's library from this local APK instead of downloading")
    p.add_argument("--skip-apk", action="store_true",
                   help="don't download a new OUI SPY APK (about 100 MB) when a release comes out")
    p.set_defaults(func=cmd_update_lists)

    p = sub.add_parser("build", help="aggregate sightings into the networks table")
    p.add_argument("--max-accuracy", type=float, default=50,
                   help="ignore GPS fixes worse than this many metres (default 50)")
    p.add_argument("--rssi-window", type=float, default=15,
                   help="use sightings within this many dB of the strongest for location (default 15)")
    p.set_defaults(func=cmd_build)

    def add_map_opts(p, standalone=False):
        if not standalone:
            p.add_argument("-m", "--map", metavar="FILE", nargs="?", const="",
                           help="also write a map of the same devices; with no FILE (or one not "
                                "ending in .html) it is named after the query or filter words")
        p.add_argument("--limit", type=int, default=30000, help="most devices on a map (default 30000)")
        p.add_argument("--heatmap", action="store_true", help="add a density heatmap layer")
        p.add_argument("--tiles", default="osm",
                       help='basemap: "osm" (default), "none" for no basemap, or a tile URL '
                            'template such as http://localhost:8080/{z}/{x}/{y}.png')
        p.add_argument("--attr", help="attribution text for a custom --tiles URL")
        p.add_argument("-s", "--serve", action="store_true",
                       help="serve the map on localhost and open it (fixes OSM tiles blocked on file://)")
        p.add_argument("--port", type=int, default=8765)
        p.add_argument("-g", "--group-ssid", type=float, nargs="?", const=300.0, default=None, metavar="METERS",
                       help="draw one bubble per access point (its neighbouring MACs, hidden networks "
                            "included) and per SSID within METERS (default 300), instead of a dot each")
        p.add_argument("-c", "--coverage", action="store_true",
                       help="also shade the area each network was heard over (from its GPS fixes), "
                            "behind its dot; best with filters that pick a few networks")
        p.add_argument("-p", "--coords", action="store_true",
                       help="draw every spot each network was heard (click one for its coordinates) "
                            "and add the strongest-signal spot to each popup, e.g. to check a "
                            "possible camera against DeFlock / OpenStreetMap")
        p.add_argument("-l", "--layers", choices=list(LAYER_MODES), default="auto",
                       help="what the map's layers (and colours) show: " + "; ".join(
                           f"{k}: {v}" for k, v in LAYER_MODES.items()) + ". When they aren't "
                           "security, a security filter is added too")
        p.add_argument("--no-routes", action="store_true", help="don't draw OUI SPY drive routes")
        p.add_argument("--no-ray", action="store_true", help="don't show Rayhunter alerts")
        p.add_argument("--ray-level", default="low", choices=["info", "low", "medium", "high"],
                       help="lowest Rayhunter alert level to show (default: low)")

    def add_filters(p):
        p.add_argument("terms", nargs="*", metavar="WORD",
                       help="filter words, e.g. tag~flock sec=open band=6 rssi=-65.. not random "
                            "(list them all: wd.py fields)")
        p.add_argument("--type", help="e.g. WIFI or BLE,BT")
        p.add_argument("--security", help='e.g. "Open,WEP"')
        p.add_argument("--since", help="last seen on/after, e.g. 2026-11-01")
        p.add_argument("--ssid", help="SQL ILIKE pattern, e.g. %%guest%%")
        p.add_argument("--session", help="OUI SPY wardrive ID(s), e.g. L34 or L33,L34")
        p.add_argument("--tag", help="only devices whose signature tags contain this text, e.g. axon")
        p.add_argument("-w", "--where", help="any SQL condition on the networks table, e.g. "
                                       "\"best_rssi > -60 AND vendor ILIKE '%%ubiquiti%%'\"; "
                                       "@NAME stands for a saved query")

    p = sub.add_parser("report", help="print a text summary (filters apply to every section)")
    p.add_argument("--top", type=int, default=15)
    add_filters(p)
    add_map_opts(p)
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("check", help="what's new on the latest drive, possible followers, evil twins, "
                                     "changed networks, watchlist hits")
    p.add_argument("--top", type=int, default=20)
    add_filters(p)
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("channels", help="how crowded each Wi-Fi channel is, e.g. near=home,300")
    add_filters(p)
    p.set_defaults(func=cmd_channels)

    p = sub.add_parser("map", help="write an interactive HTML map")
    p.add_argument("-o", "--output", help="the .html file (default: named after the filter words, "
                                          "or map.html with none)")
    add_map_opts(p, standalone=True)
    add_filters(p)
    p.set_defaults(func=cmd_map)

    p = sub.add_parser("export", help="export networks as CSV, GeoJSON or Parquet")
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--format", choices=["csv", "geojson", "parquet"],
                   help="default: from the file extension")
    add_filters(p)
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("tui", help="browse in a terminal UI (needs: pip install textual)")
    p.add_argument("--theme", default="catppuccin-macchiato",
                   help="any Textual theme, e.g. catppuccin-mocha, nord, gruvbox, tokyo-night")
    p.set_defaults(func=cmd_tui)

    p = sub.add_parser("fields", help="list the filter words for report, map and export")
    p.set_defaults(func=cmd_fields)

    p = sub.add_parser("wigle", help="write sightings as a WiGLE CSV to upload (new drives only, "
                                     "home and your own devices left out)")
    p.add_argument("-o", "--output", help="file name (default wd-wigle-DATE-TIME.csv)")
    p.add_argument("--all", action="store_true", help="everything, not just files not exported yet "
                                                      "(and don't mark them)")
    p.add_argument("--drive", metavar="WHICH", help="one drive: latest, a number from `drive list`, ...")
    p.add_argument("--source", choices=list(WIGLE_SOURCES), default="all",
                   help="only one kind of log: cyd (Bluetooth Classic logger), oui-spy, wigle")
    p.add_argument("--exclude", action="append", metavar="PLACE[,M]",
                   help="leave out sightings near a saved place or LAT,LON[,M] (default: home, 300 m, "
                        "if saved; repeatable; `none` for nothing)")
    p.add_argument("--keep-mine", action="store_true", help="include your own devices (`save mine`)")
    p.add_argument("--mark-done", nargs="?", const="all", metavar="DATE",
                   help="mark located sightings as already on WiGLE without writing (all, or from files "
                        "imported before DATE)")
    p.add_argument("-n", "--dry-run", action="store_true", help="count, write nothing")
    p.set_defaults(func=cmd_wigle)

    p = sub.add_parser("drive", help="one drive in numbers (latest by default), or `drive list`")
    p.add_argument("which", nargs="?", default="latest",
                   help="latest (default), previous, list, a number from `drive list` (-2 is the one "
                        "before last), an OUI SPY session ID, or a date")
    p.add_argument("--top", type=int, default=20)
    add_map_opts(p, standalone=False)
    p.set_defaults(func=cmd_drive)

    p = sub.add_parser("changes", help="what appeared, went missing or changed on roads you drive, "
                                       "recently versus before")
    p.add_argument("terms", nargs="*", metavar="WORD", help="filter words, as for report")
    p.add_argument("-d", "--days", type=int, default=30,
                   help="the recent window, back from the latest drive (default 30)")
    p.add_argument("--from", dest="window_from", metavar="WHEN",
                   help="start of the recent window instead: 2026-12-01, or 30d, 2w, 3m back from --to")
    p.add_argument("--to", dest="window_to", metavar="WHEN",
                   help="end of the recent window: a date, or a span back from the latest drive "
                        "(default: the latest drive)")
    p.add_argument("--top", type=int, default=25)
    add_filters(p)
    add_map_opts(p, standalone=False)
    p.set_defaults(func=cmd_changes)

    p = sub.add_parser("cameras", help="known cameras from DeFlock / OpenStreetMap, to check "
                                       "camera-like devices against")
    p.add_argument("what", nargs="?", choices=["status", "query", "import", "clear"],
                   help="status (default); query: an Overpass query for the area you've driven; "
                        "import FILE...: load an export (Overpass JSON, GeoJSON, GPX or CSV); clear")
    p.add_argument("files", nargs="*")
    p.add_argument("--add", action="store_true", help="import: add to the cameras already loaded")
    p.set_defaults(func=cmd_cameras)

    p = sub.add_parser("save", help="save a filter (@name), place (near=name), query (sql @name), "
                                    "watch (alerts) or mine (your own devices)")
    p.add_argument("what", choices=[*SAVE_KINDS, "list", "rm", "import", "test"],
                   help="what to save; or list, rm NAME, import [FILES or FOLDERS] to load .sql "
                        "queries (default: the queries folder that comes with wd.py), or test [FILES] "
                        "to run the '-- test:' lines in them")
    p.add_argument("name", nargs="?")
    p.add_argument("value", nargs="*")
    p.add_argument("-n", "--dry-run", action="store_true", help="import: show what would change, change nothing")
    p.set_defaults(func=cmd_save)

    p = sub.add_parser("forget", help="remove imported files (and their rows) by part of their path, "
                                      "bench tests with --bench, or sightings with no location")
    p.add_argument("--no-build", action="store_true", help="don't rebuild the networks table afterwards")
    p.add_argument("patterns", nargs="*", help="e.g. OUI-SPY_wardrive_20261216")
    p.add_argument("--format", metavar="NAME",
                   help="only files of this kind: rayhunter, wigle, oui-spy, btclassic")
    p.add_argument("--bench", action="store_true",
                   help="forget recordings with few devices or no movement (you confirm the list)")
    p.add_argument("--min-devices", type=int, default=10, metavar="N",
                   help="with --bench: fewer devices than this counts as a test (default 10)")
    p.add_argument("--min-move", type=float, default=200, metavar="METRES",
                   help="with --bench: moving no more than this counts as a test (default 200)")
    p.add_argument("--unlocated", action="store_true",
                   help="delete sightings with no location (you confirm the counts first)")
    p.add_argument("--include-cyd", action="store_true",
                   help="with --unlocated: also CYD rows that an OUI SPY route imported later "
                        "could still place")
    p.add_argument("-n", "--dry-run", action="store_true", help="with --unlocated: show, change nothing")
    p.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
    p.set_defaults(func=cmd_forget)

    p = sub.add_parser("sql", help="run a query (or @NAME) and print the result; no query lists them",
                       epilog=qhelp, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("query", nargs="*", help='"SELECT ..." or @NAME (a saved or built-in query); '
                   'quote it if it has * or other characters your shell expands')
    add_map_opts(p)
    p.set_defaults(func=cmd_sql)

    # Filter words may sit before or after options (report tag~flock --map x.html not random),
    # so words argparse leaves over are added back to the command's filter words.
    # --group-ssid takes an optional distance; don't let it swallow a following filter word
    argv = expand_short_flags(sys.argv[1:])
    for i, a in enumerate(argv):
        if a in ("--group-ssid", "-g") and not (i + 1 < len(argv)
                                                and re.fullmatch(r"\d+(\.\d+)?", argv[i + 1])):
            argv[i] = "--group-ssid=300"
        # likewise --map takes an optional file: only something ending in .html counts as one
        if a in ("--map", "-m") and not (i + 1 < len(argv) and argv[i + 1].lower().endswith((".html", ".htm"))):
            argv[i] = "--map="
    for parser in (ap, *sub.choices.values()):
        parser.suggest_on_error = True        # "maybe you meant report?" (Python 3.14+; ignored before)
    args, extra = ap.parse_known_args(argv)
    if extra:
        if hasattr(args, "terms") and not any(x.startswith("-") and not re.fullmatch(r"-\d.*", x)
                                              for x in extra):
            args.terms = list(args.terms or []) + extra
        elif args.cmd == "save" and not any(x.startswith("--") for x in extra):
            args.value = list(args.value or []) + extra
        else:
            ap.error(f"unrecognized arguments: {' '.join(extra)}")
    if args.cmd is None:                      # bare `wd.py`: commands plus where things stand
        args.func = functools.partial(cmd_home, sub=sub)
    try:
        args.func(args)
    except BrokenPipeError:  # e.g. `wd.py report | head`
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


if __name__ == "__main__":
    main()
