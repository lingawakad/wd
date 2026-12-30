# Changelog

## Unreleased

- Windows and macOS: wildcards in paths are expanded by wd itself (PowerShell and cmd don't), output is always UTF-8 so unusual SSIDs can't stop a command, the TUI copies with `clip.exe` or `pbcopy`, and `--notify` uses Notification Center on macOS. CI now runs the smoke test on Windows and macOS too.

## 0.2.0 (2026-12-30)

### New
- **`wd.py drive`**: one drive in numbers (time, distance, devices per km, new devices, signature matches, followers, watch hits), `drive list` for all of them, and `-m` for a map of new versus already-seen devices. Short drives are flagged as likely bench tests.
- **`wd.py changes`**: what appeared, went missing, changed security or was renamed on roads you drove both recently and before. The recent window defaults to the last 30 days of your data; `--days`, `--from` and `--to` change it. Filter words narrow it, and `-m` maps it with one layer per kind of change.
- **Known cameras (`wd.py cameras`)**: load DeFlock's ALPRs from an OpenStreetMap export (Overpass JSON, GeoJSON, GPX or CSV; `cameras query` writes the Overpass query for your area). Every device gets the distance to the nearest known camera (`camera=` field, `known_camera_m` in `@surveillance`). The filter words `mapped` and `unmapped` show which camera-like devices are already on the map and which are leads, and map popups link to the nearest camera.
- **`wd.py wigle`**: writes a WiGLE CSV (1.4) of the drives not exported yet, CYD Bluetooth Classic included, with everything near `home` and your own devices left out. `--mark-done` skips what's already uploaded.
- **`ingest --wait` / `--watch` / `--notify`**: import when the SD card is mounted (once, or every time), with a desktop notification of new devices, watch hits, followers crossing your path and unmapped camera-like devices. The README has a systemd user service for it.
- **Tests in query files**: `-- test: DEVICE -> EXPECTED` lines, run by `wd.py save test` and in CI. The collection has 85, covering the patterns and the false positives fixed earlier.
- **Camera map layers**: `-l camera` colours devices by the nearest known camera (within 150 m, 150 to 400 m, none within 400 m), and popups say "none within 1 km" instead of nothing once cameras are loaded. A query's categories stay in the popups whatever the layers show.
- **`forget --unlocated`** deletes sightings with no location (dry run with `-n`). CYD rows that an OUI SPY route imported later could still place are kept unless `--include-cyd`.

### Changed
- `wigle` marks each exported sighting rather than whole files, so CYD rows that an OUI SPY route places after an export still go out next time. `--mark-done` marks only what's located now.
- **Followers are sorted by behaviour**: *keeps crossing your path* (worth watching), *where you start or end* (home, work, a regular stop) and *with you the whole drive* (probably yours, with a ready-made `save mine` line). The table shows each one's share of a drive in range and how often it was there at the start and end.
- **Followers include devices carried 2+ km within one drive.** The old rule (1+ km apart between drives) compared each drive's average position, so something heard along the whole of the same commute every day looked stationary. The new `travel` field and `travel_km` column hold that distance.
- `save import` checks queries against an up-to-date table, rebuilding first if needed, or an empty one when there's no data yet. `@surveillance` gained `known_camera_m`.
- Bare `wd.py` shows how many followers are crossing your path and the known cameras, and points to `drive` and `changes`.

## 0.1.0 (2026-12-29)

First release.

### Loading data
- Ingest WiGLE CSVs (1.4 / 1.6, plain or .gz), OUI SPY Recon JSON exports, Rayhunter zips / ndjson, and the CYD Bluetooth Classic logger's CSVs. Already-imported files are skipped by SHA-256.
- `forget` removes files by part of their path, or bench tests with `--bench`; they stay listed so re-ingesting a card doesn't bring them back.
- `lookups` and `update-lists` load the IEEE OUI registry, Bluetooth SIG company IDs and signature lists (OUI SPY's library, OUI CSVs).

### Looking at it
- Running `wd.py` with no command lists the commands and gives a status: devices, drives, the latest drive, possible followers, saved items and watchlist hits.
- `report`, `check` (new on the latest drive, possible followers, evil twins, changed networks, watchlist hits), `channels`, `export` (CSV, GeoJSON, Parquet).
- Filter words shared by every command and the TUI: `field=value`, `field~text`, ranges, dates, `near=PLACE`, flags such as `follower`, `new`, `hidden`, `mine`, a bare MAC, and `not` before any of them. Mistyped words get suggestions, and a filter that matches nothing explains why.
- Saved filters, places, watches (alerts on ingest) and your own devices (left out of follower checks).

### Saved queries
- `sql @NAME` runs a saved or built-in query; `-h` lists them with descriptions.
- `@NAME` works inside other queries as a subquery, in `--where`, and as a filter word for any query with a `mac` column. Queries that refer back to themselves are refused.
- A query collection in `queries/` (one `.sql` file each): car devices and dashcams, smart-home and IoT, printers and TVs, surveillance and ALPR candidates, ISP defaults, public Wi-Fi, enterprise SSIDs, moving Wi-Fi and more. `wd.py save import` loads or updates them all; `-n` shows what would change.

### Maps
- Interactive Leaflet maps with drive routes, Rayhunter alerts, a list of the networks under the cursor, and one layer per query category.
- `--coverage` shades where each network was heard; `--coords` draws every spot heard, with OpenStreetMap and DeFlock links for checking cameras; `--group-ssid` merges related networks into bubbles.
- Layers follow what you asked for (a query's categories, signature tags, Bluetooth device class, or security), with a colour dot and a heading saying what the colours mean; `--layers` picks security, type, vendor, class, tag, kind or none. When the layers aren't security, a security filter in the same box hides dots on every layer.
- `--map` on `report` and `sql`, named automatically when no file is given. Short flags: `-m -s -c -p -g -l -w`, bundleable (`-msc`).

### Terminal UI
- Device, summary, wardrive and Rayhunter tabs with vim keys; a Queries dropdown and `Q` picker; maps from the current filter; export; `y` / `Y` copy MACs; `?` help.

### Requirements
- Python 3.12+, DuckDB 1.1+, Folium 0.17+, and Textual 4.0+ for the TUI. CI tests both the newest and the oldest of these.

### Privacy and safety
- Passive collection only. No credentials in the repository (the CYD's `config.h` is ignored). Map popups and layer names are HTML-escaped, since SSIDs are chosen by whoever broadcasts them.
