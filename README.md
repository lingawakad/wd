# wd.py: local wardriving analysis

`wd.py` loads wardriving logs into a DuckDB file, rolls them up into one row per device, and gives you reports, checks, interactive maps and exports. It reads:

- **WiGLE-format CSVs** (`WigleWifi-1.4` and `1.6`, plain or `.gz`): the WiGLE Android app, ESP32 firmwares that write the same format, and Kismet's `.wiglecsv` logs.
- **OUI SPY Recon JSON exports**, including wardrive sessions, drive routes and the boards' Bluetooth details.
- **Rayhunter** recordings (`.zip` downloads or the analysis `.ndjson`), placed on your drive routes.
- **Bluetooth Classic logs** in a small CSV format (see [below](#bluetooth-classic-logs)).

On top of that it checks each drive for new devices, possible followers (trackers) and evil-twin networks, and keeps a watchlist.

> **Use it legally and responsibly.** This project is for passive collection and analysis of radio signals that devices broadcast publicly: Wi-Fi beacons, Bluetooth advertisements and inquiry responses, sensor and aircraft transmissions. It doesn't connect to, transmit to, deauthenticate or attack anything, and nothing here should be modified to do so. The laws on receiving, logging and publishing radio data differ by country and state, and some places restrict recording, decoding or sharing certain signals. You are responsible for following the laws where you use it. Be careful with what you share: maps and exports can reveal where people live and the devices they carry. Leave out the area around your home with `not near=home,300` (see [Filter words](#filter-words)) before publishing anything. Provided as is, with no warranty; see [LICENSE](LICENSE).

## Setup

Needs Python 3.12 or newer, with DuckDB 1.1+, Folium 0.17+ and, for the TUI, Textual 4.0+ (the oldest versions the tests pass on).

```bash
python3 -m venv ~/.venvs/wd && . ~/.venvs/wd/bin/activate
pip install -r requirements.txt        # duckdb, folium, textual (textual only for the TUI)
```

### Windows and macOS

wd is developed on Linux, but CI runs the full smoke test on Windows and macOS on every push. On **Windows**, install Python from python.org (or `winget install Python.Python.3.13`), then in PowerShell:

```powershell
py -m venv $HOME\.venvs\wd; & $HOME\.venvs\wd\Scripts\Activate.ps1
py -m pip install -r requirements.txt
py wd.py
```

A shortcut like the fish function, for your PowerShell profile (`notepad $PROFILE`):

```powershell
function wd { py "$HOME\github\wd\wd.py" --db "$HOME\github\wd\wardrive.duckdb" @args }
```

- Wildcards work even though PowerShell doesn't expand them: `wd ingest E:\*.csv` (wd expands them itself).
- The TUI is best in Windows Terminal, which recent Windows versions include. `y` copies with `clip.exe`.
- `ingest --wait` takes a drive letter for the SD card, e.g. `wd ingest E:\ --wait`. `--notify` prints its summary instead of showing a desktop notification.
- The systemd service in this README is Linux-only. On Windows, Task Scheduler can start `ingest --watch` at logon.

On **macOS** everything works as on Linux, with `python3` in place of `python`: `--notify` uses Notification Center and `y` copies with `pbcopy`.

## Workflow

```bash
python wd.py                             # the commands, plus where things stand: devices, drives,
                                         # new on the latest drive, possible followers, watch hits
python wd.py ingest ~/wardrive/          # files or folders; already-imported files are skipped (by SHA-256)
python wd.py ingest ~/Downloads/OUI-SPY_wardrives_*.json   # OUI SPY Recon: Past wardrives > Export everything > JSON
python wd.py lookups                     # once: OUI vendors + Bluetooth SIG company IDs (needs internet)
python wd.py save import                 # once, and after updating: the query collection in queries/
python wd.py build                       # rebuild networks; ingest, forget, lookups, update-lists and
                                         # signatures do this automatically (--no-build to skip); its
                                         # --max-accuracy and --rssi-window settings are remembered
python wd.py drive                       # the latest drive in numbers (drive list: all of them)
python wd.py report                      # text summary
python wd.py check                       # new on the latest drive, followers, evil twins, watchlist
python wd.py changes                     # what appeared, went missing or changed on your usual roads
python wd.py map --serve                 # interactive map in your browser (see below)
python wd.py channels near=home,300      # how crowded each Wi-Fi channel is around a place
python wd.py export -o networks.geojson  # or .csv / .parquet for QGIS, Kepler.gl, pandas
python wd.py wigle                       # new drives as a WiGLE CSV to upload (home left out)
python wd.py cameras                     # check camera-like devices against DeFlock's map (see below)
python wd.py sql                         # list built-in queries; run one with: wd.py sql @NAME
python wd.py sql "SELECT ..."            # or your own
```

### Removing data

```bash
python wd.py forget OUI-SPY_wardrive_    # files whose path contains this (re-ingesting brings them back)
python wd.py forget --format rayhunter   # every file of one kind: rayhunter, wigle, oui-spy, btclassic
python wd.py forget --bench              # bench tests: under 10 devices, or moved 200 m or less
python wd.py forget --bench --min-devices 5 --min-move 100
```

Each command lists what it will remove and asks before changing anything (`-y` skips the question). `--bench` works per drive: an OUI SPY export holding several drives loses only the test ones. Logs without drive IDs (WiGLE, the CYD) count as one drive per file. Movement is measured across the middle 90% of positions, so a single GPS jump doesn't count as going somewhere, and logs with no location count as not moving. Bench tests stay listed as imported, so ingesting the same card or export again doesn't bring them back. Rayhunter recordings are never included in `--bench`.

Sightings with no location (no GPS fix yet, or a 0,0 fix) can be deleted on their own:

```bash
python wd.py forget --unlocated -n      # what would go: counts by source, and devices that would vanish
python wd.py forget --unlocated         # asks first; -y skips that
```

CYD Bluetooth Classic rows that have a time but no GPS of their own are kept: every build places them on an OUI SPY route point within 60 seconds, so importing that drive's export later still locates them. `--include-cyd` deletes those too. As with the rest of `forget`, the files stay listed as imported, so ingesting them again won't bring the rows back.

### Map basemap

Opened straight from disk (`file://`), the map usually shows grey "access blocked" squares instead of the OpenStreetMap basemap. OSM's tile servers refuse requests that don't send a Referer, and pages opened from disk don't send one. You can fix this in one of three ways:

- `python wd.py map -o map.html --serve` serves the map on `http://127.0.0.1:8765` and opens it in your browser, so the tiles load.
- `--tiles none` draws your points with no basemap, which needs no network access.
- `--tiles 'http://localhost:8080/{z}/{x}/{y}.png' --attr '© OpenStreetMap contributors'` points the map at any tile server, including one you host yourself (for example tileserver-gl with an extract of your area, for fully offline maps).

### Terminal UI

```bash
pip install textual          # once
python wd.py tui             # keep wd_tui.py next to wd.py
```

If the database was last built by an older `wd.py`, the TUI (like every command) updates it automatically on start.

The filter box at the top takes the same filter words as the CLI, including saved `@names`. Press Enter to apply them; a mistake shows in red and the previous filter stays in place. The tabs follow the filter:

| Tab | What's in it |
|---|---|
| **1 Devices** | The matching devices, the first 2,000 by default. Click a column header to sort, and click again to reverse. The pane on the right shows the selected device: all its fields, its sightings per wardrive, advertised services, and *why it's tagged* (the exact signature rules that matched it). |
| **2 Summary** | Device counts, Wi-Fi security, bands, top makers, signature tags and Bluetooth classes for the current filter. |
| **3 Wardrives** | Every OUI SPY wardrive. Press Enter on one to filter to it. |
| **4 Rayhunter** | All Rayhunter alerts, Low and above. The filter words don't apply here. |

It starts in the Catppuccin Macchiato theme. `--theme` picks any other Textual theme (`catppuccin-mocha`, `nord`, `gruvbox`, `tokyo-night`...), and so does `:theme NAME` while it's running.

Keys are vim-style:

| Key | Does |
|---|---|
| `j` `k` / `h` `l` | Down / up a row; scroll left / right |
| `gg` / `G` | First / last row (or top / bottom of a text page) |
| `Ctrl-d` `Ctrl-u` / `Ctrl-f` `Ctrl-b` | Half page / full page down and up |
| `J` `K` | Scroll the device detail pane |
| `gt` `gT`, `H` `L`, or `1` to `4` | Next tab / previous tab / a specific tab |
| `/` | Edit the filter. The cursor goes to the end, so you can add words. Enter applies; Esc drops the edit and goes back, like vim's command line. |
| `:` | Command line: `:q`, `:map` (`:map group [M]` merges related networks into bubbles, `:map coverage` shades where each was heard, `:map coords` draws each spot heard with its coordinates), `:w FILE` (export), `:save NAME`, `:filter WORDS`, `:build`, `:help`, `:theme NAME` |
| `m` / `e` / `s` | Map / export / save the current filter |
| `Q` | Queries, with descriptions (also the **Queries** dropdown beside the filter box). One with a `mac` column goes in the filter box as `@NAME`, replacing any query already there; typed filter words stay, and maps get a layer per `kind`/`category`. Others open as a table or write their file. Typing `@NAME` works too, and `@` lists queries with the saved filters. `:query NAME`, `:query off` removes query words |
| `M` | Map with coverage: each network's dot plus the shaded area it was heard over (same as `:map coverage`) |
| `@` | Pick a saved filter or place (`j` `k` to move, Enter to add) |
| `y` / `Y` | Copy the selected device's MAC / every MAC matching the filter, one per line (uses `wl-copy` or `xclip` if installed, else the terminal's clipboard) |
| `b` | Rebuild, after an `ingest` in another terminal |
| `?` | Help: every key, the `:` commands, filter-word examples and the full filter-word list (`j` `k` `gg` `G` scroll, `q` or Esc closes; also `:help`) |
| `F1` | Just the filter-word reference (also `:fields`) |
| `q` | Quit |

`m` writes `wd-map.html` and opens it in your browser through a small local web server, so the OpenStreetMap tiles load. Routes, Rayhunter alerts and `not near=` all apply, as in the CLI.

### Filter words

`report`, `map`, `export`, `check`, `channels` and the TUI accept short filter words. All of them must match:

```bash
python wd.py report tag~flock                        # anything tagged Flock
python wd.py map sec=open,wep band=2.4 --serve       # weak or no encryption on 2.4 GHz
python wd.py report ble rssi=-65.. days=2..          # close Bluetooth devices seen on 2+ days
python wd.py map first=7d.. --serve                  # new in the last week
python wd.py report vendor~espressif not random
python wd.py map type=wifi not hidden --serve        # named Wi-Fi only: no hidden networks
python wd.py fields                                  # the full list
```

| Form | Meaning |
|---|---|
| `field=value` | Exact match, case-insensitive. `field=a,b,c` matches any of them. |
| `field~text` | Contains the text. |
| `AA:BB:CC:DD:EE:FF` | A bare address is short for `mac=AA:BB:CC:DD:EE:FF` (dashes work too). |
| `field=lo..hi` | Range, for numbers and dates. Either end can be left off: `rssi=-65..`, `first=..2026-11-30`. |
| `not WORD` | Negates the next word, e.g. `not hidden` or `not near=home,300`. `!WORD` also works (`!hidden`), except in bash, where `!` triggers history expansion. |
| `@name` | A saved filter. |

#### Fields

| Field | What it matches | Examples |
|---|---|---|
| `type` | `wifi`, `ble` or `bt` (Bluetooth Classic) | `type=ble` (or just the flag `ble`) |
| `ssid` (`name`) | Wi-Fi SSID or Bluetooth device name | `ssid~guest`, `name=Tile`, `'ssid~coffee shop'` |
| `sec` | Wi-Fi security: `open wep wpa wpa2 wpa3 transition owe ent unknown` | `sec=open,wep`, `sec=wpa3,transition` |
| `band` | `2.4`, `5` or `6` | `band=6`, `band=5,6` |
| `ch` | channel | `ch=1,6,11`, `ch=36..48` |
| `vendor` (`maker`) | OUI vendor, or Bluetooth company | `vendor~ubiquiti`, `maker~apple` |
| `class` | Bluetooth device class (BLE appearance, or Classic Class of Device) | `class~watch`, `class~hid`, `class~audio` |
| `rssi` | strongest signal in dBm: around -40 is very close, -90 is barely heard | `rssi=-60..` (strong), `rssi=..-85` (weak) |
| `seen` | number of sightings | `seen=10..` |
| `days` | number of different days seen | `days=3..` |
| `first` | date first seen | see "Dates" below |
| `last` | date last seen | see "Dates" below |
| `tag` | signature tag | `tag~flock`, `tag=axon` |
| `session` | OUI SPY wardrive ID, or `last` for the latest | `session=L34`, `session=L33,L34`, `session=last` |
| `node` | board that heard it | `node=FB98EC` |
| `mac` | address, or part of one | `mac~B4:1E:52` |
| `cid` | Bluetooth company ID, decimal or hex | `cid=76`, `cid=0x004C` |
| `svc` | advertised Bluetooth service UUID | `svc=fffa` (Remote ID), `svc=180d` |
| `near` | within a distance of a point or saved place (default 500 m) | `near=51.50,-0.12,300`, `near=home,300` |
| `drives` | number of drives it was on (an OUI SPY session, or a day for other logs) | `drives=3..` |
| `spread` | km between the farthest places it was seen | `spread=2..` |
| `travel` | most km it stayed in range during one drive: moving with you | `travel=2..` |
| `camera` | metres to the nearest known camera (`wd.py cameras`); empty when none is within 1 km | `camera=..150` |

Flags, used on their own as a single word: `wifi`, `ble`, `wps`, `tkip` (TKIP only), `hidden` (Wi-Fi with no SSID; `not hidden` still keeps Bluetooth devices, nameless ones included, so add `type=wifi` for named Wi-Fi only), `random` (random address: the locally-administered bit for Wi-Fi, OUI SPY's random-address flag for Bluetooth), `tagged` (any signature match) and `located` (has a location estimate). These come from `build`'s history checks (see [Checks](#checks-whats-new-followers-evil-twins-watchlist)):

- `new`: first seen on the latest drive.
- `follower`: on 3+ drives over 2+ days, heard 1+ km apart or carried 2+ km with you within one drive, and not one of yours.
- `twin`: a same-named Wi-Fi network with another kind of security is within 300 m.
- `changed`: Wi-Fi whose SSID or kind of security changed over time.
- `mine`: matches one of your own devices.
- `mapped` / `unmapped`: a known camera (DeFlock / OpenStreetMap, loaded with `wd.py cameras import`) is within 150 m of the device's estimated spot, or none is within 400 m. In between, the estimate can't tell. `wd.py report @surveillance unmapped` lists camera-like devices nobody has mapped yet.

#### Dates

`first` and `last` take a date, a range, or a relative date. `..` separates the start and end of a range, and either end can be left out. Both ends are included.

| You want | Write |
|---|---|
| first seen on one day | `first=2026-12-09` |
| first seen on any of several days | `first=2026-12-09,2026-12-11` |
| first seen on or after a date | `first=2026-12-01..` |
| last seen on or before a date | `last=..2026-11-30` |
| seen between two dates | `last=2026-12-01..2026-12-07` |
| new in the last 7 days | `first=7d..` |
| not seen for a month (gone?) | `last=..1m` |
| seen today, or since yesterday | `last=today`, `last=yesterday..` |
| first seen in the last 2 weeks, still around this week | `first=2w.. last=1w..` |

Relative dates count back from today: `d` days, `w` weeks, `m` months, `y` years. `today` and `yesterday` work too. Dates are in UTC, the same as the timestamps in the logs.

Saved filters and places are stored in the database:

```bash
python wd.py save filter weak sec=open,wep,wpa       # later: wd.py map @weak not wps
python wd.py save place home 51.5007,-0.1246        # later: near=home,300
python wd.py export not near=home,300 -o share.geojson   # leave the area around home off a map you share
python wd.py save list        # and: wd.py save rm NAME
```

`not near=...` also drops devices without a location estimate, so nothing from around that place can end up on a shared map.

### Checks: what's new, followers, evil twins, watchlist

`ingest` ends with a short digest of the latest drive: how many devices are new, how many possible followers there are, and any watchlist hits. `check` has the details:

```bash
python wd.py check                    # everything below
python wd.py check followers          # or: new, twins, changes, watch (several are fine)
python wd.py check new type=ble       # filter words narrow any check
```

- **New on the latest drive:** devices first seen on the most recent drive, signature matches first, then strongest signal.
- **Possible followers:** devices seen on 3 or more drives, on at least 2 different days, and either heard 1 km or more apart or carried 2 km or more with you within one drive. A tag, phone or car hotspot that keeps turning up wherever you go shows up here. Each one is sorted by how it behaves across your drives:
  - *keeps crossing your path*: heard in passing, in different places. These are the ones worth watching.
  - *where you start or end*: only heard around where drives begin or finish (home, work, a regular stop), so probably not following you.
  - *with you the whole drive*: in range from start to finish, which usually means your own phone, car or tag, or a passenger's. These get a ready-made line to mark them: `python wd.py save mine my-phone mac=AA:BB:CC:DD:EE:FF`.

  The table shows each device's typical share of a drive in range and how often it was there at the start and end. Bluetooth devices that rotate random addresses rarely repeat, so this mostly catches fixed-address devices. Many trackers and older gadgets use those.
- **Same name, another kind of security nearby:** an open or WEP copy of a password-protected network within 300 m, or a personal copy of an enterprise one. That's the classic shape of an evil twin, though misconfigured access points look the same. Only broad families are compared (open, WEP, password, enterprise), so a mesh mixing WPA2 and WPA3, or an OWE transition pair, doesn't count.
- **Changed over time:** a BSSID that was renamed, or whose security family changed, between sightings.
- **Watchlist:** devices you save with `python wd.py save watch NAME WORDS...` (any filter words: `mac=…`, `ssid~"AXIS"`, `tag~flock`). `ingest` reports hits in the files it just imported; `check watch` shows all-time hits.

The same results work as filter words everywhere: `wd.py map follower --coverage --serve` maps where each possible follower was heard.

### One drive: `drive`

```bash
python wd.py drive                  # the latest drive
python wd.py drive list             # every drive, numbered, with distance, devices and new devices
python wd.py drive 12               # one from the list (-2 is the one before last), a session ID, or a date
python wd.py drive previous -m -s   # with a map: devices new on that drive and ones seen before
```

A drive is an OUI SPY session, or a calendar day for other logs. The summary gives the time and distance (along the GPS fixes, skipping jumps faster than 250 km/h), devices per km, how many were heard for the first time, signature matches (with the nearest known camera, once those are loaded), possible followers on that drive and watchlist hits. Drives under 0.5 km or 10 devices are flagged as likely bench tests, which `wd.py forget --bench` can remove.

### What changed on your routes: `changes`

```bash
python wd.py changes                    # the last 30 days (of your data) against everything before
python wd.py changes --days 7           # a shorter recent window
python wd.py changes --from 2026-11-01 --to 2026-11-30
python wd.py changes tagged -m -s       # filter words narrow it; -m maps it, one layer per kind of change
```

Only spots you drove in both periods count, so driving somewhere new doesn't flood the list:

- **Appeared:** first heard in the recent window, at a spot you'd passed on 2 or more earlier drives without hearing it.
- **Gone:** on 2 or more earlier drives, then not heard on 2 or more recent drives past its spot.
- **Security changed:** Wi-Fi whose security family (open, WEP, password, enterprise) differs between the two periods. A network that turned open is listed first.
- **Renamed:** a different SSID on the same address.

The windows count back from your latest drive, not from today, so old data still compares sensibly. `check changes` is narrower: Wi-Fi whose name or security changed at any point.

### Known cameras: checking against DeFlock

DeFlock's ALPR map is built from OpenStreetMap, where cameras are tagged `man_made=surveillance` and `surveillance:type=ALPR`. Load the ones around where you drive, and every located device gets the distance to the nearest one:

```bash
python wd.py cameras query          # an Overpass query for the area you've driven
# run it at https://overpass-turbo.eu (the map doesn't move to the results: use "zoom to data"
# or the Data tab), then Export > raw OSM data (JSON); GeoJSON or GPX work too
python wd.py cameras import export.json
python wd.py report @surveillance unmapped     # camera-like devices nobody has mapped yet
python wd.py sql @surveillance -m -p -s -l camera   # on a map, coloured by whether a known camera is near
python wd.py cameras                           # what's loaded; `cameras import --add` adds more files
```

On the map, `-l camera` (`--layers camera`) makes the layers green for a known camera within 150 m, amber for 150 to 400 m (the estimate can't tell), and red for none within 400 m. Popups give the distance and a link to the nearest one, or say there's none within 1 km. The query's own categories stay in each popup.

A CSV with `lat` and `lon` columns works as well. Re-import whenever DeFlock's map grows. `import` replaces what's loaded unless you add `--add`. The distance is measured from the device's estimated position, which can be 50 to 100 m off for a fixed transmitter, so `mapped` allows 150 m and `unmapped` needs 400 m. `@surveillance` lists the distance as `known_camera_m`. A camera-like device with no known camera nearby is a lead, not proof: look before mapping anything.

### Uploading to WiGLE: `wigle`

```bash
python wd.py wigle                   # files not exported yet -> wd-wigle-DATE-TIME.csv, then marks them
python wd.py wigle --mark-done       # once: say everything so far is already on WiGLE
python wd.py wigle --drive latest -n # one drive; -n counts without writing
python wd.py wigle --source cyd      # only the Bluetooth Classic logger's sightings
```

WiGLE takes Wi-Fi, Bluetooth Classic, Bluetooth LE and cell towers. This writes the first three (nothing here logs cells) in WiGLE's CSV 1.4 format, one row per located sighting, ready to upload at [wigle.net/uploads](https://wigle.net/uploads). That includes the CYD's Bluetooth Classic devices, which no app uploads otherwise. Before anything is written:

- everything within 300 m of a saved place named `home` is left out (`save place home LAT,LON`). `--exclude PLACE[,M]` adds more places, and `--exclude none` turns it off.
- your own devices (`save mine`) are left out. `--keep-mine` keeps them.

Each run takes only sightings not exported yet, so it's safe to run after every drive. That's tracked per sighting, so CYD rows that an OUI SPY route places after an export go out with the next one. `--all` writes everything again without marking anything. If you've been uploading from OUI SPY Recon, run `--mark-done` once first so those drives aren't sent twice. It marks only what's located at that moment.

### Importing automatically: `ingest --wait` / `--watch`

```bash
python wd.py ingest /run/media/$USER/CYD --wait --notify     # wait for the card, import it, stop
python wd.py ingest /run/media/$USER/CYD ~/wardrive/inbox --watch --notify   # the card, plus a folder you drop exports into
```

`--wait` waits for the path to appear (an SD card being mounted), imports it once the files stop changing, and stops. Give folders rather than shell wildcards: a wildcard is expanded once, when the command starts. `--watch` keeps going: it imports again whenever the card comes back or new files appear in a folder. `--notify` sends a desktop notification (via `notify-send`, from libnotify) with the summary: new devices, watchlist hits, possible followers crossing your path, and new camera-like devices with no known camera nearby. Watchlist hits and crossing followers make it urgent. `--interval` sets how often it looks (default 5 seconds).

To have it running whenever you're logged in, a systemd user service works. Save as `~/.config/systemd/user/wd-watch.service`, adjusting the paths:

```ini
[Unit]
Description=Import wardriving logs when the card is inserted

[Service]
ExecStart=/usr/bin/python3 %h/github/wd/wd.py --db %h/github/wd/wardrive.duckdb ingest /run/media/%u/CYD --watch --notify
Restart=on-failure

[Install]
WantedBy=default.target
```

Then `systemctl --user enable --now wd-watch`. Only one program can write to the database at a time, so an import that finds the TUI open waits and tries again.

### Channel congestion

```bash
python wd.py channels near=home,300
```

Counts the Wi-Fi networks on each channel within the filters, with signals of -70 dBm or stronger counted double. For 2.4 GHz it scores the overlap on 1, 6 and 11 and names the quietest. For 5 GHz it compares the blocks: wide networks cover a whole block, not just their primary channel. It suggests the quieter non-DFS block and its emptiest channel.

### Saved queries

`python wd.py sql` on its own lists the built-in queries: WPA3 adoption by maker, open networks, WPS by maker, hidden networks by maker, devices per drive, followers and evil twins. Run one with `@`:

```bash
python wd.py sql @wpa3-by-vendor
python wd.py save query cafes "-- cafe Wi-Fi and its security
SELECT ssid, security, mac FROM networks WHERE ssid ILIKE '%cafe%'"
python wd.py sql @cafes --map cafes.html
python wd.py sql "SELECT * FROM @cafes WHERE security = 'Open'" --map open-cafes.html
```

`--map` draws the devices whose `mac` is in the result, so a query that counts devices (one row per group) can't be mapped: keep a one-row-per-device version alongside it. If the result has a `category` or `kind` column, the map's layer list uses it (one layer and colour per category, e.g. dashcam, phone key, hotspot) instead of security types. Inside a longer query, `@NAME` stands for that saved or built-in query as a subquery, so you can filter, join or count one without copying it; an `@` inside quotes or a comment is left alone. A query with a `mac` column also works as a filter word, anywhere filter words do: `wd.py map @car-devices-list sec=open --serve`, `wd.py report not @car-devices-list`, or in the TUI's filter box. Its map gets one layer per `kind`/`category`. (A saved filter with the same name wins.) Saved queries can use other saved queries, and so can `--where` on `map`, `report` and `export`: `wd.py map type=wifi --where "mac NOT IN (SELECT mac FROM @car-devices-list)"` maps Wi-Fi without the cars.

#### The query collection

The `queries/` folder holds more queries, one `.sql` file each. Load (or update) them all with:

```bash
python wd.py save import            # the queries folder next to wd.py; -n shows what would change
python wd.py save import my-queries/ extra.sql   # or your own files and folders
```

Each file becomes a saved query named after the file (`car-devices.sql` is `@car-devices`), and its first `-- comment` line is the description. A `-- replaces: old-name` line removes a query that one replaced. Every file is checked first, together, so one can use another; if any fails, nothing changes. Run it again after updating wd to pick up new and improved patterns. Queries you saved under the same name are overwritten (the summary lists them), so keep your own under other names.

| Query | What it finds |
|---|---|
| `@car-devices` | car devices by kind: phone keys, hotspots, dashcams, OBD/telematics, head units, accessories |
| `@car-devices-list` | the same, one row per device (mappable: wd sql @car-devices-list -m) |
| `@car-oui` | devices by maker: automakers, factory suppliers, aftermarket stereos, dashcams, telematics |
| `@car-oui-list` | the same, one row per device (mappable) |
| `@enterprise-ssids` | 802.1X networks: offices, schools, eduroam |
| `@export-names` | write wd-names.csv: device names and makers, no MACs or locations |
| `@export-wifi-shapes` | write wd-wifi-shapes.csv: Wi-Fi name patterns (letters/digits masked), no MACs or locations |
| `@isp-defaults` | networks still on an internet provider's or router maker's default name (mappable) |
| `@isp-defaults-summary` | the same, counted, with each provider's share of all Wi-Fi |
| `@moving-wifi` | Wi-Fi that travelled 1.5+ km within one drive: cars, phone hotspots, buses (mappable) |
| `@neighborhood-regulars` | devices on 4+ days that never move: your baseline |
| `@odd-24-channels` | makers whose 2.4 GHz APs sit off channels 1/6/11 |
| `@printers-tvs` | printers, TVs and soundbars, over Wi-Fi Direct and Bluetooth (mappable) |
| `@printers-tvs-summary` | the same, counted |
| `@public-wifi` | chain, hotel, apartment and campus Wi-Fi (mappable) |
| `@public-wifi-summary` | the same, counted, with how many are open |
| `@security-by-month` | WPA3, weak security and 6 GHz share by month first seen |
| `@skimmer-suspects` | Bluetooth modules with the default names used in card skimmers (HC-05 etc.) |
| `@smart-home` | smart-home devices by kind and brand: lights, garage, climate, appliances, cameras... (mappable) |
| `@smart-home-summary` | the same, counted |
| `@surveillance` | ALPR, cameras, body cams, drones, gunshot sensors, with why each matched (mappable) |
| `@surveillance-summary` | the same, counted by category and how it matched |
| `@teslas` | Teslas by their phone-key Bluetooth name (one name per car, from its VIN) |

Each file can carry its own tests: `-- test:` lines with a made-up device and what the query should say about it.

```sql
-- test: ssid=Hotspot47FA vendor="AUMOVIO Systems, Inc." -> built-in hotspot
-- test: ssid=Dash-12345 -> none
```

Fields are `networks` columns (`type` defaults to `WIFI`; list columns such as `tags` take `a,b`). A test passes when the device's row contains the expected text in some column, or, for `none`, when the device doesn't show up at all. `python wd.py save test` runs every test in `queries/` (or the files you name) against an empty table holding just that one device. CI runs them too, so tightening one pattern can't quietly break another. Test lines aren't saved with the query.

Patterns are matched on names and makers only. A match means "looks like", not proof: check a surveillance candidate against DeFlock with `--coords` before reporting it anywhere.

A `-- comment` on the query's first line becomes its description. `wd.py -h` and `wd.py sql -h` list every query, built-in and saved, with descriptions; the saved ones are left out while another program (such as the TUI) has the database open. A saved query with the same name as a built-in one replaces it. `save list` shows everything saved, and `save rm NAME` removes one.

### Filters, and mapping what you're looking at

`report`, `map` and `export` share the same filters: the filter words above, the older options (`--type`, `--security`, `--since`, `--ssid`, `--session`, `--tag`), and `--where` for any SQL condition on the `networks` table. With filters, every section of `report` covers only the matching devices. Add `--map FILE` (plus `--serve`, `--heatmap` or `--tiles` if wanted) to `report` or `sql` to map the same selection:

```bash
python wd.py report tag~flock --map flock.html --serve
python wd.py report ble rssi=-65.. days=2.. --map close-ble.html
python wd.py sql "SELECT mac, ssid, vendor FROM networks WHERE vendor ILIKE '%espressif%' AND type='WIFI'" --map esp.html
```

Leave out the file name and one is made from what you asked: `report tag~flock -m` writes `map-tag-flock.html`, `sql @car-devices-list -m` writes `map-car-devices-list.html`, and `map` without `-o` does the same (plain `map.html` with no filter words). Only a name ending in `.html` is taken as the file, so `--map` can come before filter words.

Short forms of the map options, which can be bundled (`-msc`):

| Short | Long | |
|---|---|---|
| `-m` | `--map [FILE]` | also write a map (`report`, `sql`) |
| `-s` | `--serve` | open it in your browser through a local web server |
| `-c` | `--coverage` | shade where each network was heard |
| `-p` | `--coords` | every point it was heard, with coordinates |
| `-g` | `--group-ssid [M]` | one bubble per access point and nearby same-named networks |
| `-l` | `--layers MODE` | what the layers and colours show (below) |
| `-w` | `--where SQL` | any SQL condition (`report`, `map`, `export`, `channels`, `check`) |

What the map's layers show is picked from what you asked for: a query's `kind` or `category` column if it has one, signature tags when the filter is about tags (`tag~flock`, `tagged`), device class for a Bluetooth-only map (or maker, when few devices have a class), and security for anything else. `--layers` (`-l`) chooses instead: `security`, `type`, `vendor` (the 12 commonest makers, the rest together), `class`, `tag`, `camera` (distance to the nearest known camera), `kind` or `none`. The layer box says what the colours mean and puts a colour dot by each layer. Whenever the layers aren't security, the same box gets a **Security filter** section that hides or shows dots on every layer by security (and by kind of Bluetooth), so `wd.py sql @isp-defaults -m` can show only the open ISP routers. In the TUI: `:map layers vendor`.

```bash
python wd.py report tag~flock -ms   # report, then the same devices on a map in your browser
python wd.py map follower -csp      # possible followers: where each was heard, every spot, served
```

`sql --map` maps the devices in the query's result, which needs a `mac` column (and a `type` column, if you want to tell a Wi-Fi and a Bluetooth device with the same MAC apart).

`--group-ssid` turns clusters of related Wi-Fi networks into one bubble instead of a dot per BSSID:

- **One access point's networks.** APs give each radio and each extra network (a hidden backhaul, guest or IoT network) a neighbouring MAC, such as `…:50`, `…:51`, `…:54`. These merge when they're within 150 m of each other, hidden networks included.
- **Networks with the same SSID within 300 m.** For example an office or campus network, or a mesh system along a street.

The popup shows the SSIDs (hidden ones as `(hidden)`), how many BSSIDs and roughly how many access points the bubble covers, and sums up their security, makers, bands and sightings. `--group-ssid 100` makes groups tighter, `--group-ssid 1000` looser. A chain SSID such as `xfinitywifi` still gets one bubble per place, not one across town: each group stays within about twice the distance. It works on `map`, `report --map` and `sql --map`, and in the TUI as `:map group` or `:map group 500`. The same MAC is always a single dot anyway: `build` merges all of its sightings, from every drive, into one position.

Every map is interactive beyond the usual popups:

- **Click a network** (its dot, bubble or shaded area) to highlight it and fade everything else. Click empty map, press Esc, or use "show all" to bring the rest back.
- **On coverage maps, the selected network's individual hits** are drawn on top: one small dot per spot it was heard, coloured by signal strength (green strong, red weak), with the signal and time in its tooltip. Repeat hits at the same spot are merged, keeping the strongest signal and latest time.
- **Where areas or bubbles overlap,** a click lists every network covering that spot, smallest area first, since those are the ones that get buried. Hover a name to highlight just that network; click it to select it and see its details. Smaller areas are also drawn on top of bigger ones.
- **The panel at the bottom left** counts the networks in view. Zoomed in to street level, it lists them, strongest signal first, with security, best RSSI and the number of BSSIDs for bubbles. Click a name to highlight it and open its popup; the list leaves out layers you've switched off.

`--coverage` also shades the area each network was heard over, behind its dot. The dot stays at the estimated position (signal-weighted from the strongest sightings). The shaded, dashed area outlines the GPS fixes that heard the network, padded by 20 m. Fixes more than 300 m from any other make a separate area, so a tag seen on three drives shows three areas rather than one sliver joining them; its dot is then an average of those places. With 10 or more fixes, a lone fix over a kilometre from all the others is dropped as a GPS jump. The popup gives its reach ("heard up to 180 m from the dot") and the number of fixes. Together with `--group-ssid`, a bubble's area covers all its access points, so a mesh or campus network shows its whole footprint.

```
python wd.py map ssid~"Cafe Guest" --coverage --serve       # one network's reach
python wd.py map type=wifi near=home,500 --coverage --group-ssid --serve
```

What you see is where you happened to drive, not the access point's true range: a network heard along one road shows up as a stretched shape along that road. Coverage for thousands of networks at once is a blur, so pick a few with filters. In the TUI, `:map coverage`, or `:map group coverage`. With `not near=`, fixes inside the zone are left out, and any area that would overlap the zone isn't drawn at all, so a shape can't stretch across your home.

### Coordinates, e.g. to check a camera against DeFlock

Every popup ends with the estimated position and two links: **OSM** opens OpenStreetMap's "query features" at that spot, which lists what's mapped there (DeFlock's ALPR entries are OpenStreetMap objects, so a mapped camera shows up as a surveillance node), and **DeFlock** opens DeFlock's map there. `--coords` adds more:

```bash
python wd.py map tag~flock --coords --serve
python wd.py sql "SELECT * FROM @car-devices-list WHERE kind = 'phone key'" --map keys.html --coords
```

- each popup gets the spot where the signal was strongest, which is usually closer to a fixed transmitter than the estimate (a signal-weighted average)
- selecting a network draws every spot it was heard, coloured by signal strength; hovering one shows its signal, time and coordinates, and clicking it opens them with the same links

It's like `--coverage` without the shaded areas, and the two can be combined. In the TUI: `:map coords`.

`--db other.duckdb` (placed before the subcommand) uses a different database. `map` and `export` accept `--type WIFI|BLE,BT`, `--security "Open,WEP"`, `--since 2026-11-01`, `--ssid '%guest%'` and `--session L34` (OUI SPY wardrive IDs, comma-separated).

### OUI SPY Recon JSON

The JSON export (`"format": "oui-spy-wardrive"`) is imported sighting by sighting, keeping which wardrive (`session`) and which board (`node`) heard each one, with `source = 'oui-spy'`. The app's exports are cumulative, so importing a newer one only adds sightings that aren't already in the database. Wardrive IDs, labels and start and end times go into the `wardrives` table, and `report` lists them. Wi-Fi security comes from the app's `sec` field. If a network has none, it shows as `Unknown` rather than being guessed as Open.

The app also writes a WiGLE CSV per drive (`OUI-SPY_wardrive_*.wigle.csv`, model `OUI-SPY Mesh`). It has the same sightings but no wardrive IDs or routes, so `ingest` skips these files and asks for the JSON instead (`--oui-spy-csv` imports them anyway). Importing both would count every sighting twice. If CSVs got in, `python wd.py forget OUI-SPY_wardrive_` removes them.

If `lookups` can't download the tables, pass local copies with `--oui-file` (a Wireshark `manuf` file, or IEEE `oui.csv`, `mam.csv` or `oui36.csv`) and `--bt-file` (the Bluetooth SIG's `company_identifiers.yaml`, or a CSV of `id,name`). Both options can be repeated to merge several files. Later files win when they define the same prefix or ID, and the longest matching prefix always wins over a shorter one.

### Keeping lists up to date: `update-lists`

One command fetches every list and loads it, replacing the previous copy of each:

```bash
python wd.py update-lists          # rebuilds afterwards
```

| Source | What it adds |
|---|---|
| Wireshark `manuf`, IEEE `oui.csv`, `mam.csv`, `oui36.csv` | Vendor names. IEEE's names take precedence, and the longest prefix wins. |
| Bluetooth SIG `company_identifiers.yaml`, `service_uuids.yaml`, `member_uuids.yaml` | Company names, and names for advertised services in `report`. |
| [nitekry/nite-oui-collection](https://github.com/nitekry/nite-oui-collection) | `groups/**/*.csv` (law enforcement, privacy invaders) and the *tested* Flock tables in `groups/flockers`. Entries marked removed, weak or false positive are dropped, and tentative ones are tagged "Flock Safety (unconfirmed)". The large untested WiGLE scrape in `flock.md` is deliberately skipped. |
| [colonelpanichacks/flock-you](https://github.com/colonelpanichacks/flock-you) | The community Flock OUI list, plus the signatures extracted from Flock camera firmware: Flock's own OUI, `Flock-XXXXXX` and `Flock` SSIDs, the Penguin battery's BLE names and company ID, the Flock accessory GATT service and the Raven (ShotSpotter) service range. These are read from `api/flockyou_ble.py` with Python's `ast`, so its code is never run. The generic Qualcomm default MAC and the classic-Bluetooth name "Android" are left out because they would match unrelated devices. |
| OUI SPY Recon app (latest GitHub release) | The app's 48-family signature library, read from inside the APK. A new APK (about 100 MB) is downloaded only when a new release comes out. Use `--skip-apk` to avoid that, or `--apk FILE` to use one you already have. |

If a source fails or comes back empty (for example, if a repository renamed a file), its previous data is kept and the summary says so. `--only vendors,bluetooth,nite,flock-you,oui-spy` updates just some of them. Each list is stored under its own source name, so anything you added yourself with `signatures add` is left untouched.

To run it weekly, add a crontab entry:

```
17 4 * * 1  cd ~/github/wd && python3 wd.py update-lists --skip-apk
```

### Drive routes

OUI SPY exports include each wardrive's GPS route, one per node (the board, and `LOCAL` for the phone itself), split into segments. `ingest` stores them in the `tracks` table, replacing each wardrive's route with the newest export's. On maps, the routes of the wardrives that heard the mapped devices are drawn as grey lines in a "Drive routes" layer. Each wardrive uses the node with the most points, thinned to about one point per 15 m. `--no-routes` leaves them off.

Routes obey the `near=` filters: with `not near=home,300`, no part of any route within 300 m of home is drawn, so a shared map doesn't show where the drives started. The `report` wardrive section adds the distance driven (`km`). It's measured along the route, so GPS wander while parked adds a little.

### Rayhunter

`ingest` also reads [Rayhunter](https://github.com/EFForg/rayhunter) recordings. You can give it the zip that the Rayhunter web UI downloads (or `/api/zip/NAME`), or the files inside it: `NAME.ndjson` (the analysis report) and `NAME-gps.ndjson` (location history, written when Rayhunter's GPS setting is on). The raw `.qmdl` capture inside the zip isn't read.

```bash
python wd.py ingest ~/Downloads/1765480000.zip     # or a folder of them
python wd.py report
python wd.py map --serve                           # Rayhunter alerts are their own layer
```

Each alert is placed on the map using, in order of preference:

1. Rayhunter's own GPS file: the fixed location in *Fixed* mode, or the fix nearest in time in *API endpoint* mode.
2. Your OUI SPY drive route, at the point nearest in time.

An alert is only placed if the point is within 2 minutes of it, and `report` says how each alert was located. Rayhunter's timestamps come from the modem's clock. When the recording has a GPS file, that file also shows how far off the modem clock is, and alert times are corrected to real time. When it doesn't and the clock was wrong, which shows up as alerts that never get located, use `ingest --ray-offset SECONDS` (the seconds to add to the modem time) and run `build` again.

On maps, alerts are larger circles with a black outline, coloured by level: yellow for Low, orange for Medium, red for High. The popup shows the analyzer, its message, the time, the recording and how the alert was located. `--ray-level medium` (or `high`, or `info`) changes the lowest level shown; the default is Low. `--no-ray` hides them. Alerts obey `near=` and `not near=` like everything else on a map, but the other filters don't apply to them. `report` adds a summary of recordings, alerts by analyzer, and the latest alerts.

Re-importing a recording, for example a newer download of one still in progress, replaces it. `ingest --reimport` re-reads a file that's already been imported.

### Bluetooth Classic logs

`ingest` also reads Bluetooth Classic (BR/EDR) logs whose first line starts with `#wd-btclassic-`. Phones' and the OUI SPY boards' BLE scans don't see Classic devices: car stereos, older headsets and speakers, OBD dongles, some printers. The logger that writes these, an ESP32 sketch for the CYD, isn't published yet. Two versions of the format are read:

- **Format 1:** `ts_utc,mac,name,cod,rssi,scan,timed`. There's no position, so `build` places each sighting on your OUI SPY route: the nearest route point in time, if one is within 60 seconds.
- **Format 2** adds `ms,lat,lon,acc_m`: the logger's own GPS position per row (when it had a fix), and the time since the logger started. Lines like `#clock,ms=60000,epoch=1796988600,src=gps` mark when its clock was set, so rows logged before that, while the GPS was still getting a fix, get their times back. Rows with a position keep it; rows without one are placed on the route as in format 1.

Rows that still have no time can't be placed at all; `ingest` says how many there were.

Classic devices show up as `type=bt`, with the name as `ssid` and the device class decoded from the Class of Device, e.g. `Audio/video: car audio` or `Phone: smartphone`. So `class~car`, `class~headset` and `type=bt class~audio` work as filters.

### Bluetooth service UUIDs

OUI SPY's JSON records the services each Bluetooth device advertises (its `svc` field). `ingest` stores them in `device_svc`, which lets the `SVC`, `UUID` and `SVCRANGE` signature rules match: Remote ID drones, Flipper variants, Meshtastic nodes, Raven sensors and the Flock accessory. `report` also lists the most common advertised services. For JSON files imported before this feature existed, run `python wd.py ingest --reimport <file>`. That reads the file again and adds only what's missing.

### Signatures: tagging device families

Vendor names say who made a radio. Signature lists say what a device *is*: an Axon body camera, a Flock camera, a Flipper Zero, a Tesla, a DJI drone. `signatures add` loads them, and every `build` tags matching devices:

```bash
# OUI SPY's built-in library (48 families), extracted from the app's APK
unzip -p oui-spy-recon-*.apk assets/flutter_assets/assets/library.json > oui-spy-library.json
python wd.py signatures add oui-spy-library.json --source oui-spy

# Vendor,OUI CSVs such as github.com/nitekry/nite-oui-collection
python wd.py signatures add nite-oui-collection/groups/privacy_invaders/*.csv --category "Privacy invaders"

python wd.py signatures list
python wd.py report                                 # adds a "signature matches" section
python wd.py map -o axon.html --tag axon            # --tag works on map and export
```

Supported inputs are OUI SPY's `library.json`, CSVs with an `OUI` column (and a `Vendor` column for the family name), and generic CSVs with `rule,value,family[,category,descr]` columns. Re-adding a source replaces it, and `signatures clear [--source NAME]` removes lists.

The rules that are matched against wardrive data are: `OUI` (MAC prefix of any device), `BEACON` (MAC prefix of Wi-Fi APs), `CID` (Bluetooth company ID), `NAME` (name contains), `PFX` (name starts with), `PAT` (name pattern, where `#` stands for any one character), `EXACT` (name equals), `REGEX` (name regular expression), and `SVC`, `UUID` and `SVCRANGE` (advertised Bluetooth services, which only OUI SPY JSON records). OUI SPY's `PROBE`, `MFR` and `META` rules need probe requests or raw manufacturer data, which none of the inputs record, so they're stored but not matched. Tags that differ only in capitalisation (`FLOCK SAFETY` and `Flock Safety`) are merged into one. `networks` gains `tags` and `tag_categories` columns.

MAC-prefix rules only identify devices with a globally unique address. Bluetooth devices that use random addresses (most phones and trackers) can only be recognised by company ID or name.

## What's in the database

| table | contents |
|---|---|
| `files` | one row per imported log: path, hash, WiGLE format version, device model |
| `sightings` | every raw row: mac, ssid, auth_mode, seen_at, channel, frequency, rssi, lat, lon, alt_m, acc_m, rcois, mfgr_id, type, plus session, node and source (`wigle`, `oui-spy` or `btclassic`) |
| `wardrives` | OUI SPY wardrive sessions: id, label, start_ts, end_ts, and the raw record |
| `tracks` | OUI SPY drive routes: session, node, segment, seq, ts, lat, lon |
| `ray_recordings`, `ray_alerts`, `ray_gps` | Rayhunter recordings, their alerts (with `real_ts`, location and `loc_source`), and their GPS fixes |
| `networks` | built by `build`: one row per (type, mac), with derived columns below |
| `known_cameras` | cameras loaded with `wd.py cameras import`: id, lat, lon, kind, brand, operator, direction, source |
| `oui`, `bt_company` | lookup tables |

The derived columns in `networks` are:

- `security`: parsed from Android's capability string. The possible values are Open, WEP, WPA (legacy), WPA2-Personal, WPA2/WPA3 transition, WPA3-Personal, OWE (Enhanced Open) and Enterprise.
- `wps` and `tkip_only` flags.
- `locally_administered`: bit 1 of the first octet is set. For APs this usually means a virtual BSSID, a phone hotspot or a mesh node.
- `band`: taken from the frequency. If there's no frequency (WigleWifi-1.4 logs), it's guessed from the channel.
- `vendor`: the longest OUI match (/36, /28, then /24).
- `bt_company`: the advertised Bluetooth manufacturer ID, resolved to a name.
- `est_lat` and `est_lon`: an RSSI-weighted centroid of the sightings within `--rssi-window` dB (default 15) of the strongest one. Weights are linear power, and fixes with GPS accuracy worse than `--max-accuracy` m (default 50) or at 0,0 are dropped.
- `first_seen`, `last_seen`, `n_sightings`, `n_days`, `best_rssi`.
- `sessions` and `nodes`: lists of the OUI SPY wardrives and boards that heard the device.
- `random_addr`: whether the address is random. For Wi-Fi this is the locally administered bit. For Bluetooth it's OUI SPY's `rnd` flag, and it's empty for Bluetooth devices only seen in WiGLE CSVs.
- `drives`, `drive_days`, `spread_km`, `travel_km`: how many drives the device was on (an OUI SPY session, or a calendar day for other logs), on how many days, the km between the farthest places it was seen (by each drive's average position), and the most km it stayed in range within one drive. `is_new` is true when its first drive is the latest one.
- `camera_m`, `camera_id`, `camera_lat`, `camera_lon`: the nearest known camera within 1 km, if any.
- `twin_with`: for Wi-Fi, the security families (open, WEP, password, enterprise) of same-named networks within 300 m that differ from this one's.
- `ssid_history` and `security_history`: for Wi-Fi seen with more than one SSID or security family, the values in the order they were first seen.
- `rnd`, `appearance`, `device_class`, `adv_flags`: OUI SPY's random-address flag, the advertised GAP appearance value and its category name, and the advertising flags byte. They're kept in `device_info` and refreshed from the newest export each time one is imported.

## Caveats

- **Location estimates** depend on how you drove. One pass down a street puts the AP on the road. Passes from several directions give much better estimates.
- **6 GHz in 1.4 logs:** 6 GHz channel numbers overlap with 2.4 and 5 GHz, so without a `Frequency` column a 6 GHz AP can end up in the wrong band.
- **BLE addresses:** the locally-administered test doesn't apply to Bluetooth. `random_addr` uses OUI SPY's own flag instead, which is only available for devices seen by OUI SPY. Rotating random addresses inflate device counts; `report` shows how many Bluetooth devices are random, fixed or unknown.
- **"Open"** includes captive-portal hotspots. OWE networks are counted separately.

## Things to try with `wd.py sql` (or `duckdb wardrive.duckdb`)

`wd.py sql` on its own lists the built-in queries (WPA3 adoption by maker, open networks, WPS, hidden networks, devices per drive, followers, evil twins). For your own, put the whole query in double quotes so the shell passes it as one piece. That matters in fish, which treats `(...)` as a command substitution. The query's own single quotes can stay. Save one you'll reuse with `wd.py save query NAME "..."`.

```sql
-- Multi-BSSID devices: SSIDs broadcast from many BSSIDs, by vendor
SELECT ssid, vendor, count(*) n FROM networks WHERE type='WIFI' AND ssid IS NOT NULL
GROUP BY ALL HAVING n > 3 ORDER BY n DESC;

-- Networks first seen this month, per maker
SELECT coalesce(vendor, '?') AS vendor, count(*) n FROM networks
WHERE type='WIFI' AND first_seen >= date_trunc('month', current_date) GROUP BY 1 ORDER BY n DESC;

-- RSSI vs distance from the estimated position, per AP (a start on path-loss fitting)
SELECT n.mac, s.rssi,
       6371000*2*asin(sqrt(pow(sin(radians(s.lat-n.est_lat)/2),2) +
         cos(radians(n.est_lat))*cos(radians(s.lat))*pow(sin(radians(s.lon-n.est_lon)/2),2))) AS dist_m
FROM sightings s JOIN networks n USING (mac, type) WHERE n.n_loc_points >= 10;
```

DuckDB's own CLI also has a browser UI (`duckdb -ui wardrive.duckdb`) that's handy for exploring the data.

## Development

`python tests/smoke.py` runs the whole pipeline (ingest, build, report, map, export, forget, changes, drive, followers, cameras, the WiGLE export and the query collection's own tests) on made-up data in a temporary folder. It needs no network and none of your own data.

GitHub runs these on every push and pull request (`.github/`):

- **CI:** ruff checks for real bugs, and the smoke test runs on Linux with Python 3.12 and the newest release, once with the oldest library versions `requirements.txt` allows, and on Windows and macOS.
- **CodeQL:** GitHub's security scan, also run weekly. Results appear under Security, then Code scanning.
- **Dependabot:** weekly PRs for new duckdb, folium and textual releases (each one runs the smoke test), and monthly PRs for the Actions themselves.

## License

MIT; see [LICENSE](LICENSE). The vendor, Bluetooth and signature lists that `lookups` and `update-lists` download belong to their publishers and are fetched from their sources, not included in this repository.
