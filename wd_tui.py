"""
wd_tui.py - terminal UI for wd.py. Start it with:  python wd.py tui

Needs Textual (pip install textual). Everything is read from the same DuckDB file
as the CLI, and the filter box takes the same filter words (see: wd.py fields).
"""
from __future__ import annotations

import argparse
import contextlib
import functools
import http.server
import io
import re
import shlex
import shutil
import subprocess
import threading
import webbrowser
from datetime import datetime
from pathlib import Path

from rich.table import Table
from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (DataTable, Footer, Header, Input, Label, OptionList, Select, Static,
                             TabbedContent, TabPane)
from textual.widgets.option_list import Option

ROW_LIMIT = 2000
THEME = "catppuccin-macchiato"
# Catppuccin Macchiato, for the text wd draws itself (Textual's theme covers the rest)
MAC = {"blue": "#8aadf4", "sapphire": "#7dc4e4", "mauve": "#c6a0f6", "red": "#ed8796",
       "peach": "#f5a97f", "yellow": "#eed49f", "green": "#a6da95", "overlay": "#6e738d",
       "subtext": "#a5adcb", "pink": "#f5bde6"}
HEAD = f"bold {MAC['blue']}"
TITLE = f"bold {MAC['mauve']}"

# (header, SQL shown, SQL sorted on)
DEVICE_COLS = [
    ("type", "type", "type"),
    ("name", "coalesce(ssid, '')", "ssid"),
    ("mac", "mac", "mac"),
    ("security / class", "coalesce(security, device_class, '')", "coalesce(security, device_class)"),
    ("band", "coalesce(replace(band, ' GHz', '') || ' ch' || channel, '')", "band"),
    ("maker", "coalesce(vendor, bt_company, '')", "coalesce(vendor, bt_company)"),
    ("rssi", "best_rssi", "best_rssi"),
    ("seen", "n_sightings", "n_sightings"),
    ("days", "n_days", "n_days"),
    ("last seen", "strftime(last_seen, '%Y-%m-%d %H:%M')", "last_seen"),
    ("tags", "coalesce(array_to_string(tags, ', '), '')", "array_to_string(tags, ', ')"),
]
NUMERIC_HEADERS = {"rssi", "seen", "days"}
LEVEL_STYLE = {"High": f"bold {MAC['red']}", "Medium": MAC["peach"], "Low": MAC["yellow"],
               "Informational": MAC["overlay"]}


class VimTable(DataTable):
    """DataTable with vim motions: j/k rows, h/l columns, gg/G top/bottom, Ctrl-d/u half pages."""
    BINDINGS = [
        Binding("j", "cursor_down", show=False), Binding("k", "cursor_up", show=False),
        Binding("h", "scroll_left", show=False), Binding("l", "scroll_right", show=False),
        Binding("G", "scroll_bottom", show=False), Binding("g", "g_prefix", show=False),
        Binding("ctrl+d", "half_down", show=False), Binding("ctrl+u", "half_up", show=False),
        Binding("ctrl+f", "page_down", show=False), Binding("ctrl+b", "page_up", show=False),
    ]

    def action_g_prefix(self) -> None:
        self.app.g_prefix(self)

    def action_half_down(self) -> None:
        self.move_cursor(row=min(self.row_count - 1, self.cursor_row + max(1, self.size.height // 2)))

    def action_half_up(self) -> None:
        self.move_cursor(row=max(0, self.cursor_row - max(1, self.size.height // 2)))

    def go_top(self) -> None:
        self.action_scroll_top()


class VimScroll(VerticalScroll):
    """Scrollable text with j/k, gg/G and Ctrl-d/u."""
    BINDINGS = [
        Binding("j", "scroll_down", show=False), Binding("k", "scroll_up", show=False),
        Binding("G", "scroll_end", show=False), Binding("g", "g_prefix", show=False),
        Binding("ctrl+d", "half_down", show=False), Binding("ctrl+u", "half_up", show=False),
        Binding("ctrl+f", "page_down", show=False), Binding("ctrl+b", "page_up", show=False),
    ]

    def action_g_prefix(self) -> None:
        self.app.g_prefix(self)

    def action_half_down(self) -> None:
        self.scroll_relative(y=max(1, self.size.height // 2), animate=False)

    def action_half_up(self) -> None:
        self.scroll_relative(y=-max(1, self.size.height // 2), animate=False)

    def go_top(self) -> None:
        self.scroll_home(animate=False)


class VimOptionList(OptionList):
    BINDINGS = [Binding("j", "cursor_down", show=False), Binding("k", "cursor_up", show=False),
                Binding("G", "last", show=False), Binding("g", "first", show=False)]


# "nothing chosen" in a Select: Select.NULL in recent Textual, Select.BLANK in older versions
NO_QUERY = getattr(Select, "NULL", None) or Select.BLANK


def qword(t: str) -> str:
    """Quote a filter word only when it needs it (spaces or quotes)."""
    return shlex.quote(t) if re.search(r"[\s'\"]", t) else t


def cell(v, header: str = "") -> Text:
    """Plain text (never markup), right-aligned for numbers."""
    t = Text("" if v is None else str(v))
    if header in NUMERIC_HEADERS:
        t.justify = "right"
    return t


def rich_table(con, title: str, sql: str, params=None) -> Table:
    cur = con.execute(sql, params or [])
    cols = [d[0] for d in cur.description]
    t = Table(title=title, title_justify="left", title_style=TITLE, expand=False, box=None,
              header_style=HEAD, pad_edge=False)
    rows = cur.fetchall()
    numeric = [bool(rows) and all(isinstance(r[i], (int, float)) and not isinstance(r[i], bool)
                                  or r[i] is None for r in rows) for i in range(len(cols))]
    shown = [["" if v is None else (f"{v:,}" if isinstance(v, int) and not isinstance(v, bool)
                                    else str(v)) for v in r] for r in rows]
    # Textual draws Rich tables without honouring column alignment, so pad numbers by hand.
    width = [max([len(c)] + [len(r[i]) for r in shown]) for i, c in enumerate(cols)]
    for i, c in enumerate(cols):
        t.add_column(c.rjust(width[i]) if numeric[i] else c)
    for r in shown:
        t.add_row(*[Text(v.rjust(width[i]) if numeric[i] else v) for i, v in enumerate(r)])
    if not rows:
        t.add_row(Text("(none)", style="dim"))
    return t


HELP_KEYS = """\
Moving around
  j k            down / up a row            h l        scroll left / right
  gg G           first / last row           J K        scroll the detail pane
  Ctrl-d Ctrl-u  half page down / up        Ctrl-f Ctrl-b  page down / up
  1 2 3 4        Devices, Summary, Wardrives, Rayhunter tabs   (also gt gT, H L)

Filtering
  /              edit the filter words (Enter applies, Esc drops the edit)
  @              add a saved filter, place or device query
  Q              saved queries, with descriptions (also the Queries dropdown)
  s              save the current filter as @NAME
  F1             filter-word reference only

Doing things
  m              map of the filtered devices in your browser
  M              the same, with the area each one was heard over
  e              export the filtered devices (.geojson, .csv, .parquet)
  y / Y          copy the selected MAC / every MAC that matches the filter
  b              rebuild, after an ingest in another terminal
  ?              this help                  q          quit (Esc or q closes a page)

Command line (:)
  :map [group [M]] [coverage] [coords] [layers MODE]
                 group merges related networks into bubbles, coverage shades where each
                 was heard, coords adds every spot heard with coordinates; layers picks what
                 the layers show: security, type, vendor, class, tag, camera, kind, none (default:
                 chosen for you, with a security filter when the layers aren't security)
  :w FILE        export                     :save NAME   save the filter
  :filter WORDS  replace the filter         :query NAME  add a query (:query off removes it)
  :build         rebuild                    :theme NAME  e.g. catppuccin-mocha, nord
  :q             quit

Filter word examples
  type=wifi sec=open            open Wi-Fi          ssid~Dash         name contains Dash
  not near=home                 away from home      new               first seen on the latest drive
  follower                      possible trackers   mine              your own devices
  @car-devices-list             devices a saved query lists (not @NAME excludes them)
  AA:BB:CC:DD:EE:FF             one device (same as mac=...)
"""


class TextScreen(ModalScreen):
    """A scrollable page of text (j/k, gg/G, Ctrl-d/u); Esc or q closes it."""
    BINDINGS = [Binding("escape,q", "dismiss", "Close")]
    DEFAULT_CSS = """
    TextScreen { align: center middle; }
    TextScreen > VimScroll { width: 90%; height: 85%; border: round $accent;
                                  background: $surface; padding: 0 1; }
    """

    def __init__(self, title: str, body: str):
        super().__init__()
        self._title, self._body = title, body

    def compose(self) -> ComposeResult:
        with VimScroll():
            yield Label(Text(self._title, style=TITLE))
            yield Static(Text(self._body))

    def on_mount(self) -> None:
        self.query_one(VimScroll).focus()


class AskScreen(ModalScreen[str | None]):
    """One-line question. Enter answers, Esc cancels."""
    BINDINGS = [Binding("escape", "cancel", "Cancel")]
    DEFAULT_CSS = """
    AskScreen { align: center middle; }
    AskScreen > Vertical { width: 70; height: auto; border: round $accent;
                           background: $surface; padding: 1 2; }
    """

    def __init__(self, question: str, value: str = ""):
        super().__init__()
        self._q, self._v = question, value

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Label(self._q)
            yield Input(value=self._v, id="answer")

    @on(Input.Submitted)
    def answered(self, event: Input.Submitted) -> None:
        self.dismiss(event.value.strip() or None)

    def action_cancel(self) -> None:
        self.dismiss(None)


class PickScreen(ModalScreen[str | None]):
    """Choose a saved filter or place to add to the filter box."""
    BINDINGS = [Binding("escape", "cancel", "Cancel")]
    DEFAULT_CSS = """
    PickScreen { align: center middle; }
    PickScreen > Vertical { width: 80; height: 70%; border: round $accent;
                            background: $surface; padding: 0 1; }
    """

    def __init__(self, items: list[tuple[str, str]], title: str | None = None):
        super().__init__()
        self._items = items
        self._title = title or "Saved filters, places and queries (j/k to move, Enter adds it to the filter, Esc closes)"

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Label(self._title)
            yield VimOptionList(*[Option(Text(label), id=word) for word, label in self._items])

    def on_mount(self) -> None:
        self.query_one(VimOptionList).focus()

    @on(OptionList.OptionSelected)
    def chosen(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(event.option.id)

    def action_cancel(self) -> None:
        self.dismiss(None)


class ResultScreen(ModalScreen):
    """A query's result table (j/k, gg/G, h/l); Esc or q closes it."""
    BINDINGS = [Binding("escape,q", "dismiss", "Close")]
    DEFAULT_CSS = """
    ResultScreen { align: center middle; }
    ResultScreen > Vertical { width: 95%; height: 85%; border: round $accent;
                              background: $surface; padding: 0 1; }
    ResultScreen VimTable { height: 1fr; }
    """

    def __init__(self, title: str, cols: list[str], rows: list, note: str = ""):
        super().__init__()
        self._title, self._cols, self._rows, self._note = title, cols, rows, note

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Label(Text(self._title, style=TITLE))
            if self._note:
                yield Label(Text(self._note, style="dim"))
            yield VimTable(id="result-table", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        t = self.query_one(VimTable)
        for c in self._cols:
            t.add_column(c)
        for r in self._rows:
            t.add_row(*[Text("" if v is None else self.app.wd.fmt(v)) for v in r])
        t.focus()


class WdApp(App):
    TITLE = "wd"
    SUB_TITLE = "wardrive analysis"
    CSS = """
    #status { height: 1; padding: 0 1; color: $text-muted; }
    #filter-row { height: auto; }
    #filter { width: 1fr; }
    #query-select { width: 44; }
    #tabs { height: 1fr; }
    TabPane { height: 1fr; padding: 0; }
    #devices-table, #wardrive-table, #ray-table { height: 1fr; }
    #status.error { color: $error; }
    #main { height: 1fr; }
    #devices-table { width: 2fr; }
    #detail { width: 1fr; min-width: 48; border-left: solid $accent; padding: 0 1; }
    #summary, #wardrive-box, #ray-box { padding: 0 1; }
    #summary { height: 1fr; }
    """
    BINDINGS = [
        Binding("slash", "focus_filter", "Filter"),
        Binding("escape", "leave_filter", "Back", show=False),
        Binding("colon", "command", ":cmd"),
        Binding("H", "tab_step(-1)", "Prev tab", show=False),
        Binding("L", "tab_step(1)", "Next tab", show=False),
        Binding("J", "detail_scroll(3)", "Detail down", show=False),
        Binding("K", "detail_scroll(-3)", "Detail up", show=False),
        Binding("1", "tab('tab-devices')", "Devices", show=False),
        Binding("2", "tab('tab-summary')", "Summary", show=False),
        Binding("3", "tab('tab-wardrives')", "Wardrives", show=False),
        Binding("4", "tab('tab-ray')", "Rayhunter", show=False),
        Binding("m", "map", "Map"),
        Binding("M", "map_coverage", "Map+coverage"),
        Binding("e", "export", "Export"),
        Binding("s", "save", "Save filter"),
        Binding("at", "pick", "Saved"),
        Binding("Q", "queries", "Queries"),
        Binding("y", "yank", "Copy MAC"),
        Binding("Y", "yank_all", "Copy all MACs", show=False),
        Binding("b", "build", "Rebuild"),
        Binding("question_mark", "help", "Help"),
        Binding("f1", "fields", "Fields", show=False),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(self, wd, db: str):
        super().__init__()
        self.wd, self.db = wd, db
        self.sub_title = f"wardrive analysis {getattr(wd, '__version__', '')}".strip()
        self.con = wd.connect(db)
        self.terms: list[str] = []
        self.where = "TRUE"
        self.zones: list = []
        self.sort = ("last_seen", True)  # (SQL, descending)
        self.httpd = None
        self._g_at = 0.0
        self._g_widget = None

    # ------------------------------------------------------------------ layout
    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="filter-row"):
            yield Input(placeholder="filter words, e.g.  tag~flock sec=open not random   "
                                    "(Enter applies, Esc goes back, F1 lists them, @ picks a saved filter or query)",
                        id="filter", select_on_focus=False)
            yield Select([], prompt="Queries", id="query-select")
        yield Label("", id="status")
        with TabbedContent(id="tabs"):
            with TabPane("Devices", id="tab-devices"):
                with Horizontal(id="main"):
                    yield VimTable(id="devices-table", cursor_type="row", zebra_stripes=True)
                    with VimScroll(id="detail"):
                        yield Static("Select a device to see its details.", id="detail-body")
            with TabPane("Summary", id="tab-summary"):
                with VimScroll(id="summary"):
                    yield Static(id="summary-body")
            with TabPane("Wardrives", id="tab-wardrives"):
                with Vertical(id="wardrive-box"):
                    yield Label(Text("Enter on a wardrive filters to it.", style="dim"))
                    yield VimTable(id="wardrive-table", cursor_type="row", zebra_stripes=True)
            with TabPane("Rayhunter", id="tab-ray"):
                with Vertical(id="ray-box"):
                    yield Label(Text("All recordings; filter words don't apply here.", style="dim"))
                    yield VimTable(id="ray-table", cursor_type="row", zebra_stripes=True)
        yield Footer()

    def on_mount(self) -> None:
        wanted = getattr(self, "start_theme", THEME)
        try:
            self.theme = wanted
        except Exception:  # noqa: BLE001  - an older Textual without that theme
            if wanted != THEME:
                self.notify(f"No theme {wanted!r} in this Textual; using the default.",
                            severity="warning", markup=False)
            with contextlib.suppress(Exception):
                self.theme = "textual-dark"
        self.refresh_all()      # builds the networks table first if it's missing or outdated
        self.load_query_options()
        self.query_one("#devices-table", DataTable).focus()

    # ------------------------------------------------------------------ helpers
    def set_status(self, msg: str, error: bool = False) -> None:
        lab = self.query_one("#status", Label)
        lab.update(Text(msg))
        lab.set_class(error, "error")

    def quiet(self, fn, *a, **k):
        """Run a wd.py function without letting its prints scribble on the screen."""
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            result = fn(*a, **k)
        return result, buf.getvalue()

    def apply_filter(self, text: str) -> None:
        try:
            terms = shlex.split(text)
        except ValueError as e:
            self.set_status(f"Filter: {e}", error=True)
            return
        zones: list = []
        try:
            where = self.wd.terms_sql(self.con, terms, zones=zones) if terms else "TRUE"
            self.con.execute(f"SELECT count(*) FROM networks WHERE {where}").fetchone()
        except Exception as e:  # noqa: BLE001 - bad words or SQL: show it, keep the old filter
            self.set_status(f"Filter: {e}  (F1 lists the filter words)", error=True)
            return
        self.terms, self.where, self.zones = terms, where, zones
        self.refresh_all()
        self.sync_query_select()

    def set_terms(self, terms: list[str]) -> None:
        """Put words in the filter box and apply them, as if typed."""
        text = " ".join(qword(t) for t in terms)
        self.query_one("#filter", Input).value = text
        self.apply_filter(text)

    def refresh_all(self) -> None:
        if not self.wd.networks_current(self.con):
            if getattr(self, "_auto_built", False):
                self.set_status("Couldn't build the networks table: ingest some logs first.", error=True)
                return
            self._auto_built = True     # once: the rebuild calls refresh_all again
            self.set_status("Updating the networks table for this version of wd.py...")
            self.rebuild()
            return
        self.load_devices()
        self.load_summary()
        self.load_wardrives()
        self.load_ray()

    # ------------------------------------------------------------------ devices
    def load_devices(self) -> None:
        t = self.query_one("#devices-table", DataTable)
        t.clear(columns=True)
        for header, _, _ in DEVICE_COLS:
            t.add_column(header, key=header)
        sort_sql, desc = self.sort
        total = self.con.execute(f"SELECT count(*) FROM networks WHERE {self.where}").fetchone()[0]
        rows = self.con.execute(f"""
            SELECT type, mac, {', '.join(c for _, c, _ in DEVICE_COLS)}
            FROM networks WHERE {self.where}
            ORDER BY {sort_sql} {'DESC' if desc else 'ASC'} NULLS LAST
            LIMIT {ROW_LIMIT}""").fetchall()
        for r in rows:
            t.add_row(*[cell(v, DEVICE_COLS[i][0]) for i, v in enumerate(r[2:])], key=f"{r[0]}|{r[1]}")
        words = " ".join(self.terms) or "(no filter)"
        shown = f"showing {len(rows):,} of {total:,}" if total > len(rows) else f"{total:,} devices"
        self.set_status(f"{words}  -  {shown}  -  sorted by {sort_sql} "
                        f"{'descending' if desc else 'ascending'} (click a column header to sort)")
        if not rows:
            hint = self.wd.no_match_hint(self.terms)
            self.query_one("#detail-body", Static).update(Text("No devices match." + (f"\n\n{hint}" if hint else "")))

    @on(DataTable.HeaderSelected, "#devices-table")
    def header_clicked(self, event: DataTable.HeaderSelected) -> None:
        sort_sql = next(s for h, _, s in DEVICE_COLS if h == str(event.column_key.value))
        desc = not self.sort[1] if self.sort[0] == sort_sql else sort_sql not in ("ssid", "mac", "type")
        self.sort = (sort_sql, desc)
        self.load_devices()

    @on(DataTable.RowHighlighted, "#devices-table")
    def device_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key is None or event.row_key.value is None:
            return
        typ, mac = event.row_key.value.split("|", 1)
        self.query_one("#detail-body", Static).update(self.device_detail(typ, mac))

    def device_detail(self, typ: str, mac: str):
        cur = self.con.execute("SELECT * FROM networks WHERE type = ? AND mac = ?", [typ, mac])
        names = [d[0] for d in cur.description]
        row = cur.fetchone()
        if not row:
            return Text("Not found.")
        d = dict(zip(names, row))
        kv = Table(box=None, show_header=False, pad_edge=False)
        kv.add_column(style=HEAD, no_wrap=True)
        kv.add_column()
        fields = [
            ("Name", d.get("ssid") or "(hidden / none)"), ("MAC", d["mac"]), ("Type", d["type"]),
            ("Security", d.get("security")), ("Raw capabilities", d.get("auth_mode")),
            ("Channel", f"{d['channel']} ({d['band']})" if d.get("channel") else None),
            ("Vendor", d.get("vendor")), ("Bluetooth company", d.get("bt_company")),
            ("Device class", d.get("device_class")),
            ("Address", {True: "random", False: "fixed"}.get(d.get("random_addr"))),
            ("WPS", "yes" if d.get("wps") else None),
            ("Signature tags", ", ".join(d["tags"]) if d.get("tags") else None),
            ("Best RSSI", d.get("best_rssi")), ("Sightings", d.get("n_sightings")),
            ("Days seen", d.get("n_days")),
            ("Drives", f"{d['drives']} over {d['spread_km']:g} km" if (d.get("drives") or 0) > 1
             and d.get("spread_km") is not None else None),
            ("New", "first seen on the latest drive" if d.get("is_new") else None),
            ("Same name nearby", "with " + " and ".join(d["twin_with"]) + " security"
             if d.get("twin_with") else None),
            ("Names seen", " | ".join(d["ssid_history"]) if d.get("ssid_history") else None),
            ("Security seen", " / ".join(d["security_history"]) if d.get("security_history") else None),
            ("First seen", d["first_seen"].strftime("%Y-%m-%d %H:%M") if d.get("first_seen") else None),
            ("Last seen", d["last_seen"].strftime("%Y-%m-%d %H:%M") if d.get("last_seen") else None),
            ("Location", f"{d['est_lat']:.6f}, {d['est_lon']:.6f}" if d.get("est_lat") is not None else None),
            ("Heard by", ", ".join(d["nodes"]) if d.get("nodes") else None),
        ]
        for k, v in fields:
            if v not in (None, ""):
                kv.add_row(k, Text(str(v)))
        parts = [kv]
        sess = self.con.execute("""
            SELECT coalesce(session, '(' || coalesce(source, '?') || ')') AS wardrive,
                   count(*) AS sightings, max(rssi) AS best_rssi,
                   strftime(min(seen_at), '%Y-%m-%d %H:%M') AS first
            FROM sightings WHERE type = ? AND mac = ?
            GROUP BY ALL ORDER BY first""", [typ, mac]).fetchall()
        if sess:
            t = Table(title="Sightings by wardrive", title_justify="left", title_style=TITLE,
                      box=None, header_style=HEAD, pad_edge=False)
            for c, j in (("wardrive", "left"), ("sightings", "right"), ("best", "right"), ("first", "left")):
                t.add_column(c, justify=j)
            for s in sess:
                t.add_row(*[Text("" if v is None else str(v)) for v in s])
            parts += [Text(""), t]
        svc = self.con.execute("""
            SELECT d.svc, coalesce(u.name, '') FROM device_svc d
            LEFT JOIN bt_uuid u ON u.uuid16 = d.svc16
            WHERE d.type = ? AND d.mac = ? ORDER BY 1""", [typ, mac]).fetchall()
        if svc:
            parts += [Text(""), Text("Advertised services", style=TITLE)]
            parts += [Text(f"  {s}  {n}") for s, n in svc]
        if d.get("tags"):
            hits = self.con.execute("""
                WITH n AS (SELECT type, mac, ssid, mfgr_id,
                                  upper(regexp_replace(mac, '[^0-9A-Fa-f]', '', 'g')) AS machex
                           FROM networks WHERE type = ? AND mac = ?)
                SELECT DISTINCT g.family, g.source, g.rule, g.value, coalesce(g.descr, '')
                FROM signatures g, n
                WHERE (g.rule IN ('OUI', 'BEACON') AND length(g.value) IN (6, 7, 9)
                       AND g.value = substr(n.machex, 1, length(g.value))
                       AND (g.rule = 'OUI' OR n.type = 'WIFI'))
                   OR (g.rule = 'CID' AND n.mfgr_id = TRY_CAST(g.value AS INTEGER))
                   OR (n.ssid IS NOT NULL AND (
                          (g.rule = 'NAME' AND contains(lower(n.ssid), lower(g.value)))
                       OR (g.rule = 'PFX' AND starts_with(lower(n.ssid), lower(g.value)))
                       OR (g.rule IN ('PAT', 'REGEX') AND regexp_full_match(n.ssid, g.value))
                       OR (g.rule = 'EXACT' AND lower(n.ssid) = lower(g.value))))
                   OR (g.rule IN ('SVC', 'UUID', 'SVCRANGE') AND EXISTS (
                          SELECT 1 FROM device_svc d WHERE d.type = n.type AND d.mac = n.mac AND
                          (d.svc = g.value OR (g.rule = 'SVCRANGE' AND d.svc16 BETWEEN
                               TRY_CAST(split_part(g.value, '-', 1) AS INTEGER) AND
                               TRY_CAST(split_part(g.value, '-', 2) AS INTEGER)))))
                ORDER BY 1, 2""", [typ, mac]).fetchall()
            if hits:
                parts += [Text(""), Text("Why it's tagged", style=TITLE)]
                for fam, src, rule, value, note in hits:
                    line = Text("  ")
                    line.append(fam, style=f"bold {MAC['pink']}")
                    line.append(f" via {src}: {rule} {value}")
                    if note:
                        line.append(f"  ({note})", style=MAC["overlay"])
                    parts.append(line)
        from rich.console import Group
        return Group(*parts)

    # ------------------------------------------------------------------ other tabs
    def load_summary(self) -> None:
        con = self.con
        self.wd.make_nets(con, self.where)
        pct = "round(100.0 * count(*) / sum(count(*)) OVER (), 1) AS pct"
        from rich.console import Group
        parts = [
            rich_table(con, "Devices", """
                SELECT type, count(*) AS devices, sum(n_sightings) AS sightings,
                       count(est_lat) AS located, CAST(min(first_seen) AS DATE) AS first,
                       CAST(max(last_seen) AS DATE) AS last
                FROM nets GROUP BY type ORDER BY devices DESC"""),
            rich_table(con, "Wi-Fi security", f"""
                SELECT security, count(*) AS networks, {pct} FROM nets
                WHERE type = 'WIFI' GROUP BY 1 ORDER BY networks DESC"""),
            rich_table(con, "Wi-Fi bands", f"""
                SELECT coalesce(band, 'unknown') AS band, count(*) AS networks, {pct} FROM nets
                WHERE type = 'WIFI' GROUP BY 1 ORDER BY networks DESC"""),
            rich_table(con, "Top makers", f"""
                SELECT coalesce(vendor, bt_company, '(unknown)') AS maker, count(*) AS devices, {pct}
                FROM nets WHERE NOT coalesce(random_addr, FALSE)
                GROUP BY 1 ORDER BY devices DESC LIMIT 12"""),
            rich_table(con, "Signature tags", """
                SELECT tag, count(*) AS devices FROM (SELECT unnest(tags) AS tag FROM nets)
                GROUP BY 1 ORDER BY devices DESC LIMIT 15"""),
            rich_table(con, "Bluetooth classes", f"""
                SELECT coalesce(device_class, '(not advertised)') AS class, count(*) AS devices, {pct}
                FROM nets WHERE type IN ('BLE', 'BT') GROUP BY 1 ORDER BY devices DESC LIMIT 12"""),
        ]
        spaced = []
        for p in parts:
            spaced += [p, Text("")]
        # Render with Rich first: Textual trims the padding that right-aligns table numbers.
        from rich.console import Console
        buf = io.StringIO()
        Console(file=buf, width=max(80, self.size.width - 4), force_terminal=True,
                color_system="truecolor").print(Group(*spaced))
        self.query_one("#summary-body", Static).update(Text.from_ansi(buf.getvalue()))

    def load_wardrives(self) -> None:
        t = self.query_one("#wardrive-table", DataTable)
        t.clear(columns=True)
        cols = ("id", "label", "started", "ended", "sightings", "devices", "nodes")
        for c in cols:
            t.add_column(c, key=c)
        for r in self.con.execute("""
                SELECT w.id, w.label, strftime(w.start_ts, '%Y-%m-%d %H:%M'),
                       strftime(w.end_ts, '%Y-%m-%d %H:%M'), count(s.mac), count(DISTINCT s.mac),
                       string_agg(DISTINCT s.node, ', ')
                FROM wardrives w LEFT JOIN sightings s ON s.session = w.id
                GROUP BY w.id, w.label, w.start_ts, w.end_ts
                ORDER BY w.start_ts DESC NULLS LAST""").fetchall():
            t.add_row(*[cell(v, "seen" if i in (4, 5) else "") for i, v in enumerate(r)], key=r[0])

    @on(DataTable.RowSelected, "#wardrive-table")
    def wardrive_chosen(self, event: DataTable.RowSelected) -> None:
        sid = event.row_key.value
        terms = [x for x in self.terms if not x.lower().startswith(("session=", "wardrive="))]
        text = " ".join(qword(x) for x in terms + [f"session={sid}"])
        self.query_one("#filter", Input).value = text
        self.apply_filter(text)
        self.query_one("#tabs", TabbedContent).active = "tab-devices"

    def load_ray(self) -> None:
        t = self.query_one("#ray-table", DataTable)
        t.clear(columns=True)
        for c in ("time (UTC)", "level", "analyzer", "message", "located by", "recording"):
            t.add_column(c, key=c)
        for ts, level, analyzer, msg, src, rec in self.con.execute("""
                SELECT strftime(coalesce(real_ts, packet_ts), '%Y-%m-%d %H:%M:%S'), level, analyzer,
                       message, coalesce(loc_source, 'not located'), recording
                FROM ray_alerts WHERE level_n >= 1
                ORDER BY packet_ts DESC NULLS LAST""").fetchall():
            t.add_row(Text(ts or ""), Text(level, style=LEVEL_STYLE.get(level, "")), Text(analyzer or ""),
                      Text(msg or ""), Text(src), Text(rec))

    # ------------------------------------------------------------------ actions
    @on(Input.Submitted, "#filter")
    def filter_submitted(self, event: Input.Submitted) -> None:
        self.apply_filter(event.value)
        self.query_one("#devices-table", DataTable).focus()

    # ------------------------------------------------------------------ vim
    TAB_ORDER = ["tab-devices", "tab-summary", "tab-wardrives", "tab-ray"]

    def g_prefix(self, widget) -> None:
        """First g starts a sequence: gg = top, gt / gT = next / previous tab."""
        import time
        now = time.monotonic()
        if now - self._g_at < 1.0 and self._g_widget is widget:
            self._g_at = 0.0
            widget.go_top()
        else:
            self._g_at, self._g_widget = now, widget

    def on_key(self, event) -> None:
        import time
        if self._g_at and time.monotonic() - self._g_at < 1.0 and event.key in ("t", "T"):
            self._g_at = 0.0
            self.action_tab_step(1 if event.key == "t" else -1)
            event.stop()

    def action_tab_step(self, step: int) -> None:
        cur = self.query_one("#tabs", TabbedContent).active
        i = self.TAB_ORDER.index(cur) if cur in self.TAB_ORDER else 0
        self.action_tab(self.TAB_ORDER[(i + step) % len(self.TAB_ORDER)])

    def action_detail_scroll(self, lines: int) -> None:
        self.query_one("#detail", VimScroll).scroll_relative(y=lines, animate=False)

    def action_leave_filter(self) -> None:
        """Esc in the filter box: like Esc on vim's command line, drop the unapplied edit."""
        if isinstance(self.focused, Input) and self.focused.id == "filter":
            self.focused.value = " ".join(qword(t) for t in self.terms)
            self.action_tab(self.query_one("#tabs", TabbedContent).active)

    def action_command(self) -> None:
        def run(cmd: str | None) -> None:
            if not cmd:
                return
            word, _, rest = cmd.strip().lstrip(":").partition(" ")
            rest = rest.strip()
            if word in ("q", "q!", "quit", "qa", "wq", "x"):
                self.exit()
            elif word in ("map", "m"):
                # :map [group [METERS]] [coverage] [coords] [layers MODE]
                #   group: one bubble per access point / same SSID nearby
                #   coverage: also shade the area each network was heard over
                #   coords: draw every spot heard, with coordinates and OSM/DeFlock links
                parts = rest.split()
                group, coverage, coords, layers = None, False, False, "auto"
                i = 0
                while i < len(parts):
                    w = parts[i].lower()
                    if w in ("group", "g"):
                        group = 300.0
                        if i + 1 < len(parts) and parts[i + 1].replace(".", "", 1).isdigit():
                            group = float(parts[i + 1])
                            i += 1
                    elif w in ("coverage", "cov", "c"):
                        coverage = True
                    elif w in ("coords", "xy"):
                        coords = True
                    elif w in ("layers", "layer", "l") and i + 1 < len(parts) \
                            and parts[i + 1].lower() in self.wd.LAYER_MODES:
                        layers = parts[i + 1].lower()
                        i += 1
                    else:
                        self.notify("Usage: :map [group [METERS]] [coverage] [coords] [layers "
                                    + "|".join(self.wd.LAYER_MODES) + "]", severity="warning", markup=False)
                        return
                    i += 1
                self.action_map(group, coverage, coords, layers)
            elif word in ("e", "export", "w", "write") and rest:
                self.do_export(rest)
            elif word in ("e", "export", "w", "write"):
                self.action_export()
            elif word in ("save", "s") and rest:
                self.do_save(rest)
            elif word in ("build", "b"):
                self.action_build()
            elif word in ("f", "filter"):
                box = self.query_one("#filter", Input)
                box.value = rest
                self.apply_filter(rest)
            elif word in ("query", "qu", "sql"):
                if not rest:
                    self.action_queries()
                elif rest.lower() in ("off", "none", "clear"):
                    self.clear_query()
                else:
                    self.run_query(rest.lstrip("@"))
            elif word in ("help", "h"):
                self.action_help()
            elif word == "fields":
                self.action_fields()
            elif word in ("theme",) and rest:
                try:
                    self.theme = rest
                except Exception as e:  # noqa: BLE001
                    self.notify(f"Unknown theme: {e}", severity="error", markup=False)
            else:
                self.notify(f"Unknown command: {cmd}  (try :q :map :w FILE :save NAME :filter WORDS "
                            ":query NAME :build :help :theme NAME)", severity="warning", markup=False)
        self.push_screen(AskScreen(":", ""), run)

    def action_tab(self, tab: str) -> None:
        self.query_one("#tabs", TabbedContent).active = tab
        target = {"tab-devices": "#devices-table", "tab-wardrives": "#wardrive-table",
                  "tab-ray": "#ray-table"}.get(tab)
        if target:
            self.query_one(target).focus()
        else:
            self.query_one("#summary").focus()

    def action_focus_filter(self) -> None:
        box = self.query_one("#filter", Input)
        box.focus()
        box.cursor_position = len(box.value)

    def action_help(self) -> None:
        _, fields = self.quiet(self.wd.cmd_fields, argparse.Namespace())
        self.push_screen(TextScreen("Help  (j k to scroll, q or Esc to close)",
                                    HELP_KEYS + "\nAll filter words\n" + fields))

    def action_fields(self) -> None:
        _, out = self.quiet(self.wd.cmd_fields, argparse.Namespace())
        self.push_screen(TextScreen("Filter words", out))

    def action_pick(self) -> None:
        items = [(f"@{n}", f"filter  @{n}   {v}") for n, v in self.con.execute(
            "SELECT name, value FROM saved WHERE kind = 'filter' ORDER BY name").fetchall()]
        items += [(f"near={n},300", f"place   near={n},300   ({v})") for n, v in self.con.execute(
            "SELECT name, value FROM saved WHERE kind = 'place' ORDER BY name").fetchall()]
        items += [(f"@{n}", f"query   @{n}   {d}") for n, k, d in self.query_list() if k == "devices"]
        if not items:
            self.notify("Nothing saved yet. Press s to save the current filter.")
            return

        def add(word: str | None) -> None:
            if word:
                box = self.query_one("#filter", Input)
                box.value = (box.value.rstrip() + " " + word).strip()
                box.focus()
        self.push_screen(PickScreen(items), add)

    # ------------------------------------------------------------------ queries
    def query_kind(self, sql: str) -> str:
        """'devices' (has a mac column: narrows the device list), 'table', or 'file' (COPY)."""
        if re.sub(r"^(\s*--[^\n]*\n)*", "", sql).lstrip().upper().startswith("COPY"):
            return "file"
        try:
            cols = {r[0].lower() for r in self.con.execute(f"DESCRIBE {sql.strip().rstrip(';')}").fetchall()}
        except Exception:  # noqa: BLE001 - a broken query still gets listed; running it shows the error
            return "table"
        return "devices" if "mac" in cols else "table"

    def resolved(self, name: str) -> str | None:
        try:
            return self.wd.resolve_query(self.con, "@" + name)
        except SystemExit:
            return None

    def query_words(self) -> list[str]:
        """Filter words that are @queries (not saved filters)."""
        out = []
        for t in self.terms:
            name = t.lstrip("!")
            if name.startswith("@") and self.wd.saved_get(self.con, "filter", name[1:]) is None \
                    and self.wd.query_by_name(self.con, name[1:]) is not None:
                out.append(t)
        return out

    def query_list(self) -> list[tuple[str, str, str]]:
        """(name, kind, description) for every built-in and saved query."""
        names = [(n, d) for n, (d, _) in self.wd.BUILTIN_QUERIES.items()]
        saved = self.wd.saved_queries(self.con)
        mine = {n for n, _ in saved}
        names = [(n, d) for n, d in names if n not in mine] + [(n, self.wd.query_title(v)) for n, v in saved]
        out = []
        for n, d in sorted(names):
            sql = self.resolved(n)
            out.append((n, self.query_kind(sql) if sql else "table", d))
        return out

    def action_queries(self) -> None:
        what = {"devices": "filters devices", "table": "shows a table", "file": "writes a file"}
        items = []
        active = self.query_words()
        if active:
            items.append(("__off__", f"(remove {' '.join(active)} from the filter)"))
        queries = self.query_list()
        w = max((len(n) for n, _, _ in queries), default=10) + 1
        items += [(n, f"{'@' + n:<{w}} {what[k]:<15} {d}") for n, k, d in queries]
        if not items:
            self.notify("No queries yet. Save one with  wd.py save query NAME \"SELECT ...\"")
            return

        def chosen(name: str | None) -> None:
            if name == "__off__":
                self.clear_query()
            elif name:
                self.run_query(name)
        self.push_screen(PickScreen(items, "Queries (j/k to move, Enter runs it, Esc closes). Ones that filter "
                                           "devices go in the filter box as @name, like a saved filter."), chosen)

    # the Queries dropdown beside the filter box
    def load_query_options(self) -> None:
        tag = {"devices": "", "table": "  (table)", "file": "  (writes a file)"}
        try:
            opts = [(Text(f"@{n}{tag[k]}"), n) for n, k, _ in self.query_list()]
            self.query_one("#query-select", Select).set_options(opts)
            self._query_kinds = {n: k for n, k, _ in self.query_list()}
        except Exception as e:  # noqa: BLE001 - a broken saved query shouldn't stop the app
            self.set_status(f"Queries: {e}", error=True)
        self.sync_query_select()

    def current_query(self):
        """The dropdown value that matches the filter words: their first @query, or blank."""
        names = getattr(self, "_query_kinds", {})
        for t in self.query_words():
            if t.startswith("@") and t[1:] in names:
                return t[1:]
        return NO_QUERY

    def sync_query_select(self) -> None:
        sel = self.query_one("#query-select", Select)
        want = self.current_query()
        if sel.value != want:
            sel.value = want

    @on(Select.Changed, "#query-select")
    def query_chosen(self, event: Select.Changed) -> None:
        if event.value == self.current_query():
            return                       # the dropdown just caught up with the filter words
        if event.value == NO_QUERY:
            self.clear_query()
        else:
            self.run_query(str(event.value))
            self.sync_query_select()     # a table or file query leaves the filter as it was

    def clear_query(self) -> None:
        active = self.query_words()
        if active:
            self.notify(f"Removed {' '.join(active)}.")
            self.set_terms([t for t in self.terms if t not in active])

    def run_query(self, name: str) -> None:
        sql = self.resolved(name)
        if sql is None:
            self.notify(f"No saved or built-in query @{name}.", severity="warning", markup=False)
            return
        kind = self.query_kind(sql)
        q = sql.strip().rstrip(";")
        try:
            if kind == "file":
                self.con.execute(q)
                self.notify(f"Ran @{name}; it writes its file in {Path.cwd()}.", markup=False)
                return
            if kind == "devices":
                active = self.query_words()
                self.set_terms([t for t in self.terms if t not in active] + [f"@{name}"])
                self.action_tab("tab-devices")
                return
            cur = self.con.execute(q)
            cols = [d[0] for d in cur.description]
            rows = cur.fetchmany(5001)
        except Exception as e:  # noqa: BLE001 - show the database's message
            self.set_status(f"@{name}: {e}", error=True)
            return
        note = "first 5,000 rows" if len(rows) > 5000 else f"{len(rows):,} rows"
        self.push_screen(ResultScreen(f"@{name}", cols, rows[:5000],
                                      f"{note}; this one counts or summarises, so it can't filter the device list"))

    def action_save(self) -> None:
        if not self.terms:
            self.notify("Type some filter words first.", severity="warning")
            return

        def save(name: str | None) -> None:
            if name:
                self.do_save(name)
        self.push_screen(AskScreen("Save the current filter as (name):"), save)

    def do_save(self, name: str) -> None:
        if not self.terms:
            self.notify("Type some filter words first.", severity="warning")
            return
        value = " ".join(qword(t) for t in self.terms)
        self.con.execute("INSERT OR REPLACE INTO saved VALUES ('filter', ?, ?)", [name, value])
        self.notify(f"Saved as @{name}: {value}", markup=False)

    def map_args(self, group_ssid: float | None = None, coverage: bool = False,
                 coords: bool = False, layers: str = "auto") -> argparse.Namespace:
        return argparse.Namespace(limit=30000, heatmap=False, tiles="osm", attr=None, serve=False,
                                  port=8765, zones=self.zones, no_routes=False, no_ray=False,
                                  ray_level="low", group_ssid=group_ssid, coverage=coverage,
                                  coords=coords, layers=layers, terms=list(self.terms),
                                  categories=self.wd.categories_from_terms(self.con, self.terms))

    def action_map_coverage(self) -> None:
        """M: the map with each network's coverage area (same as :map coverage)."""
        self.action_map(coverage=True)

    def action_map(self, group_ssid: float | None = None, coverage: bool = False,
                   coords: bool = False, layers: str = "auto") -> None:
        if not self.wd.networks_current(self.con):
            self.notify("The networks table is still being updated; try again in a moment.")
            return
        self.set_status("Drawing the map...")
        self.make_map(self.where, self.map_args(group_ssid, coverage, coords, layers))

    @work(thread=True, exclusive=True, group="map")
    def make_map(self, where: str, args: argparse.Namespace) -> None:
        out = Path("wd-map.html").resolve()
        out.unlink(missing_ok=True)        # so a filter with nothing to map can't show the last map
        con = self.con.cursor()
        try:
            _, msg = self.quiet(self.wd.write_map, con, where, str(out), args)
        finally:
            con.close()
        if not out.exists():
            text = msg.strip() or "Nothing to map."
            self.call_from_thread(self.set_status, text)
            self.call_from_thread(self.notify, text, severity="warning")
            return
        url = self.ensure_server(out.parent) + out.name
        self.call_from_thread(self.set_status, f"{msg.strip()}  -  {url}")
        webbrowser.open(url)

    def ensure_server(self, folder: Path) -> str:
        """One local web server for the session, so OSM tiles load (they refuse file:// pages)."""
        if self.httpd is None:
            handler = functools.partial(self.wd.map_only_handler(), directory=str(folder))
            for port in range(8765, 8800):
                try:
                    self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
                    break
                except OSError:
                    continue
            threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.httpd.server_address[1]}/"

    def copy_text(self, text: str) -> str:
        """Copy to the clipboard: wl-copy/xclip/xsel, pbcopy or clip.exe when there, else the
        terminal (OSC 52)."""
        for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"],
                    ["pbcopy"], ["clip.exe"]):                     # Linux, then macOS, then Windows
            if shutil.which(cmd[0]):
                try:
                    subprocess.run(cmd, input=text.encode(), check=True, timeout=5,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    return cmd[0]
                except (OSError, subprocess.SubprocessError):
                    continue
        self.copy_to_clipboard(text)   # needs a terminal that supports OSC 52
        return "terminal"

    def action_yank(self) -> None:
        t = self.query_one("#devices-table", DataTable)
        if not t.row_count:
            return
        try:
            key = t.coordinate_to_cell_key(t.cursor_coordinate).row_key.value
        except Exception:  # noqa: BLE001
            return
        if not key or "|" not in key:
            return
        mac = key.split("|", 1)[1]
        how = self.copy_text(mac)
        self.notify(f"Copied {mac}" + (" (via terminal; paste may not work everywhere)" if how == "terminal" else ""),
                    markup=False)

    def action_yank_all(self) -> None:
        macs = [m for (m,) in self.con.execute(
            f"SELECT DISTINCT mac FROM networks WHERE {self.where} ORDER BY mac").fetchall()]
        if not macs:
            return
        how = self.copy_text("\n".join(macs) + "\n")
        self.notify(f"Copied {len(macs):,} MACs (one per line)"
                    + (" via terminal" if how == "terminal" else ""), markup=False)

    def action_export(self) -> None:
        def export(name: str | None) -> None:
            if name:
                self.do_export(name)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.push_screen(AskScreen("Export the filtered devices to (.geojson, .csv or .parquet):",
                                   f"wd-export-{stamp}.geojson"), export)

    def do_export(self, name: str) -> None:
        out = Path(name).expanduser()
        try:
            self.wd.export_networks(self.con, self.where, out)   # same output as `wd.py export`
            self.notify(f"Exported to {out.resolve()}", markup=False)
        except Exception as e:  # noqa: BLE001
            self.notify(f"Export failed: {e}", severity="error", markup=False)

    def action_build(self) -> None:
        self.set_status("Rebuilding (aggregating sightings, tags, Rayhunter locations)...")
        self.rebuild()

    @work(thread=True, exclusive=True, group="build")
    def rebuild(self) -> None:
        args = argparse.Namespace(db=self.db, **self.wd.build_settings(self.con))  # keep last build settings
        try:
            self.quiet(self.wd.cmd_build, args)
        except SystemExit as e:
            self.call_from_thread(self.set_status, str(e), True)
            return
        self.call_from_thread(self.refresh_all)
        self.call_from_thread(self.notify, "Rebuilt.")


def run(wd, db: str, theme: str = THEME) -> None:
    app = WdApp(wd, db)
    app.start_theme = theme
    app.run()
