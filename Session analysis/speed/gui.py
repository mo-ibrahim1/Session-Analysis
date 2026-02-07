from __future__ import annotations

import argparse
import csv
import json
import queue
import re
import sys
import os
import subprocess
import importlib
import tempfile
import threading
import traceback
from dataclasses import dataclass
from statistics import median
from typing import TYPE_CHECKING, Any, Callable, TypeVar

if TYPE_CHECKING:  # pragma: no cover
    import tkinter
    from tkinter.ttk import Frame as TtkFrame
    from tkinter.ttk import Treeview as TtkTreeview
else:  # pragma: no cover
    TtkFrame = object  # type: ignore[assignment]
    TtkTreeview = object  # type: ignore[assignment]

try:
    import tkinter as tk
    import tkinter.font as tkfont
    from tkinter import filedialog, messagebox, ttk
except Exception as exc:  # pragma: no cover
    tk = None  # type: ignore[assignment]
    tkfont = None  # type: ignore[assignment]
    ttk = None  # type: ignore[assignment]
    filedialog = None  # type: ignore[assignment]
    messagebox = None  # type: ignore[assignment]
    _tk_import_error = exc

if __package__ in (None, ""):
    # Allow `python path\to\speed\gui.py` to run in addition to `python -m speed`.
    _pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _pkg_root not in sys.path:
        sys.path.insert(0, _pkg_root)

    from speed.export import (
        export_http_csv,
        export_http_json,
        export_http_perf_csv,
        export_http_perf_json,
        export_http_security_csv,
        export_http_security_json,
        export_sessions_csv,
        export_sessions_json,
    )
    from speed.http import (
        HttpMessage,
        HttpPerfSummary,
        HttpTransaction,
        http_messages_for_sessions,
        http_perf_summary_for_sessions,
        parse_http_streams,
    )
    from speed.model import TCPSession
    from speed.graphdata import (
        Histogram,
        histogram,
        percentile,
        rtt_series_ms,
        rolling_median,
        throughput_buckets,
        session_metric_value,
        top_sessions,
    )
    from speed.tcp import (
        TCP_ACK,
        TCP_CWR,
        TCP_ECE,
        TCP_FIN,
        TCP_PSH,
        TCP_RST,
        TCP_SYN,
        TCP_URG,
        compute_rtt_metrics,
        compute_quality_metrics,
        make_tcp_sessions,
        reassembly_stats,
    )
    from speed.security import HttpSensitiveFinding, analyze_http_security
else:
    from .export import (
        export_http_csv,
        export_http_json,
        export_http_perf_csv,
        export_http_perf_json,
        export_http_security_csv,
        export_http_security_json,
        export_sessions_csv,
        export_sessions_json,
    )
    from .http import (
        HttpMessage,
        HttpPerfSummary,
        HttpTransaction,
        http_messages_for_sessions,
        http_perf_summary_for_sessions,
        parse_http_streams,
    )
    from .model import TCPSession
    from .graphdata import (
        Histogram,
        histogram,
        percentile,
        rtt_series_ms,
        rolling_median,
        throughput_buckets,
        session_metric_value,
        top_sessions,
    )
    from .tcp import (
        TCP_ACK,
        TCP_CWR,
        TCP_ECE,
        TCP_FIN,
        TCP_PSH,
        TCP_RST,
        TCP_SYN,
        TCP_URG,
        compute_rtt_metrics,
        compute_quality_metrics,
        make_tcp_sessions,
        reassembly_stats,
    )
    from .security import HttpSensitiveFinding, analyze_http_security

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REQUIREMENTS_TXT = os.path.join(PROJECT_ROOT, "requirements.txt")
GUI_STATE_VERSION = 1
MAX_RECENT_PCAPS = 12


def _user_config_dir() -> str:
    base = os.environ.get("APPDATA") or os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    path = os.path.join(base, "speed")
    try:
        os.makedirs(path, exist_ok=True)
    except Exception:
        pass
    return path


DEFAULT_GUI_STATE_PATH = os.path.join(_user_config_dir(), "gui_state.json")


def _read_json_file(path: str) -> dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            obj = json.load(f)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _write_json_file_atomic(path: str, data: dict[str, Any]) -> None:
    parent = os.path.dirname(path) or "."
    try:
        os.makedirs(parent, exist_ok=True)
    except Exception:
        pass
    try:
        fd, tmp = tempfile.mkstemp(prefix=".tmp-speed-", suffix=".json", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                json.dump(data, f, indent=2, sort_keys=True)
            os.replace(tmp, path)
        finally:
            try:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            except Exception:
                pass
    except Exception:
        # Best-effort persistence.
        return


@dataclass
class AppState:
    pcap_path: str | None = None
    sessions: list[TCPSession] | None = None
    active_sessions: list[TCPSession] | None = None
    http_cache_all: list[HttpMessage] | None = None
    security_cache_all: list[HttpSensitiveFinding] | None = None


def main(argv: list[str] | None = None) -> int:
    if tk is None:  # pragma: no cover
        raise RuntimeError(f"Tkinter unavailable: {_tk_import_error}")

    ap = argparse.ArgumentParser(prog="speed", description="TCP & HTTP analysis from PCAP (GUI)")
    ap.add_argument("pcap", nargs="?", help="PCAP/PCAPNG file path to open at startup")
    ns = ap.parse_args(argv)

    app = SpeedApp()
    if ns.pcap:
        app.after(0, lambda: app.load_capture(ns.pcap))
    app.mainloop()
    return 0


class SpeedApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self._apply_style()
        self.title("TCP & HTTP Analysis Suite")
        self.geometry("1200x760")
        self.minsize(1080, 700)

        self._persist_path = DEFAULT_GUI_STATE_PATH
        self._persist_save_job: str | None = None
        persisted = _read_json_file(self._persist_path)
        self._recent_pcaps: list[str] = [
            str(p) for p in (persisted.get("recent_pcaps") or []) if isinstance(p, str)
        ]
        self._startup_workspace: dict[str, Any] = (
            persisted.get("workspace") if isinstance(persisted.get("workspace"), dict) else {}
        )
        self._pending_apply_filters = False

        self.state = AppState()
        self._bg_queue: queue.Queue[tuple[str, object]] = queue.Queue()
        self._busy = False
        self.var_header = tk.StringVar(value="No capture loaded.")
        self.var_status = tk.StringVar(value="Ready.")
        self.var_dark_mode = tk.BooleanVar(value=False)

        self._sort_state: dict[str, tuple[str, bool]] = {}
        self._heading_base: dict[str, dict[str, str]] = {}
        self._tree_ctx_menu = tk.Menu(self, tearoff=False)
        self._tree_ctx_target: tuple[object, str, str] | None = None

        self._build_menu()
        self._build_header()
        self._build_tabs()
        self._build_footer()
        self._bind_shortcuts()
        self._apply_widget_palette()
        self._apply_workspace(self._startup_workspace, load_capture=True)
        self._startup_workspace = {}
        self._poll_queue()

        self.protocol("WM_DELETE_WINDOW", self._on_exit)

    # ---------------- UI construction ----------------

    def _apply_style(self) -> None:
        if ttk is None:  # pragma: no cover
            return

        self._style = ttk.Style(self)
        names = set(self._style.theme_names())
        for preferred in ("vista", "xpnative", "clam", "default"):
            if preferred in names:
                self._style.theme_use(preferred)
                break

        # Font
        if tkfont is not None:  # pragma: no cover
            try:
                default_font = tkfont.nametofont("TkDefaultFont")
                # Keep it safe across platforms; Windows usually has Segoe UI.
                family = "Segoe UI" if "Segoe UI" in set(tkfont.families()) else default_font.cget("family")
                default_font.configure(family=family, size=10)
                tkfont.nametofont("TkTextFont").configure(family=family, size=10)
                tkfont.nametofont("TkFixedFont").configure(size=10)
            except Exception:
                pass

        self._apply_palette(dark=False)

    def _apply_palette(self, *, dark: bool) -> None:
        """
        Apply ttk styling palette. Widgets that don't use ttk styles are handled by _apply_widget_palette().
        """
        if ttk is None:  # pragma: no cover
            return

        if dark:
            bg = "#0B1220"
            panel = "#111827"
            text = "#E5E7EB"
            muted = "#9CA3AF"
            border = "#334155"
            select_bg = "#1D4ED8"
            select_fg = "#F9FAFB"
            accent = "#3B82F6"
        else:
            bg = "#F6F7FB"
            panel = "#FFFFFF"
            text = "#111827"
            muted = "#6B7280"
            border = "#D1D5DB"
            select_bg = "#DBEAFE"
            select_fg = "#111827"
            accent = "#2563EB"

        self._palette = {
            "bg": bg,
            "panel": panel,
            "text": text,
            "muted": muted,
            "border": border,
            "select_bg": select_bg,
            "select_fg": select_fg,
            "accent": accent,
            "stripe_even": panel,
            "stripe_odd": "#0F172A" if dark else "#F9FAFB",
        }

        try:
            self.configure(background=bg)
        except Exception:
            pass

        style = self._style
        style.configure(".", background=bg)
        style.configure("TFrame", background=bg)
        style.configure("TLabelframe", background=bg, bordercolor=border)
        style.configure(
            "TLabelframe.Label",
            background=bg,
            foreground=text,
            font=("TkDefaultFont", 10, "bold"),
        )
        style.configure("TLabel", background=bg, foreground=text)
        style.configure("Muted.TLabel", background=bg, foreground=muted)
        style.configure(
            "Header.TLabel",
            background=bg,
            foreground=text,
            font=("TkDefaultFont", 11, "bold"),
        )
        style.configure("TButton", padding=(10, 6))
        style.configure("TCheckbutton", background=bg)

        style.configure(
            "Treeview",
            background=panel,
            foreground=text,
            fieldbackground=panel,
            bordercolor=border,
            rowheight=24,
        )
        style.configure("Treeview.Heading", font=("TkDefaultFont", 10, "bold"))
        style.map(
            "Treeview",
            background=[("selected", select_bg)],
            foreground=[("selected", select_fg)],
        )

        style.configure("TNotebook", background=bg, bordercolor=border)
        style.configure("TNotebook.Tab", padding=(12, 7))

        style.configure("TProgressbar", troughcolor=bg, bordercolor=border, background=accent, lightcolor=accent)

    def _build_menu(self) -> None:
        menubar = tk.Menu(self)

        file_menu = tk.Menu(menubar, tearoff=False)
        file_menu.add_command(label="Open PCAP...", command=self.open_pcap_dialog)
        self._recent_menu = tk.Menu(file_menu, tearoff=False)
        file_menu.add_cascade(label="Open Recent", menu=self._recent_menu)
        self._rebuild_recent_menu()
        file_menu.add_separator()
        file_menu.add_command(label="Load Workspace...", command=self.load_workspace_dialog)
        file_menu.add_command(label="Save Workspace...", command=self.save_workspace_dialog)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self._on_exit)
        menubar.add_cascade(label="File", menu=file_menu)

        view_menu = tk.Menu(menubar, tearoff=False)
        view_menu.add_checkbutton(
            label="Dark mode", variable=self.var_dark_mode, command=self._toggle_dark_mode
        )
        menubar.add_cascade(label="View", menu=view_menu)

        tools_menu = tk.Menu(menubar, tearoff=False)
        tools_menu.add_command(label="Install requirements...", command=self.install_requirements_prompt)
        menubar.add_cascade(label="Tools", menu=tools_menu)

        help_menu = tk.Menu(menubar, tearoff=False)
        help_menu.add_command(label="About", command=self._about)
        menubar.add_cascade(label="Help", menu=help_menu)

        self.config(menu=menubar)

    def _toggle_dark_mode(self) -> None:
        self._apply_palette(dark=bool(self.var_dark_mode.get()))
        self._apply_widget_palette()
        self._refresh_views()
        self.var_status.set("Theme updated.")
        self._mark_persist_dirty()

    def _apply_widget_palette(self) -> None:
        p = getattr(self, "_palette", None)
        if not p:
            return
        panel = p["panel"]
        text = p["text"]
        select_bg = p["select_bg"]
        select_fg = p["select_fg"]
        stripe_even = p["stripe_even"]
        stripe_odd = p["stripe_odd"]

        # Treeview stripes
        for name in ("sessions_tree", "packets_tree", "http_tree", "search_tree", "perf_tree", "sec_tree"):
            tree = getattr(self, name, None)
            if tree is None:
                continue
            try:
                tree.tag_configure("even", background=stripe_even)
                tree.tag_configure("odd", background=stripe_odd)
            except Exception:
                pass

        # Text widgets
        for name in ("details", "http_details", "perf_details", "sec_details"):
            w = getattr(self, name, None)
            if w is None:
                continue
            try:
                w.configure(
                    background=panel,
                    foreground=text,
                    insertbackground=text,
                    selectbackground=select_bg,
                    selectforeground=select_fg,
                )
            except Exception:
                pass

        # Canvases (graphs)
        for name in ("rtt_ts_canvas", "rtt_hist_canvas", "tp_canvas", "top_canvas", "scatter_canvas"):
            c = getattr(self, name, None)
            if c is None:
                continue
            try:
                # Keep charts readable even in dark mode.
                c.configure(background="#FFFFFF")
            except Exception:
                pass

    # ---------------- Persistence / workspace ----------------

    def _on_exit(self) -> None:
        self._persist_flush()
        self.destroy()

    def _mark_persist_dirty(self) -> None:
        if self._persist_save_job is not None:
            return
        try:
            self._persist_save_job = str(self.after(600, self._persist_flush))
        except Exception:
            self._persist_save_job = None

    def _persist_flush(self) -> None:
        if self._persist_save_job is not None:
            try:
                self.after_cancel(self._persist_save_job)
            except Exception:
                pass
            self._persist_save_job = None
        payload = {
            "version": GUI_STATE_VERSION,
            "recent_pcaps": list(self._recent_pcaps)[:MAX_RECENT_PCAPS],
            "workspace": self._snapshot_workspace(),
        }
        _write_json_file_atomic(self._persist_path, payload)

    def _snapshot_workspace(self) -> dict[str, Any]:
        ui: dict[str, Any] = {}
        try:
            ui["geometry"] = str(self.winfo_geometry())
        except Exception:
            pass
        try:
            ui["dark_mode"] = bool(self.var_dark_mode.get())
        except Exception:
            pass

        try:
            tab_id = self.nb.select()
            ui["selected_tab"] = str(self.nb.tab(tab_id, "text"))
        except Exception:
            pass

        filters: dict[str, Any] = {}
        for k, attr in (
            ("ip", "var_ip"),
            ("port", "var_port"),
            ("min_bytes", "var_min_bytes"),
            ("min_score", "var_min_score"),
        ):
            v = getattr(self, attr, None)
            if v is not None:
                try:
                    filters[k] = str(v.get())
                except Exception:
                    pass
        v = getattr(self, "var_http_only", None)
        if v is not None:
            try:
                filters["http_only"] = bool(v.get())
            except Exception:
                pass
        if filters:
            ui["filters"] = filters

        graphs: dict[str, Any] = {}
        for k, attr in (
            ("rtt_smooth", "var_rtt_smooth"),
            ("rtt_bins", "var_rtt_bins"),
            ("tp_bucket", "var_tp_bucket"),
            ("top_metric", "var_top_metric"),
            ("top_n", "var_top_n"),
            ("scatter_y", "var_sc_y"),
        ):
            v = getattr(self, attr, None)
            if v is not None:
                try:
                    graphs[k] = str(v.get())
                except Exception:
                    pass
        for k, attr in (("rtt_points", "var_rtt_points"), ("tp_rate", "var_tp_rate")):
            v = getattr(self, attr, None)
            if v is not None:
                try:
                    graphs[k] = bool(v.get())
                except Exception:
                    pass
        if graphs:
            ui["graphs"] = graphs

        search: dict[str, Any] = {}
        v = getattr(self, "var_regex", None)
        if v is not None:
            try:
                search["regex"] = str(v.get())
            except Exception:
                pass
        if search:
            ui["search"] = search

        out: dict[str, Any] = {"version": GUI_STATE_VERSION, "ui": ui, "recent_pcaps": list(self._recent_pcaps)[:MAX_RECENT_PCAPS]}
        if self.state.pcap_path:
            out["pcap_path"] = str(self.state.pcap_path)
        return out

    def save_workspace_dialog(self) -> None:
        if filedialog is None:
            return
        path = filedialog.asksaveasfilename(
            title="Save workspace",
            defaultextension=".json",
            filetypes=[("Workspace JSON", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return
        _write_json_file_atomic(path, self._snapshot_workspace())
        self.var_status.set(f"Wrote {path}")

    def load_workspace_dialog(self) -> None:
        if filedialog is None:
            return
        path = filedialog.askopenfilename(
            title="Load workspace",
            filetypes=[("Workspace JSON", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return
        ws = _read_json_file(path)
        self._apply_workspace(ws, load_capture=True)
        self._mark_persist_dirty()

    def _apply_workspace(self, ws: dict[str, Any], *, load_capture: bool) -> None:
        if not ws:
            return
        # Recent PCAPs
        recent = ws.get("recent_pcaps")
        if isinstance(recent, list):
            self._recent_pcaps = [str(p) for p in recent if isinstance(p, str)]
            self._dedupe_recent()
            self._rebuild_recent_menu()

        ui = ws.get("ui") if isinstance(ws.get("ui"), dict) else {}
        if isinstance(ui, dict):
            geom = ui.get("geometry")
            if isinstance(geom, str) and geom.strip():
                try:
                    self.geometry(geom)
                except Exception:
                    pass

            dark = ui.get("dark_mode")
            if isinstance(dark, bool):
                try:
                    self.var_dark_mode.set(dark)
                    self._apply_palette(dark=dark)
                    self._apply_widget_palette()
                except Exception:
                    pass

            filters = ui.get("filters") if isinstance(ui.get("filters"), dict) else {}
            if isinstance(filters, dict):
                for k, attr in (
                    ("ip", "var_ip"),
                    ("port", "var_port"),
                    ("min_bytes", "var_min_bytes"),
                    ("min_score", "var_min_score"),
                ):
                    if k in filters and isinstance(filters[k], (str, int, float)):
                        v = getattr(self, attr, None)
                        if v is not None:
                            try:
                                v.set(str(filters[k]))
                            except Exception:
                                pass
                if "http_only" in filters:
                    v = getattr(self, "var_http_only", None)
                    if v is not None:
                        try:
                            v.set(bool(filters["http_only"]))
                        except Exception:
                            pass

            graphs = ui.get("graphs") if isinstance(ui.get("graphs"), dict) else {}
            if isinstance(graphs, dict):
                for k, attr in (
                    ("rtt_smooth", "var_rtt_smooth"),
                    ("rtt_bins", "var_rtt_bins"),
                    ("tp_bucket", "var_tp_bucket"),
                    ("top_metric", "var_top_metric"),
                    ("top_n", "var_top_n"),
                    ("scatter_y", "var_sc_y"),
                ):
                    if k in graphs and isinstance(graphs[k], (str, int, float)):
                        v = getattr(self, attr, None)
                        if v is not None:
                            try:
                                v.set(str(graphs[k]))
                            except Exception:
                                pass
                for k, attr in (("rtt_points", "var_rtt_points"), ("tp_rate", "var_tp_rate")):
                    if k in graphs:
                        v = getattr(self, attr, None)
                        if v is not None:
                            try:
                                v.set(bool(graphs[k]))
                            except Exception:
                                pass

            search = ui.get("search") if isinstance(ui.get("search"), dict) else {}
            if isinstance(search, dict) and "regex" in search:
                v = getattr(self, "var_regex", None)
                if v is not None and isinstance(search["regex"], (str, int, float)):
                    try:
                        v.set(str(search["regex"]))
                    except Exception:
                        pass

            tab = ui.get("selected_tab")
            if isinstance(tab, str) and tab.strip():
                try:
                    for tid in self.nb.tabs():
                        if str(self.nb.tab(tid, "text")) == tab:
                            self.nb.select(tid)
                            break
                except Exception:
                    pass

        pcap_path = ws.get("pcap_path")
        if load_capture and isinstance(pcap_path, str) and pcap_path.strip():
            self._pending_apply_filters = True
            self.load_capture(pcap_path)

    def _dedupe_recent(self) -> None:
        seen: set[str] = set()
        out: list[str] = []
        for p in self._recent_pcaps:
            ap = os.path.abspath(p)
            if ap in seen:
                continue
            seen.add(ap)
            out.append(ap)
        self._recent_pcaps = out[:MAX_RECENT_PCAPS]

    def _add_recent_pcap(self, path: str) -> None:
        ap = os.path.abspath(path)
        self._recent_pcaps = [p for p in self._recent_pcaps if os.path.abspath(p) != ap]
        self._recent_pcaps.insert(0, ap)
        self._recent_pcaps = self._recent_pcaps[:MAX_RECENT_PCAPS]
        self._rebuild_recent_menu()
        self._mark_persist_dirty()

    def _clear_recent_pcaps(self) -> None:
        self._recent_pcaps = []
        self._rebuild_recent_menu()
        self._mark_persist_dirty()

    def _rebuild_recent_menu(self) -> None:
        m = getattr(self, "_recent_menu", None)
        if m is None:
            return
        m.delete(0, tk.END)
        paths = [p for p in self._recent_pcaps if isinstance(p, str) and p.strip()]
        if not paths:
            m.add_command(label="(empty)", state="disabled")
        else:
            for p in paths[:MAX_RECENT_PCAPS]:
                label = p
                try:
                    base = os.path.basename(p)
                    label = f"{base}  —  {p}"
                except Exception:
                    pass
                if len(label) > 140:
                    label = label[:137] + "..."
                exists = False
                try:
                    exists = os.path.exists(p)
                except Exception:
                    exists = False
                if exists:
                    m.add_command(label=label, command=lambda pp=p: self.load_capture(pp))
                else:
                    m.add_command(label=f"{label}  (missing)", state="disabled")
        m.add_separator()
        m.add_command(label="Clear Recent", command=self._clear_recent_pcaps)

    def _bind_shortcuts(self) -> None:
        # Global shortcuts
        self.bind_all("<Control-o>", lambda _e: (self.open_pcap_dialog(), "break")[1])
        self.bind_all("<Control-f>", self._shortcut_find)
        self.bind_all("<F5>", lambda _e: (self._refresh_views(), "break")[1])
        self.bind_all("<Control-Shift-s>", lambda _e: (self.save_workspace_dialog(), "break")[1])
        self.bind_all("<Control-Shift-S>", lambda _e: (self.save_workspace_dialog(), "break")[1])
        self.bind_all("<Control-Shift-l>", lambda _e: (self.load_workspace_dialog(), "break")[1])
        self.bind_all("<Control-Shift-L>", lambda _e: (self.load_workspace_dialog(), "break")[1])

    def _shortcut_find(self, _evt: object) -> str:
        try:
            self.nb.select(self.tab_search_export)
        except Exception:
            pass
        try:
            self.ent_regex.focus_set()
            self.ent_regex.selection_range(0, tk.END)
        except Exception:
            pass
        return "break"

    def _refresh_views(self) -> None:
        # Light refresh: redraw current tables/graphs from existing state.
        try:
            self._fill_sessions_tree()
        except Exception:
            pass
        try:
            self._http_current = self._http_current or []
            self._fill_http_tree(self.http_tree, self._http_current)
        except Exception:
            pass
        try:
            self._fill_http_perf_tree()
        except Exception:
            pass
        try:
            self._fill_security_tree()
        except Exception:
            pass

    def _build_header(self) -> None:
        frm = ttk.Frame(self, padding=8)
        frm.pack(side=tk.TOP, fill=tk.X)

        self.lbl_path = ttk.Label(frm, textvariable=self.var_header, style="Header.TLabel")
        self.lbl_path.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.progress = ttk.Progressbar(frm, mode="indeterminate", length=220)
        self.progress.pack(side=tk.RIGHT)

    def _build_footer(self) -> None:
        frm = ttk.Frame(self, padding=(8, 4))
        frm.pack(side=tk.BOTTOM, fill=tk.X)
        ttk.Label(frm, textvariable=self.var_status, style="Muted.TLabel").pack(side=tk.LEFT)

    def _build_tabs(self) -> None:
        self.nb = ttk.Notebook(self)
        self.nb.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        self.tab_sessions = ttk.Frame(self.nb, padding=8)
        self.tab_http = ttk.Frame(self.nb, padding=8)
        self.tab_http_perf = ttk.Frame(self.nb, padding=8)
        self.tab_security = ttk.Frame(self.nb, padding=8)
        self.tab_graphs = ttk.Frame(self.nb, padding=8)
        self.tab_search_export = ttk.Frame(self.nb, padding=8)

        self.nb.add(self.tab_sessions, text="Sessions")
        self.nb.add(self.tab_http, text="HTTP")
        self.nb.add(self.tab_http_perf, text="HTTP Perf")
        self.nb.add(self.tab_security, text="Security")
        self.nb.add(self.tab_graphs, text="Graphs")
        self.nb.add(self.tab_search_export, text="Search / Export")

        self._build_sessions_tab(self.tab_sessions)
        self._build_http_tab(self.tab_http)
        self._build_http_perf_tab(self.tab_http_perf)
        self._build_security_tab(self.tab_security)
        self._build_graphs_tab(self.tab_graphs)
        self._build_search_export_tab(self.tab_search_export)

    def _build_sessions_tab(self, parent: TtkFrame) -> None:
        top = ttk.Frame(parent)
        top.pack(side=tk.TOP, fill=tk.X)

        ttk.Button(top, text="Open PCAP...", command=self.open_pcap_dialog).pack(side=tk.LEFT)
        ttk.Button(top, text="Reset Filters", command=self.reset_filters).pack(
            side=tk.LEFT, padx=(6, 0)
        )
        ttk.Button(top, text="Apply Filters", command=self.apply_filters).pack(
            side=tk.LEFT, padx=(6, 0)
        )

        self.var_ip = tk.StringVar()
        self.var_port = tk.StringVar()
        self.var_min_bytes = tk.StringVar()
        self.var_min_score = tk.StringVar()
        self.var_http_only = tk.BooleanVar(value=False)

        filt = ttk.Frame(parent)
        filt.pack(side=tk.TOP, fill=tk.X, pady=(8, 6))
        ttk.Label(filt, text="IP contains:").pack(side=tk.LEFT)
        ent_ip = ttk.Entry(filt, textvariable=self.var_ip, width=18)
        ent_ip.pack(side=tk.LEFT, padx=(4, 10))
        ttk.Label(filt, text="Port:").pack(side=tk.LEFT)
        ent_port = ttk.Entry(filt, textvariable=self.var_port, width=8)
        ent_port.pack(side=tk.LEFT, padx=(4, 10))
        ttk.Label(filt, text="Min bytes:").pack(side=tk.LEFT)
        ent_min_bytes = ttk.Entry(filt, textvariable=self.var_min_bytes, width=10)
        ent_min_bytes.pack(side=tk.LEFT, padx=(4, 10))
        ttk.Label(filt, text="Min score:").pack(side=tk.LEFT)
        ent_min_score = ttk.Entry(filt, textvariable=self.var_min_score, width=8)
        ent_min_score.pack(side=tk.LEFT, padx=(4, 10))
        ttk.Checkbutton(filt, text="HTTP only", variable=self.var_http_only).pack(side=tk.LEFT)
        for ent in (ent_ip, ent_port, ent_min_bytes, ent_min_score):
            ent.bind("<Return>", lambda _e: (self.apply_filters(), "break")[1])

        mid = ttk.PanedWindow(parent, orient=tk.VERTICAL)
        mid.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        # Sessions table
        sessions_frame = ttk.Labelframe(mid, text="TCP Sessions")
        mid.add(sessions_frame, weight=3)
        self.sessions_tree = ttk.Treeview(
            sessions_frame,
            columns=(
                "id",
                "flow",
                "pkts",
                "bytes",
                "dur",
                "retr",
                "miss",
                "score",
                "hs",
                "med",
                "http",
            ),
            show="headings",
            height=12,
        )
        for col, txt, w in (
            ("id", "ID", 50),
            ("flow", "Flow", 420),
            ("pkts", "Pkts", 70),
            ("bytes", "Bytes", 90),
            ("dur", "Dur(s)", 80),
            ("retr", "RetrB", 90),
            ("miss", "MissB", 90),
            ("score", "Score", 65),
            ("hs", "HS RTT(ms)", 95),
            ("med", "Med RTT(ms)", 95),
            ("http", "HTTP?", 60),
        ):
            self.sessions_tree.heading(col, text=txt)
            self.sessions_tree.column(col, width=w, anchor=tk.W, stretch=(col in ("flow",)))
        self.sessions_tree.bind("<<TreeviewSelect>>", self._on_session_select)
        self._install_tree_enhancements("sessions", self.sessions_tree)
        self.sessions_tree.tag_configure("even", background="#FFFFFF")
        self.sessions_tree.tag_configure("odd", background="#F9FAFB")

        vsb = ttk.Scrollbar(sessions_frame, orient="vertical", command=self.sessions_tree.yview)
        self.sessions_tree.configure(yscrollcommand=vsb.set)
        self.sessions_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)

        # Details/packets area
        lower = ttk.PanedWindow(mid, orient=tk.HORIZONTAL)
        mid.add(lower, weight=2)

        details_frame = ttk.Labelframe(lower, text="Session Details")
        lower.add(details_frame, weight=2)
        self.details = tk.Text(details_frame, height=10, wrap="word")
        self.details.configure(
            state="disabled",
            background="#FFFFFF",
            foreground="#111827",
            insertbackground="#111827",
            relief="flat",
            borderwidth=1,
        )
        self.details.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        pkt_frame = ttk.Labelframe(lower, text="Packet Viewer (first 500)")
        lower.add(pkt_frame, weight=3)
        self.packets_tree = ttk.Treeview(
            pkt_frame,
            columns=("ts", "dir", "flags", "seq", "ack", "len"),
            show="headings",
            height=10,
        )
        for col, txt, w in (
            ("ts", "Time(s)", 100),
            ("dir", "Dir", 60),
            ("flags", "Flags", 85),
            ("seq", "SEQ", 110),
            ("ack", "ACK", 110),
            ("len", "Len", 60),
        ):
            self.packets_tree.heading(col, text=txt)
            self.packets_tree.column(col, width=w, anchor=tk.W, stretch=False)
        self._install_tree_enhancements("packets", self.packets_tree)
        self.packets_tree.tag_configure("even", background="#FFFFFF")
        self.packets_tree.tag_configure("odd", background="#F9FAFB")
        pkt_vsb = ttk.Scrollbar(pkt_frame, orient="vertical", command=self.packets_tree.yview)
        self.packets_tree.configure(yscrollcommand=pkt_vsb.set)
        self.packets_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        pkt_vsb.pack(side=tk.RIGHT, fill=tk.Y)

        actions = ttk.Frame(parent)
        actions.pack(side=tk.BOTTOM, fill=tk.X, pady=(8, 0))
        ttk.Button(actions, text="Parse HTTP (selected)", command=self.parse_http_selected).pack(
            side=tk.LEFT
        )
        ttk.Button(actions, text="Analyze Top RTT/Retrans", command=self.show_analysis).pack(
            side=tk.LEFT, padx=(6, 0)
        )

    def _build_http_tab(self, parent: TtkFrame) -> None:
        top = ttk.Frame(parent)
        top.pack(side=tk.TOP, fill=tk.X)
        ttk.Button(top, text="Parse HTTP (active sessions)", command=self.parse_http_all_active).pack(
            side=tk.LEFT
        )
        ttk.Button(top, text="Clear", command=self.clear_http_view).pack(side=tk.LEFT, padx=(6, 0))

        mid = ttk.PanedWindow(parent, orient=tk.HORIZONTAL)
        mid.pack(side=tk.TOP, fill=tk.BOTH, expand=True, pady=(8, 0))

        list_frame = ttk.Labelframe(mid, text="HTTP Messages")
        mid.add(list_frame, weight=2)

        self.http_tree = ttk.Treeview(
            list_frame,
            columns=("i", "session", "dir", "kind", "start", "body"),
            show="headings",
            height=16,
        )
        for col, txt, w in (
            ("i", "#", 45),
            ("session", "Session", 320),
            ("dir", "Dir", 60),
            ("kind", "Kind", 80),
            ("start", "Start-Line", 420),
            ("body", "Body", 70),
        ):
            self.http_tree.heading(col, text=txt)
            self.http_tree.column(col, width=w, anchor=tk.W, stretch=(col in ("start", "session")))
        self.http_tree.bind("<<TreeviewSelect>>", self._on_http_select)
        self.http_tree.bind("<Double-1>", lambda _e: (self._goto_selected_tree_session(self.http_tree), "break")[1])
        self._install_tree_enhancements("http", self.http_tree)
        self.http_tree.tag_configure("even", background="#FFFFFF")
        self.http_tree.tag_configure("odd", background="#F9FAFB")

        h_vsb = ttk.Scrollbar(list_frame, orient="vertical", command=self.http_tree.yview)
        self.http_tree.configure(yscrollcommand=h_vsb.set)
        self.http_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        h_vsb.pack(side=tk.RIGHT, fill=tk.Y)

        detail_frame = ttk.Labelframe(mid, text="Message Details")
        mid.add(detail_frame, weight=1)
        self.http_details = tk.Text(detail_frame, wrap="word")
        self.http_details.configure(
            state="disabled",
            background="#FFFFFF",
            foreground="#111827",
            insertbackground="#111827",
            relief="flat",
            borderwidth=1,
        )
        self.http_details.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        self._http_current: list[HttpMessage] = []

    def _build_http_perf_tab(self, parent: TtkFrame) -> None:
        top = ttk.Frame(parent)
        top.pack(side=tk.TOP, fill=tk.X)
        ttk.Button(
            top, text="Compute Perf (active sessions)", command=self.compute_http_perf_active
        ).pack(side=tk.LEFT)
        ttk.Button(top, text="Clear", command=self.clear_http_perf_view).pack(
            side=tk.LEFT, padx=(6, 0)
        )
        ttk.Button(top, text="Export CSV...", command=self.export_http_perf_csv_dialog).pack(
            side=tk.LEFT, padx=(24, 0)
        )
        ttk.Button(top, text="Export JSON...", command=self.export_http_perf_json_dialog).pack(
            side=tk.LEFT, padx=(6, 0)
        )

        mid = ttk.PanedWindow(parent, orient=tk.HORIZONTAL)
        mid.pack(side=tk.TOP, fill=tk.BOTH, expand=True, pady=(8, 0))

        list_frame = ttk.Labelframe(mid, text="HTTP Performance Summary")
        mid.add(list_frame, weight=2)

        self.perf_tree = ttk.Treeview(
            list_frame,
            columns=(
                "host",
                "method",
                "path",
                "count",
                "err",
                "p50_ttfb",
                "p95_ttfb",
                "p50_total",
                "p95_total",
            ),
            show="headings",
            height=16,
        )
        for col, txt, w, stretch in (
            ("host", "Host", 220, True),
            ("method", "Method", 70, False),
            ("path", "Path", 420, True),
            ("count", "Count", 70, False),
            ("err", "Err", 55, False),
            ("p50_ttfb", "P50 TTFB(ms)", 105, False),
            ("p95_ttfb", "P95 TTFB(ms)", 105, False),
            ("p50_total", "P50 Total(ms)", 105, False),
            ("p95_total", "P95 Total(ms)", 105, False),
        ):
            self.perf_tree.heading(col, text=txt)
            self.perf_tree.column(col, width=w, anchor=tk.W, stretch=stretch)
        self.perf_tree.bind("<<TreeviewSelect>>", self._on_http_perf_select)
        self._install_tree_enhancements("perf", self.perf_tree)
        self.perf_tree.tag_configure("even", background="#FFFFFF")
        self.perf_tree.tag_configure("odd", background="#F9FAFB")

        p_vsb = ttk.Scrollbar(list_frame, orient="vertical", command=self.perf_tree.yview)
        self.perf_tree.configure(yscrollcommand=p_vsb.set)
        self.perf_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        p_vsb.pack(side=tk.RIGHT, fill=tk.Y)

        detail_frame = ttk.Labelframe(mid, text="Endpoint Details")
        mid.add(detail_frame, weight=1)
        self.perf_details = tk.Text(detail_frame, wrap="word")
        self.perf_details.configure(
            state="disabled",
            background="#FFFFFF",
            foreground="#111827",
            insertbackground="#111827",
            relief="flat",
            borderwidth=1,
        )
        self.perf_details.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        self._perf_summaries: list[HttpPerfSummary] = []
        self._perf_transactions: list[HttpTransaction] = []

    def _build_security_tab(self, parent: TtkFrame) -> None:
        top = ttk.Frame(parent)
        top.pack(side=tk.TOP, fill=tk.X)
        ttk.Button(top, text="Scan (active sessions)", command=self.scan_security_active).pack(
            side=tk.LEFT
        )
        ttk.Button(top, text="Clear", command=self.clear_security_view).pack(
            side=tk.LEFT, padx=(6, 0)
        )
        ttk.Button(top, text="Export CSV...", command=self.export_security_csv_dialog).pack(
            side=tk.LEFT, padx=(24, 0)
        )
        ttk.Button(top, text="Export JSON...", command=self.export_security_json_dialog).pack(
            side=tk.LEFT, padx=(6, 0)
        )

        mid = ttk.PanedWindow(parent, orient=tk.HORIZONTAL)
        mid.pack(side=tk.TOP, fill=tk.BOTH, expand=True, pady=(8, 0))

        list_frame = ttk.Labelframe(mid, text="Findings")
        mid.add(list_frame, weight=2)

        self.sec_tree = ttk.Treeview(
            list_frame,
            columns=("i", "session", "dir", "kind", "cat", "key", "val"),
            show="headings",
            height=16,
        )
        for col, txt, w, stretch in (
            ("i", "#", 45, False),
            ("session", "Session", 320, True),
            ("dir", "Dir", 60, False),
            ("kind", "Kind", 80, False),
            ("cat", "Category", 120, False),
            ("key", "Key", 140, False),
            ("val", "Value (redacted)", 280, True),
        ):
            self.sec_tree.heading(col, text=txt)
            self.sec_tree.column(col, width=w, anchor=tk.W, stretch=stretch)
        self.sec_tree.bind("<<TreeviewSelect>>", self._on_security_select)
        self.sec_tree.bind("<Double-1>", lambda _e: (self._goto_selected_tree_session(self.sec_tree), "break")[1])
        self._install_tree_enhancements("security", self.sec_tree)
        self.sec_tree.tag_configure("even", background="#FFFFFF")
        self.sec_tree.tag_configure("odd", background="#F9FAFB")

        s_vsb = ttk.Scrollbar(list_frame, orient="vertical", command=self.sec_tree.yview)
        self.sec_tree.configure(yscrollcommand=s_vsb.set)
        self.sec_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        s_vsb.pack(side=tk.RIGHT, fill=tk.Y)

        detail_frame = ttk.Labelframe(mid, text="Details")
        mid.add(detail_frame, weight=1)
        self.sec_details = tk.Text(detail_frame, wrap="word")
        self.sec_details.configure(
            state="disabled",
            background="#FFFFFF",
            foreground="#111827",
            insertbackground="#111827",
            relief="flat",
            borderwidth=1,
        )
        self.sec_details.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        self._security_current: list[HttpSensitiveFinding] = []

    def _build_graphs_tab(self, parent: TtkFrame) -> None:
        top = ttk.Frame(parent)
        top.pack(side=tk.TOP, fill=tk.X)
        ttk.Button(top, text="Clear All", command=self.clear_graphs).pack(side=tk.LEFT)

        self.graph_nb = ttk.Notebook(parent)
        self.graph_nb.pack(side=tk.TOP, fill=tk.BOTH, expand=True, pady=(8, 0))

        # RTT time-series
        tab_rtt = ttk.Frame(self.graph_nb, padding=8)
        self.graph_nb.add(tab_rtt, text="RTT (Time)")
        rtt_top = ttk.Frame(tab_rtt)
        rtt_top.pack(side=tk.TOP, fill=tk.X)
        ttk.Button(rtt_top, text="Plot (selected session)", command=self.plot_selected_rtt).pack(
            side=tk.LEFT
        )
        ttk.Label(rtt_top, text="Smooth window:").pack(side=tk.LEFT, padx=(12, 0))
        self.var_rtt_smooth = tk.StringVar(value="1")
        ttk.Entry(rtt_top, textvariable=self.var_rtt_smooth, width=6).pack(side=tk.LEFT, padx=(4, 0))
        self.var_rtt_points = tk.BooleanVar(value=True)
        ttk.Checkbutton(rtt_top, text="Points", variable=self.var_rtt_points).pack(
            side=tk.LEFT, padx=(12, 0)
        )
        ttk.Button(rtt_top, text="Export CSV...", command=self.export_rtt_csv_dialog).pack(
            side=tk.RIGHT
        )

        self.rtt_ts_canvas = tk.Canvas(tab_rtt, background="white", height=520)
        self.rtt_ts_canvas.pack(side=tk.TOP, fill=tk.BOTH, expand=True, pady=(8, 0))
        self._rtt_hover_points: list[tuple[float, float, str]] = []
        self._rtt_hover_id: int | None = None
        self.rtt_ts_canvas.bind("<Motion>", self._on_rtt_motion)
        self.rtt_ts_canvas.bind("<Leave>", self._on_rtt_leave)

        # RTT histogram
        tab_hist = ttk.Frame(self.graph_nb, padding=8)
        self.graph_nb.add(tab_hist, text="RTT (Hist)")
        hist_top = ttk.Frame(tab_hist)
        hist_top.pack(side=tk.TOP, fill=tk.X)
        ttk.Button(
            hist_top, text="Plot (selected session)", command=self.plot_selected_rtt_hist
        ).pack(side=tk.LEFT)
        ttk.Label(hist_top, text="Bins:").pack(side=tk.LEFT, padx=(12, 0))
        self.var_rtt_bins = tk.StringVar(value="20")
        ttk.Entry(hist_top, textvariable=self.var_rtt_bins, width=6).pack(side=tk.LEFT, padx=(4, 0))
        ttk.Button(hist_top, text="Export CSV...", command=self.export_rtt_hist_csv_dialog).pack(
            side=tk.RIGHT
        )

        self.rtt_hist_canvas = tk.Canvas(tab_hist, background="white", height=520)
        self.rtt_hist_canvas.pack(side=tk.TOP, fill=tk.BOTH, expand=True, pady=(8, 0))

        # Throughput
        tab_tp = ttk.Frame(self.graph_nb, padding=8)
        self.graph_nb.add(tab_tp, text="Throughput")
        tp_top = ttk.Frame(tab_tp)
        tp_top.pack(side=tk.TOP, fill=tk.X)
        ttk.Button(
            tp_top, text="Plot (selected session)", command=self.plot_selected_throughput
        ).pack(side=tk.LEFT)
        ttk.Label(tp_top, text="Bucket (s):").pack(side=tk.LEFT, padx=(12, 0))
        self.var_tp_bucket = tk.StringVar(value="0.25")
        ttk.Entry(tp_top, textvariable=self.var_tp_bucket, width=7).pack(side=tk.LEFT, padx=(4, 0))
        self.var_tp_rate = tk.BooleanVar(value=True)
        ttk.Checkbutton(tp_top, text="Bytes/s", variable=self.var_tp_rate).pack(
            side=tk.LEFT, padx=(12, 0)
        )
        ttk.Button(tp_top, text="Export CSV...", command=self.export_tp_csv_dialog).pack(
            side=tk.RIGHT
        )

        self.tp_canvas = tk.Canvas(tab_tp, background="white", height=520)
        self.tp_canvas.pack(side=tk.TOP, fill=tk.BOTH, expand=True, pady=(8, 0))

        # Top sessions bars
        tab_top = ttk.Frame(self.graph_nb, padding=8)
        self.graph_nb.add(tab_top, text="Top Sessions")
        top_top = ttk.Frame(tab_top)
        top_top.pack(side=tk.TOP, fill=tk.X)
        ttk.Button(top_top, text="Plot (active sessions)", command=self.plot_top_sessions).pack(
            side=tk.LEFT
        )
        ttk.Label(top_top, text="Metric:").pack(side=tk.LEFT, padx=(12, 0))
        self.var_top_metric = tk.StringVar(value="retransmit_bytes")
        self.cmb_top_metric = ttk.Combobox(
            top_top,
            textvariable=self.var_top_metric,
            width=22,
            state="readonly",
            values=[
                "retransmit_bytes",
                "missing_bytes",
                "out_of_order_segments",
                "payload_bytes",
                "median_rtt_ms",
                "handshake_rtt_ms",
                "retransmit_ratio_pct",
                "missing_ratio_pct",
                "quality_score",
            ],
        )
        self.cmb_top_metric.pack(side=tk.LEFT, padx=(4, 0))
        ttk.Label(top_top, text="Top N:").pack(side=tk.LEFT, padx=(12, 0))
        self.var_top_n = tk.StringVar(value="20")
        ttk.Entry(top_top, textvariable=self.var_top_n, width=6).pack(side=tk.LEFT, padx=(4, 0))

        self.top_canvas = tk.Canvas(tab_top, background="white", height=520)
        self.top_canvas.pack(side=tk.TOP, fill=tk.BOTH, expand=True, pady=(8, 0))

        # Sessions scatter
        tab_sc = ttk.Frame(self.graph_nb, padding=8)
        self.graph_nb.add(tab_sc, text="Scatter")
        sc_top = ttk.Frame(tab_sc)
        sc_top.pack(side=tk.TOP, fill=tk.X)
        ttk.Button(sc_top, text="Plot (active sessions)", command=self.plot_sessions_scatter).pack(
            side=tk.LEFT
        )
        ttk.Label(sc_top, text="Y metric:").pack(side=tk.LEFT, padx=(12, 0))
        self.var_sc_y = tk.StringVar(value="retransmit_ratio_pct")
        self.cmb_sc_y = ttk.Combobox(
            sc_top,
            textvariable=self.var_sc_y,
            width=22,
            state="readonly",
            values=[
                "retransmit_ratio_pct",
                "missing_ratio_pct",
                "retransmit_bytes",
                "missing_bytes",
                "quality_score",
            ],
        )
        self.cmb_sc_y.pack(side=tk.LEFT, padx=(4, 0))
        ttk.Button(sc_top, text="Export CSV...", command=self.export_scatter_csv_dialog).pack(
            side=tk.RIGHT
        )

        self.scatter_canvas = tk.Canvas(tab_sc, background="white", height=520)
        self.scatter_canvas.pack(side=tk.TOP, fill=tk.BOTH, expand=True, pady=(8, 0))
        self._scatter_hover_points: list[tuple[float, float, str]] = []
        self._scatter_pick_points: list[tuple[float, float, str]] = []
        self._scatter_hover_id: int | None = None
        self.scatter_canvas.bind("<Motion>", self._on_scatter_motion)
        self.scatter_canvas.bind("<Leave>", self._on_scatter_leave)
        self.scatter_canvas.bind("<Button-1>", self._on_scatter_click)

    def _build_search_export_tab(self, parent: TtkFrame) -> None:
        top = ttk.Labelframe(parent, text="Search (HTTP across active sessions)")
        top.pack(side=tk.TOP, fill=tk.X)
        self.var_regex = tk.StringVar()
        ttk.Label(top, text="Regex:").pack(side=tk.LEFT)
        self.ent_regex = ttk.Entry(top, textvariable=self.var_regex, width=42)
        self.ent_regex.pack(side=tk.LEFT, padx=(6, 6))
        self.ent_regex.bind("<Return>", lambda _e: (self.search_http(), "break")[1])
        ttk.Button(top, text="Search", command=self.search_http).pack(side=tk.LEFT)

        mid = ttk.Labelframe(parent, text="Results (first 200)")
        mid.pack(side=tk.TOP, fill=tk.BOTH, expand=True, pady=(8, 8))
        self.search_tree = ttk.Treeview(
            mid,
            columns=("i", "session", "dir", "kind", "start", "body"),
            show="headings",
            height=16,
        )
        for col, txt, w in (
            ("i", "#", 45),
            ("session", "Session", 320),
            ("dir", "Dir", 60),
            ("kind", "Kind", 80),
            ("start", "Start-Line", 520),
            ("body", "Body", 70),
        ):
            self.search_tree.heading(col, text=txt)
            self.search_tree.column(col, width=w, anchor=tk.W, stretch=(col in ("start", "session")))
        self.search_tree.tag_configure("even", background="#FFFFFF")
        self.search_tree.tag_configure("odd", background="#F9FAFB")
        self.search_tree.bind("<Double-1>", lambda _e: (self._goto_selected_tree_session(self.search_tree), "break")[1])
        self._install_tree_enhancements("search", self.search_tree)
        s_vsb = ttk.Scrollbar(mid, orient="vertical", command=self.search_tree.yview)
        self.search_tree.configure(yscrollcommand=s_vsb.set)
        self.search_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        s_vsb.pack(side=tk.RIGHT, fill=tk.Y)

        exp = ttk.Labelframe(parent, text="Export (active sessions)")
        exp.pack(side=tk.BOTTOM, fill=tk.X)
        ttk.Button(exp, text="Sessions CSV...", command=self.export_sessions_csv_dialog).pack(
            side=tk.LEFT
        )
        ttk.Button(exp, text="Sessions JSON...", command=self.export_sessions_json_dialog).pack(
            side=tk.LEFT, padx=(6, 0)
        )
        ttk.Button(exp, text="HTTP CSV...", command=self.export_http_csv_dialog).pack(
            side=tk.LEFT, padx=(24, 0)
        )
        ttk.Button(exp, text="HTTP JSON...", command=self.export_http_json_dialog).pack(
            side=tk.LEFT, padx=(6, 0)
        )

    # ---------------- Common helpers ----------------

    def _set_busy(self, busy: bool, status: str | None = None) -> None:
        self._busy = busy
        if status is not None:
            self.var_status.set(status)
        if busy:
            self.progress.start(10)
        else:
            self.progress.stop()

    def _run_bg(self, name: str, fn: Callable[[], object]) -> None:
        if self._busy:
            return

        def runner() -> None:
            try:
                res = fn()
                self._bg_queue.put((name, res))
            except Exception as exc:
                self._bg_queue.put((name, (exc, traceback.format_exc())))

        self._set_busy(True, "Working...")
        t = threading.Thread(target=runner, daemon=True)
        t.start()

    def _poll_queue(self) -> None:
        try:
            while True:
                name, payload = self._bg_queue.get_nowait()
                self._handle_bg_result(name, payload)
        except queue.Empty:
            pass
        self.after(100, self._poll_queue)

    # ---------------- Treeview UX helpers ----------------

    def _install_tree_enhancements(self, tree_id: str, tree: TtkTreeview) -> None:
        self._install_tree_sorting(tree_id, tree)
        self._install_tree_copy_shortcuts(tree)
        self._install_tree_context_menu(tree)

    def _install_tree_sorting(self, tree_id: str, tree: TtkTreeview) -> None:
        cols = tuple(tree["columns"])
        base: dict[str, str] = {}
        for c in cols:
            try:
                base[str(c)] = str(tree.heading(c, "text"))
            except Exception:
                base[str(c)] = str(c)
            tree.heading(c, command=lambda col=str(c): self._on_tree_heading_click(tree_id, col))
        self._heading_base[tree_id] = base

    def _install_tree_copy_shortcuts(self, tree: TtkTreeview) -> None:
        def on_copy(_evt: object) -> str:
            self._copy_tree_selection(tree)
            return "break"

        tree.bind("<Control-c>", on_copy)
        tree.bind("<Control-C>", on_copy)

    def _install_tree_context_menu(self, tree: TtkTreeview) -> None:
        def on_menu(evt: object) -> str:
            try:
                x = int(getattr(evt, "x", 0))
                y = int(getattr(evt, "y", 0))
                x_root = int(getattr(evt, "x_root", 0))
                y_root = int(getattr(evt, "y_root", 0))
            except Exception:
                return "break"

            iid = tree.identify_row(y)
            col_id = tree.identify_column(x)
            col = self._tree_column_from_ident(tree, col_id)

            self._tree_ctx_menu.delete(0, tk.END)
            self._tree_ctx_target = None

            if iid:
                tree.selection_set(iid)
                if col:
                    self._tree_ctx_target = (tree, iid, col)
                    self._tree_ctx_menu.add_command(label="Copy cell", command=self._copy_tree_cell_from_ctx)
            self._tree_ctx_menu.add_command(
                label="Copy selected row(s)", command=lambda: self._copy_tree_selection(tree)
            )

            if iid and ("session" in tuple(tree["columns"])):
                try:
                    sess_label = str(tree.set(iid, "session"))
                except Exception:
                    sess_label = ""
                if sess_label:
                    self._tree_ctx_menu.add_separator()
                    self._tree_ctx_menu.add_command(
                        label="Go to session", command=lambda: self._select_session_by_label(sess_label)
                    )

            try:
                self._tree_ctx_menu.tk_popup(x_root, y_root)
            finally:
                try:
                    self._tree_ctx_menu.grab_release()
                except Exception:
                    pass
            return "break"

        tree.bind("<Button-3>", on_menu)
        tree.bind("<Button-2>", on_menu)

    def _tree_column_from_ident(self, tree: TtkTreeview, col_id: str) -> str | None:
        if not col_id or not col_id.startswith("#") or col_id == "#0":
            return None
        try:
            idx = int(col_id[1:]) - 1
        except ValueError:
            return None
        cols = tuple(tree["columns"])
        if idx < 0 or idx >= len(cols):
            return None
        return str(cols[idx])

    def _copy_tree_cell_from_ctx(self) -> None:
        target = self._tree_ctx_target
        if not target:
            return
        tree, iid, col = target
        try:
            val = str(tree.set(iid, col))
        except Exception:
            return
        self.clipboard_clear()
        self.clipboard_append(val)
        self.var_status.set("Copied cell value.")

    def _copy_tree_selection(self, tree: TtkTreeview) -> None:
        sel = tree.selection()
        if not sel:
            return
        cols = tuple(tree["columns"])
        lines: list[str] = []
        for iid in sel:
            try:
                vals = [str(tree.set(iid, c)) for c in cols]
            except Exception:
                continue
            lines.append("\t".join(vals))
        text = "\n".join(lines).strip()
        if not text:
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self.var_status.set(f"Copied {len(lines)} row(s).")

    def _on_tree_heading_click(self, tree_id: str, col: str) -> None:
        prev = self._sort_state.get(tree_id)
        reverse = False if (not prev or prev[0] != col) else (not prev[1])
        self._sort_state[tree_id] = (col, reverse)

        if tree_id == "sessions":
            self._sort_sessions(col, reverse)
            self._update_heading_arrows(tree_id, self.sessions_tree)
            return
        if tree_id == "http":
            self._sort_http(col, reverse)
            self._update_heading_arrows(tree_id, self.http_tree)
            return
        if tree_id == "perf":
            self._sort_perf(col, reverse)
            self._update_heading_arrows(tree_id, self.perf_tree)
            return
        if tree_id == "security":
            self._sort_security(col, reverse)
            self._update_heading_arrows(tree_id, self.sec_tree)
            return

        tree = {
            "packets": self.packets_tree,
            "search": self.search_tree,
        }.get(tree_id)
        if tree is not None:
            self._sort_treeview_items(tree, col, reverse)
            self._update_heading_arrows(tree_id, tree)

    def _update_heading_arrows(self, tree_id: str, tree: TtkTreeview) -> None:
        base = self._heading_base.get(tree_id) or {}
        active = self._sort_state.get(tree_id)
        for c in tuple(tree["columns"]):
            txt = base.get(str(c), str(c))
            if active and active[0] == str(c):
                txt = f"{txt} {'▼' if active[1] else '▲'}"
            tree.heading(c, text=txt)

    def _sort_sessions(self, col: str, reverse: bool) -> None:
        sessions = list(self.state.active_sessions or [])
        if not sessions:
            return
        selected = self._selected_session()

        def k(sess: TCPSession):
            if col == "id":
                return 0
            if col == "flow":
                return sess.key.label()
            if col == "pkts":
                return sess.metrics.packets
            if col == "bytes":
                return sess.metrics.payload_bytes
            if col == "dur":
                return sess.duration_s()
            if col == "retr":
                return sess.metrics.retransmit_bytes
            if col == "miss":
                return sess.metrics.missing_bytes
            if col == "score":
                return sess.metrics.quality_score
            if col == "hs":
                return None if sess.metrics.handshake_rtt_s is None else sess.metrics.handshake_rtt_s * 1000.0
            if col == "med":
                med = sess.metrics.median_rtt_s()
                return None if med is None else med * 1000.0
            if col == "http":
                return 1 if sess.metrics.maybe_http1 else 0
            return sess.key.label()

        sessions = _sort_none_last(sessions, k, reverse=reverse)
        self.state.active_sessions = list(sessions)
        self._fill_sessions_tree()
        self._clear_session_details()
        if selected is not None:
            for idx, s in enumerate(self.state.active_sessions, start=1):
                if s is selected:
                    self.sessions_tree.selection_set(str(idx))
                    self.sessions_tree.see(str(idx))
                    self._on_session_select(None)
                    break

    def _sort_http(self, col: str, reverse: bool) -> None:
        if not self._http_current:
            return
        selected: HttpMessage | None = None
        sel = self.http_tree.selection()
        if sel:
            try:
                selected = self._http_current[int(sel[0]) - 1]
            except Exception:
                selected = None

        def k(m: HttpMessage):
            if col == "i":
                return 0
            if col == "session":
                return m.session
            if col == "dir":
                return m.direction
            if col == "kind":
                return m.kind
            if col == "start":
                return m.start_line
            if col == "body":
                return m.body_len
            return m.session

        self._http_current = list(_sort_none_last(self._http_current, k, reverse=reverse))
        self._fill_http_tree(self.http_tree, self._http_current)
        if selected is not None:
            for idx, m in enumerate(self._http_current, start=1):
                if m is selected:
                    self.http_tree.selection_set(str(idx))
                    self.http_tree.see(str(idx))
                    break

    def _sort_perf(self, col: str, reverse: bool) -> None:
        if not self._perf_summaries:
            return
        selected: HttpPerfSummary | None = None
        sel = self.perf_tree.selection()
        if sel:
            try:
                selected = self._perf_summaries[int(sel[0]) - 1]
            except Exception:
                selected = None

        def k(s: HttpPerfSummary):
            if col == "host":
                return s.host
            if col == "method":
                return s.method
            if col == "path":
                return s.path
            if col == "count":
                return s.count
            if col == "err":
                return s.errors
            if col == "p50_ttfb":
                return s.p50_ttfb_ms
            if col == "p95_ttfb":
                return s.p95_ttfb_ms
            if col == "p50_total":
                return s.p50_total_ms
            if col == "p95_total":
                return s.p95_total_ms
            return s.host

        self._perf_summaries = list(_sort_none_last(self._perf_summaries, k, reverse=reverse))
        self._fill_http_perf_tree()
        if selected is not None:
            for idx, s in enumerate(self._perf_summaries, start=1):
                if s is selected:
                    self.perf_tree.selection_set(str(idx))
                    self.perf_tree.see(str(idx))
                    break

    def _sort_security(self, col: str, reverse: bool) -> None:
        if not self._security_current:
            return
        selected: HttpSensitiveFinding | None = None
        sel = self.sec_tree.selection()
        if sel:
            try:
                selected = self._security_current[int(sel[0]) - 1]
            except Exception:
                selected = None

        def k(f: HttpSensitiveFinding):
            if col == "i":
                return 0
            if col == "session":
                return f.session
            if col == "dir":
                return f.direction
            if col == "kind":
                return f.kind
            if col == "cat":
                return f.category
            if col == "key":
                return f.key
            if col == "val":
                return f.value_preview
            return f.session

        self._security_current = list(_sort_none_last(self._security_current, k, reverse=reverse))
        self._fill_security_tree()
        if selected is not None:
            for idx, f in enumerate(self._security_current, start=1):
                if f is selected:
                    self.sec_tree.selection_set(str(idx))
                    self.sec_tree.see(str(idx))
                    break

    def _sort_treeview_items(self, tree: TtkTreeview, col: str, reverse: bool) -> None:
        items = list(tree.get_children(""))
        if not items:
            return

        def k(iid: str):
            try:
                v = str(tree.set(iid, col)).strip()
            except Exception:
                v = ""
            parsed = _parse_number(v)
            return (_is_none(parsed), parsed if parsed is not None else v.lower())

        items.sort(key=k, reverse=reverse)
        for idx, iid in enumerate(items):
            tree.move(iid, "", idx)
            tree.item(iid, tags=("odd",) if ((idx + 1) % 2) else ("even",))

    def _goto_selected_tree_session(self, tree: TtkTreeview) -> None:
        if "session" not in tuple(tree["columns"]):
            return
        sel = tree.selection()
        if not sel:
            return
        try:
            sess_label = str(tree.set(sel[0], "session"))
        except Exception:
            return
        self._select_session_by_label(sess_label)

    def _select_session_by_label(self, sess_label: str) -> None:
        sessions = self.state.active_sessions or []
        if not sessions:
            return
        for idx, s in enumerate(sessions, start=1):
            if s.key.label() == sess_label:
                try:
                    self.nb.select(self.tab_sessions)
                except Exception:
                    pass
                self.sessions_tree.selection_set(str(idx))
                self.sessions_tree.see(str(idx))
                self._on_session_select(None)
                return
        self.var_status.set("Session not in active list (check filters).")

    def _handle_bg_result(self, name: str, payload: object) -> None:
        self._set_busy(False)
        if isinstance(payload, tuple) and len(payload) == 2 and isinstance(payload[0], Exception):
            exc, tb = payload
            if _is_missing_dpkt_error(exc):
                self._handle_missing_dpkt()
                return
            self._show_error(f"{name} failed", exc, tb)
            return
        if name == "load":
            assert isinstance(payload, tuple)
            pcap_path, sessions = payload
            self._set_loaded_capture(str(pcap_path), list(sessions))
            return
        if name == "parse_http":
            assert isinstance(payload, list)
            self._http_current = payload
            self._fill_http_tree(self.http_tree, self._http_current)
            self.nb.select(self.tab_http)
            self.var_status.set(f"HTTP messages: {len(self._http_current)}")
            return
        if name == "http_perf":
            assert isinstance(payload, tuple) and len(payload) == 2
            summaries, txs = payload
            self._perf_summaries = list(summaries)
            self._perf_transactions = list(txs)
            self._fill_http_perf_tree()
            self.nb.select(self.tab_http_perf)
            self.var_status.set(f"HTTP transactions: {len(self._perf_transactions)}")
            return
        if name == "security":
            assert isinstance(payload, tuple) and len(payload) == 2
            msgs, findings = payload
            self.state.http_cache_all = list(msgs)
            self.state.security_cache_all = list(findings)
            self._security_current = list(findings)
            self._fill_security_tree()
            self.nb.select(self.tab_security)
            self.var_status.set(f"Security findings: {len(self._security_current)}")
            return
        if name == "analysis":
            assert isinstance(payload, tuple)
            self._show_analysis_dialog(*payload)
            return
        if name == "pip_install":
            assert isinstance(payload, tuple) and len(payload) == 3
            code, out, err = payload
            if code == 0:
                self._reload_dpkt_modules()
                if messagebox is not None:
                    messagebox.showinfo("Install complete", "Requirements installed successfully.")
                self.var_status.set("Requirements installed.")
            else:
                self._show_error("Install failed", RuntimeError(err or out or "pip failed"), None)
            return

    def _show_error(self, title: str, exc: Exception, tb: str | None = None) -> None:
        msg = f"{exc}"
        if tb:
            msg += f"\n\n{tb}"
        if messagebox is not None:
            messagebox.showerror(title, msg)
        else:  # pragma: no cover
            raise exc

    def _about(self) -> None:
        if messagebox is None:
            return
        messagebox.showinfo(
            "About",
            "TCP & HTTP Analysis Suite\n\nLoads PCAP/PCAPNG, reconstructs TCP sessions, "
            "parses basic HTTP/1.x, and computes best-effort RTT/retransmit metrics.",
        )

    # ---------------- Loading / sessions ----------------

    def open_pcap_dialog(self) -> None:
        if filedialog is None:
            return
        path = filedialog.askopenfilename(
            title="Open PCAP/PCAPNG",
            filetypes=[("PCAP/PCAPNG", "*.pcap *.pcapng"), ("All files", "*.*")],
        )
        if not path:
            return
        self.load_capture(path)

    def load_capture(self, path: str) -> None:
        if not _dpkt_available():
            self._handle_missing_dpkt()
            return
        if not os.path.exists(path):
            self._show_error("File not found", FileNotFoundError(path), None)
            return

        self._add_recent_pcap(path)

        def work():
            sessions = make_tcp_sessions(path)
            for sess in sessions:
                reassembly_stats(sess)
                compute_rtt_metrics(sess)
                compute_quality_metrics(sess)
            return (path, sessions)

        self._run_bg("load", work)

    def _handle_missing_dpkt(self) -> None:
        if messagebox is None:
            return
        msg = (
            "Missing dependency: dpkt\n\n"
            "Install with:\n"
            "  python -m pip install -r requirements.txt\n\n"
            "Install now?"
        )
        if messagebox.askyesno("dpkt required", msg):
            self.install_requirements()

    def install_requirements_prompt(self) -> None:
        if messagebox is None:
            self.install_requirements()
            return
        if messagebox.askyesno(
            "Install requirements",
            "This will run pip to install dependencies for the current Python interpreter.\n\nContinue?",
        ):
            self.install_requirements()

    def install_requirements(self) -> None:
        def work():
            if os.path.exists(REQUIREMENTS_TXT):
                cmd = [sys.executable, "-m", "pip", "install", "-r", REQUIREMENTS_TXT]
            else:
                cmd = [sys.executable, "-m", "pip", "install", "dpkt"]
            p = subprocess.run(cmd, capture_output=True, text=True)
            return (int(p.returncode), p.stdout, p.stderr)

        self._run_bg("pip_install", work)

    def _reload_dpkt_modules(self) -> None:
        # speed.pcap caches the import state; reload after installing.
        try:
            if __package__ in (None, ""):
                import speed.pcap as pcap_mod
            else:
                from . import pcap as pcap_mod  # type: ignore[assignment]
            importlib.reload(pcap_mod)
        except Exception:
            # If reload fails, next load attempt will still show a helpful error.
            pass

    def _set_loaded_capture(self, path: str, sessions: list[TCPSession]) -> None:
        self.state.pcap_path = path
        self.state.sessions = sessions
        self.state.active_sessions = list(sessions)
        self.state.http_cache_all = None
        self.state.security_cache_all = None
        self.var_header.set(f"Loaded {len(sessions)} TCP sessions: {path}")
        self.var_status.set("Ready.")
        self._fill_sessions_tree()
        self._clear_session_details()
        self.clear_http_view()
        self.clear_http_perf_view()
        self.clear_security_view()
        self.clear_graphs()
        if self._pending_apply_filters:
            self._pending_apply_filters = False
            self.apply_filters()
        self._mark_persist_dirty()

    def _fill_sessions_tree(self) -> None:
        self.sessions_tree.delete(*self.sessions_tree.get_children())
        sessions = self.state.active_sessions or []
        for idx, sess in enumerate(sessions, start=1):
            hs = sess.metrics.handshake_rtt_s
            med = sess.metrics.median_rtt_s()
            score = sess.metrics.quality_score
            self.sessions_tree.insert(
                "",
                "end",
                iid=str(idx),
                tags=("odd",) if (idx % 2) else ("even",),
                values=(
                    idx,
                    sess.key.label(),
                    sess.metrics.packets,
                    sess.metrics.payload_bytes,
                    f"{sess.duration_s():.3f}",
                    sess.metrics.retransmit_bytes,
                    sess.metrics.missing_bytes,
                    "" if score is None else score,
                    f"{(hs * 1000.0):.2f}" if hs is not None else "",
                    f"{(med * 1000.0):.2f}" if med is not None else "",
                    "Y" if sess.metrics.maybe_http1 else "",
                ),
            )

    def _on_session_select(self, _evt: object) -> None:
        sess = self._selected_session()
        if sess is None:
            self._clear_session_details()
            return
        self._render_session_details(sess)
        self._fill_packets_tree(sess)

    def _selected_session(self) -> TCPSession | None:
        sessions = self.state.active_sessions
        if not sessions:
            return None
        sel = self.sessions_tree.selection()
        if not sel:
            return None
        try:
            idx = int(sel[0]) - 1
        except ValueError:
            return None
        if idx < 0 or idx >= len(sessions):
            return None
        return sessions[idx]

    def _clear_session_details(self) -> None:
        self.details.configure(state="normal")
        self.details.delete("1.0", tk.END)
        self.details.configure(state="disabled")
        self.packets_tree.delete(*self.packets_tree.get_children())

    def _render_session_details(self, sess: TCPSession) -> None:
        lines: list[str] = []
        lines.append(sess.key.label())
        lines.append(f"Packets: {sess.metrics.packets}")
        lines.append(f"Payload bytes: {sess.metrics.payload_bytes}")
        lines.append(f"Duration (s): {sess.duration_s():.6f}")
        lines.append(f"Retransmit bytes: {sess.metrics.retransmit_bytes}")
        lines.append(f"Missing bytes (capture gaps): {sess.metrics.missing_bytes}")
        lines.append(f"Out-of-order segments: {sess.metrics.out_of_order_segments}")
        if sess.metrics.quality_score is not None:
            lines.append(f"Quality score: {sess.metrics.quality_score}")
        if sess.metrics.quality_issues:
            lines.append(f"Quality issues: {', '.join(sess.metrics.quality_issues)}")
        if sess.metrics.handshake_rtt_s is not None:
            lines.append(f"Handshake RTT (ms): {sess.metrics.handshake_rtt_s * 1000.0:.3f}")
        if sess.metrics.rtt_samples_s:
            samples_ms = [x * 1000.0 for x in sess.metrics.rtt_samples_s]
            lines.append(f"RTT samples: {len(samples_ms)} (median {median(samples_ms):.2f} ms)")
        if sess.metrics.maybe_http1:
            lines.append("HTTP/1.x: maybe (payload signatures)")

        self.details.configure(state="normal")
        self.details.delete("1.0", tk.END)
        self.details.insert("1.0", "\n".join(lines))
        self.details.configure(state="disabled")

    def _fill_packets_tree(self, sess: TCPSession) -> None:
        self.packets_tree.delete(*self.packets_tree.get_children())
        packets = sess.packets[:500]
        t0 = packets[0].ts if packets else 0.0
        for idx, pkt in enumerate(packets, start=1):
            self.packets_tree.insert(
                "",
                "end",
                iid=str(idx),
                tags=("odd",) if (idx % 2) else ("even",),
                values=(
                    f"{pkt.ts - t0:.6f}",
                    "a->b" if pkt.direction == 0 else "b->a",
                    _flags_to_str(pkt.flags),
                    pkt.seq,
                    pkt.ack,
                    pkt.payload_len,
                ),
            )

    def reset_filters(self) -> None:
        self.var_ip.set("")
        self.var_port.set("")
        self.var_min_bytes.set("")
        self.var_min_score.set("")
        self.var_http_only.set(False)
        if self.state.sessions is None:
            return
        self.state.active_sessions = list(self.state.sessions)
        self.state.http_cache_all = None
        self.state.security_cache_all = None
        self.clear_http_perf_view()
        self.clear_security_view()
        self._fill_sessions_tree()
        self._mark_persist_dirty()

    def apply_filters(self) -> None:
        if self.state.sessions is None:
            return
        ip_sub = self.var_ip.get().strip()
        port_raw = self.var_port.get().strip()
        min_bytes_raw = self.var_min_bytes.get().strip()
        min_score_raw = self.var_min_score.get().strip()
        http_only = bool(self.var_http_only.get())

        port: int | None = None
        if port_raw:
            try:
                port = int(port_raw)
            except ValueError:
                port = None

        min_bytes = 0
        if min_bytes_raw:
            try:
                min_bytes = int(min_bytes_raw)
            except ValueError:
                min_bytes = 0

        min_score: int | None = None
        if min_score_raw:
            try:
                min_score = int(min_score_raw)
            except ValueError:
                min_score = None

        out: list[TCPSession] = []
        for sess in self.state.sessions:
            if ip_sub and (ip_sub not in sess.key.a.ip and ip_sub not in sess.key.b.ip):
                continue
            if port is not None and port not in (sess.key.a.port, sess.key.b.port):
                continue
            if sess.metrics.payload_bytes < min_bytes:
                continue
            if min_score is not None:
                score = sess.metrics.quality_score
                if score is None or score < min_score:
                    continue
            if http_only and not sess.metrics.maybe_http1:
                continue
            out.append(sess)

        self.state.active_sessions = out
        self.state.http_cache_all = None
        self.state.security_cache_all = None
        self.clear_http_perf_view()
        self.clear_security_view()
        self.var_status.set(f"Active sessions: {len(out)} (of {len(self.state.sessions)})")
        self._fill_sessions_tree()
        self._clear_session_details()
        self._mark_persist_dirty()

    # ---------------- HTTP parsing / view ----------------

    def clear_http_view(self) -> None:
        self._http_current = []
        self.http_tree.delete(*self.http_tree.get_children())
        self.http_details.configure(state="normal")
        self.http_details.delete("1.0", tk.END)
        self.http_details.configure(state="disabled")

    def parse_http_selected(self) -> None:
        sess = self._selected_session()
        if sess is None:
            return

        def work():
            return parse_http_streams(sess)

        self._run_bg("parse_http", work)

    def parse_http_all_active(self) -> None:
        sessions = self.state.active_sessions
        if not sessions:
            return

        def work():
            return http_messages_for_sessions(sessions)

        self._run_bg("parse_http", work)

    def _fill_http_tree(self, tree: TtkTreeview, msgs: list[HttpMessage]) -> None:
        tree.delete(*tree.get_children())
        for idx, m in enumerate(msgs, start=1):
            tree.insert(
                "",
                "end",
                iid=str(idx),
                tags=("odd",) if (idx % 2) else ("even",),
                values=(idx, m.session, m.direction, m.kind, _ellipsize(m.start_line, 160), m.body_len),
            )

    def _on_http_select(self, _evt: object) -> None:
        sel = self.http_tree.selection()
        if not sel:
            return
        try:
            idx = int(sel[0]) - 1
        except ValueError:
            return
        if idx < 0 or idx >= len(self._http_current):
            return
        msg = self._http_current[idx]
        self.http_details.configure(state="normal")
        self.http_details.delete("1.0", tk.END)
        headers = "\n".join([f"{k}: {v}" for k, v in msg.headers.items()])
        preview = msg.body_preview.decode("iso-8859-1", errors="replace")
        self.http_details.insert(
            "1.0",
            f"{msg.session}\n{msg.direction} {msg.kind}\n\n{msg.start_line}\n{headers}\n\n"
            f"Body length: {msg.body_len}\n\nPreview:\n{preview}",
        )
        self.http_details.configure(state="disabled")

    # ---------------- HTTP perf ----------------

    def clear_http_perf_view(self) -> None:
        self._perf_summaries = []
        self._perf_transactions = []
        self.perf_tree.delete(*self.perf_tree.get_children())
        self.perf_details.configure(state="normal")
        self.perf_details.delete("1.0", tk.END)
        self.perf_details.configure(state="disabled")

    def compute_http_perf_active(self) -> None:
        sessions = self.state.active_sessions
        if not sessions:
            return

        def work():
            return http_perf_summary_for_sessions(sessions)

        self._run_bg("http_perf", work)

    def _fill_http_perf_tree(self) -> None:
        self.perf_tree.delete(*self.perf_tree.get_children())
        for idx, s in enumerate(self._perf_summaries, start=1):
            self.perf_tree.insert(
                "",
                "end",
                iid=str(idx),
                tags=("odd",) if (idx % 2) else ("even",),
                values=(
                    s.host,
                    s.method,
                    _ellipsize(s.path, 200),
                    s.count,
                    s.errors,
                    _fmt_ms(s.p50_ttfb_ms),
                    _fmt_ms(s.p95_ttfb_ms),
                    _fmt_ms(s.p50_total_ms),
                    _fmt_ms(s.p95_total_ms),
                ),
            )

    def _on_http_perf_select(self, _evt: object) -> None:
        sel = self.perf_tree.selection()
        if not sel:
            return
        try:
            idx = int(sel[0]) - 1
        except ValueError:
            return
        if idx < 0 or idx >= len(self._perf_summaries):
            return
        summ = self._perf_summaries[idx]
        key = (summ.host, summ.method, summ.path)

        txs = [t for t in self._perf_transactions if (t.host, t.method, t.path) == key]
        txs.sort(key=lambda t: (t.total_s is None, -(t.total_s or 0.0), -(t.ttfb_s or 0.0)))

        lines: list[str] = []
        lines.append(f"{summ.method} {summ.host}{summ.path}")
        lines.append(f"Transactions: {summ.count}  Responses: {summ.responses}  Errors: {summ.errors}")
        if summ.status_counts:
            parts = [f"{k}:{v}" for k, v in sorted(summ.status_counts.items())]
            lines.append(f"Statuses: {'  '.join(parts)}")
        if summ.p50_ttfb_ms is not None or summ.p95_ttfb_ms is not None:
            lines.append(
                f"TTFB ms: p50={_fmt_ms(summ.p50_ttfb_ms)}  p95={_fmt_ms(summ.p95_ttfb_ms)}"
            )
        if summ.p50_total_ms is not None or summ.p95_total_ms is not None:
            lines.append(
                f"Total ms: p50={_fmt_ms(summ.p50_total_ms)}  p95={_fmt_ms(summ.p95_total_ms)}"
            )

        lines.append("")
        lines.append("Slowest samples (best-effort):")
        for t in txs[:15]:
            status = "" if t.status_code is None else str(t.status_code)
            ttfb = "" if t.ttfb_s is None else f"{t.ttfb_s * 1000.0:.1f}ms"
            total = "" if t.total_s is None else f"{t.total_s * 1000.0:.1f}ms"
            lines.append(f"- {status:>3}  ttfb={ttfb:>10}  total={total:>10}  {t.session}")

        self.perf_details.configure(state="normal")
        self.perf_details.delete("1.0", tk.END)
        self.perf_details.insert("1.0", "\n".join(lines).strip() + "\n")
        self.perf_details.configure(state="disabled")

    # ---------------- Security ----------------

    def clear_security_view(self) -> None:
        self._security_current = []
        self.state.security_cache_all = None
        self.sec_tree.delete(*self.sec_tree.get_children())
        self.sec_details.configure(state="normal")
        self.sec_details.delete("1.0", tk.END)
        self.sec_details.configure(state="disabled")

    def scan_security_active(self) -> None:
        sessions = self.state.active_sessions
        if not sessions:
            return

        def work():
            msgs = http_messages_for_sessions(sessions)
            return (msgs, analyze_http_security(msgs))

        self._run_bg("security", work)

    def _fill_security_tree(self) -> None:
        self.sec_tree.delete(*self.sec_tree.get_children())
        for idx, f in enumerate(self._security_current[:2000], start=1):
            self.sec_tree.insert(
                "",
                "end",
                iid=str(idx),
                tags=("odd",) if (idx % 2) else ("even",),
                values=(
                    idx,
                    f.session,
                    f.direction,
                    f.kind,
                    f.category,
                    f.key,
                    _ellipsize(f.value_preview, 120),
                ),
            )

    def _on_security_select(self, _evt: object) -> None:
        sel = self.sec_tree.selection()
        if not sel:
            return
        try:
            idx = int(sel[0]) - 1
        except ValueError:
            return
        if idx < 0 or idx >= len(self._security_current):
            return
        f = self._security_current[idx]
        self.sec_details.configure(state="normal")
        self.sec_details.delete("1.0", tk.END)
        self.sec_details.insert(
            "1.0",
            f"{f.session}\n{f.direction} {f.kind}\n\n{f.start_line}\n\n"
            f"Category: {f.category}\nKey: {f.key}\nValue (redacted):\n{f.value_preview}\n",
        )
        self.sec_details.configure(state="disabled")

    def export_security_csv_dialog(self) -> None:
        if filedialog is None:
            return
        findings = self._security_current or self._ensure_security_cache()
        if not findings:
            return
        path = filedialog.asksaveasfilename(
            title="Export HTTP security findings CSV",
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        export_http_security_csv(path, findings)
        self.var_status.set(f"Wrote {path}")

    def export_security_json_dialog(self) -> None:
        if filedialog is None:
            return
        findings = self._security_current or self._ensure_security_cache()
        if not findings:
            return
        path = filedialog.asksaveasfilename(
            title="Export HTTP security findings JSON",
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return
        export_http_security_json(path, findings)
        self.var_status.set(f"Wrote {path}")

    # ---------------- Graphs ----------------

    def clear_graphs(self) -> None:
        self.rtt_ts_canvas.delete("all")
        self.rtt_hist_canvas.delete("all")
        self.tp_canvas.delete("all")
        self.top_canvas.delete("all")
        self.scatter_canvas.delete("all")
        self._rtt_hover_points = []
        self._scatter_hover_points = []
        if self._rtt_hover_id is not None:
            try:
                self.rtt_ts_canvas.delete(self._rtt_hover_id)
            except Exception:
                pass
        self._rtt_hover_id = None
        if self._scatter_hover_id is not None:
            try:
                self.scatter_canvas.delete(self._scatter_hover_id)
            except Exception:
                pass
        self._scatter_hover_id = None

    def plot_selected_rtt(self) -> None:
        sess = self._selected_session()
        if sess is None:
            return
        try:
            win = int(self.var_rtt_smooth.get().strip() or "1")
        except ValueError:
            win = 1
        win = max(1, min(101, win))
        show_points = bool(self.var_rtt_points.get())
        self._plot_rtt_timeseries(self.rtt_ts_canvas, sess, smooth_window=win, show_points=show_points)

    def plot_retransmissions_active(self) -> None:
        self.var_top_metric.set("retransmit_bytes")
        self.plot_top_sessions()
        try:
            self.graph_nb.select(3)  # Top Sessions tab
        except Exception:
            pass

    def plot_selected_rtt_hist(self) -> None:
        sess = self._selected_session()
        if sess is None:
            return
        try:
            bins = int(self.var_rtt_bins.get().strip() or "20")
        except ValueError:
            bins = 20
        bins = max(1, min(200, bins))
        self._plot_rtt_hist(self.rtt_hist_canvas, sess, bins=bins)

    def plot_selected_throughput(self) -> None:
        sess = self._selected_session()
        if sess is None:
            return
        try:
            bucket = float(self.var_tp_bucket.get().strip() or "0.25")
        except ValueError:
            bucket = 0.25
        bucket = max(0.01, min(10.0, bucket))
        as_rate = bool(self.var_tp_rate.get())
        self._plot_throughput(self.tp_canvas, sess, bucket_s=bucket, as_rate=as_rate)

    def plot_top_sessions(self) -> None:
        sessions = self.state.active_sessions or []
        if not sessions:
            return
        metric = self.var_top_metric.get().strip() or "retransmit_bytes"
        try:
            n = int(self.var_top_n.get().strip() or "20")
        except ValueError:
            n = 20
        n = max(1, min(200, n))
        items = top_sessions(sessions, metric=metric, n=n)
        self._plot_top_bars(self.top_canvas, items, metric=metric)

    def plot_sessions_scatter(self) -> None:
        sessions = self.state.active_sessions or []
        if not sessions:
            return
        y_metric = self.var_sc_y.get().strip() or "retransmit_ratio_pct"
        pts: list[tuple[float, float, TCPSession]] = []
        for s in sessions:
            x = session_metric_value(s, "median_rtt_ms")
            y = session_metric_value(s, y_metric)
            if x is None or y is None:
                continue
            pts.append((float(x), float(y), s))
        self._plot_scatter(self.scatter_canvas, pts, y_metric=y_metric)

    def export_rtt_csv_dialog(self) -> None:
        if filedialog is None:
            return
        sess = self._selected_session()
        if sess is None:
            return
        series = rtt_series_ms(sess)
        if not series:
            return
        try:
            win = int(self.var_rtt_smooth.get().strip() or "1")
        except ValueError:
            win = 1
        win = max(1, min(101, win))
        xs = [t for t, _ in series]
        ys = [y for _, y in series]
        ys_s = rolling_median(ys, win) if win > 1 else ys

        path = filedialog.asksaveasfilename(
            title="Export RTT series CSV",
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["t_s", "rtt_ms", "rtt_ms_smooth"])
            w.writeheader()
            for t, y, ys2 in zip(xs, ys, ys_s, strict=True):
                w.writerow({"t_s": f"{t:.6f}", "rtt_ms": f"{y:.3f}", "rtt_ms_smooth": f"{ys2:.3f}"})
        self.var_status.set(f"Wrote {path}")

    def export_rtt_hist_csv_dialog(self) -> None:
        if filedialog is None:
            return
        sess = self._selected_session()
        if sess is None:
            return
        series = rtt_series_ms(sess)
        vals = [y for _t, y in series]
        if not vals:
            return
        try:
            bins = int(self.var_rtt_bins.get().strip() or "20")
        except ValueError:
            bins = 20
        bins = max(1, min(200, bins))
        h = histogram(vals, bins=bins)
        if not h.counts:
            return

        path = filedialog.asksaveasfilename(
            title="Export RTT histogram CSV",
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["bin_start_ms", "bin_end_ms", "count"])
            w.writeheader()
            if len(h.bin_edges) == 2 and len(h.counts) == 1:
                w.writerow({"bin_start_ms": h.bin_edges[0], "bin_end_ms": h.bin_edges[1], "count": h.counts[0]})
            else:
                for i, c in enumerate(h.counts):
                    w.writerow(
                        {
                            "bin_start_ms": f"{h.bin_edges[i]:.6f}",
                            "bin_end_ms": f"{h.bin_edges[i+1]:.6f}",
                            "count": c,
                        }
                    )
        self.var_status.set(f"Wrote {path}")

    def export_tp_csv_dialog(self) -> None:
        if filedialog is None:
            return
        sess = self._selected_session()
        if sess is None:
            return
        try:
            bucket = float(self.var_tp_bucket.get().strip() or "0.25")
        except ValueError:
            bucket = 0.25
        bucket = max(0.01, min(10.0, bucket))
        rows = throughput_buckets(sess, bucket_s=bucket)
        if not rows:
            return

        path = filedialog.asksaveasfilename(
            title="Export throughput CSV",
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(
                f,
                fieldnames=[
                    "bucket_start_s",
                    "bytes_dir0",
                    "bytes_dir1",
                    "bytes_per_s_dir0",
                    "bytes_per_s_dir1",
                ],
            )
            w.writeheader()
            for t, b0, b1 in rows:
                w.writerow(
                    {
                        "bucket_start_s": f"{t:.6f}",
                        "bytes_dir0": b0,
                        "bytes_dir1": b1,
                        "bytes_per_s_dir0": f"{b0 / bucket:.3f}",
                        "bytes_per_s_dir1": f"{b1 / bucket:.3f}",
                    }
                )
        self.var_status.set(f"Wrote {path}")

    def export_scatter_csv_dialog(self) -> None:
        if filedialog is None:
            return
        sessions = self.state.active_sessions or []
        if not sessions:
            return
        y_metric = self.var_sc_y.get().strip() or "retransmit_ratio_pct"
        rows: list[dict[str, str]] = []
        for s in sessions:
            x = session_metric_value(s, "median_rtt_ms")
            y = session_metric_value(s, y_metric)
            if x is None or y is None:
                continue
            score = "" if s.metrics.quality_score is None else str(s.metrics.quality_score)
            rows.append(
                {
                    "flow": s.key.label(),
                    "median_rtt_ms": f"{float(x):.3f}",
                    y_metric: f"{float(y):.6f}",
                    "quality_score": score,
                }
            )
        if not rows:
            return
        path = filedialog.asksaveasfilename(
            title="Export sessions scatter CSV",
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["flow", "median_rtt_ms", y_metric, "quality_score"])
            w.writeheader()
            for r in rows:
                w.writerow(r)
        self.var_status.set(f"Wrote {path}")

    def _on_rtt_motion(self, evt: object) -> None:
        if not hasattr(evt, "x") or not hasattr(evt, "y"):
            return
        x = float(getattr(evt, "x"))
        y = float(getattr(evt, "y"))
        label = _nearest_label(self._rtt_hover_points, x, y, radius=8.0)
        if label is None:
            if self._rtt_hover_id is not None:
                try:
                    self.rtt_ts_canvas.delete(self._rtt_hover_id)
                except Exception:
                    pass
                self._rtt_hover_id = None
            return
        if self._rtt_hover_id is not None:
            try:
                self.rtt_ts_canvas.delete(self._rtt_hover_id)
            except Exception:
                pass
        self._rtt_hover_id = self.rtt_ts_canvas.create_text(
            10, 10, anchor="nw", text=label, fill="#111", font=("TkDefaultFont", 10, "bold")
        )

    def _on_rtt_leave(self, _evt: object) -> None:
        if self._rtt_hover_id is not None:
            try:
                self.rtt_ts_canvas.delete(self._rtt_hover_id)
            except Exception:
                pass
            self._rtt_hover_id = None

    def _on_scatter_motion(self, evt: object) -> None:
        if not hasattr(evt, "x") or not hasattr(evt, "y"):
            return
        x = float(getattr(evt, "x"))
        y = float(getattr(evt, "y"))
        label = _nearest_label(self._scatter_hover_points, x, y, radius=8.0)
        if label is None:
            if self._scatter_hover_id is not None:
                try:
                    self.scatter_canvas.delete(self._scatter_hover_id)
                except Exception:
                    pass
                self._scatter_hover_id = None
            return
        if self._scatter_hover_id is not None:
            try:
                self.scatter_canvas.delete(self._scatter_hover_id)
            except Exception:
                pass
        self._scatter_hover_id = self.scatter_canvas.create_text(
            10, 10, anchor="nw", text=label, fill="#111", font=("TkDefaultFont", 10, "bold")
        )

    def _on_scatter_leave(self, _evt: object) -> None:
        if self._scatter_hover_id is not None:
            try:
                self.scatter_canvas.delete(self._scatter_hover_id)
            except Exception:
                pass
            self._scatter_hover_id = None

    def _on_scatter_click(self, evt: object) -> None:
        if not hasattr(evt, "x") or not hasattr(evt, "y"):
            return
        if not self._scatter_pick_points:
            return
        x = float(getattr(evt, "x"))
        y = float(getattr(evt, "y"))
        r2 = 8.0 * 8.0
        best: tuple[float, str] | None = None
        for px, py, sess_label in self._scatter_pick_points:
            dx = float(px) - x
            dy = float(py) - y
            d2 = dx * dx + dy * dy
            if d2 <= r2 and (best is None or d2 < best[0]):
                best = (d2, sess_label)
        if best is None:
            return
        self._select_session_by_label(best[1])

    def _plot_rtt_timeseries(
        self,
        canvas: "tkinter.Canvas",
        sess: TCPSession,
        *,
        smooth_window: int,
        show_points: bool,
    ) -> None:
        canvas.delete("all")
        series = rtt_series_ms(sess)
        if not series:
            _canvas_note(canvas, "No RTT points available for this session.")
            return

        xs = [t for t, _ in series]
        ys = [y for _, y in series]
        ys_s = rolling_median(ys, smooth_window) if smooth_window > 1 else ys

        x_max = max(xs) if xs else 1.0
        y_max = max(ys + ys_s) if ys else 1.0
        x_max = max(1e-6, float(x_max))
        y_max = max(1e-6, float(y_max))

        canvas.update_idletasks()
        w = max(10, int(canvas.winfo_width()))
        h = max(10, int(canvas.winfo_height()))
        margin = 50
        plot_w = max(1, w - 2 * margin)
        plot_h = max(1, h - 2 * margin)

        _draw_axes(canvas, w, h, margin, x_label="time (s)", y_label="RTT (ms)")
        _draw_corner_stats(
            canvas,
            w,
            margin,
            stats={
                "n": str(len(ys)),
                "p50": f"{(percentile(ys, 50.0) or 0.0):.1f}ms" if ys else "",
                "p95": f"{(percentile(ys, 95.0) or 0.0):.1f}ms" if ys else "",
            },
        )

        coords_s: list[float] = []
        for x, y in zip(xs, ys_s, strict=True):
            px = margin + (x / x_max) * plot_w
            py = (h - margin) - (y / y_max) * plot_h
            coords_s.extend([px, py])
        if len(coords_s) >= 4:
            canvas.create_line(*coords_s, fill="#1f77b4", width=2)

        self._rtt_hover_points = []
        if show_points:
            for x, y in zip(xs, ys, strict=True):
                px = margin + (x / x_max) * plot_w
                py = (h - margin) - (y / y_max) * plot_h
                canvas.create_oval(px - 2, py - 2, px + 2, py + 2, fill="#111", outline="")
                self._rtt_hover_points.append((px, py, f"t={x:.3f}s  rtt={y:.1f}ms"))

    def _plot_rtt_hist(self, canvas: "tkinter.Canvas", sess: TCPSession, *, bins: int) -> None:
        canvas.delete("all")
        series = rtt_series_ms(sess)
        vals = [y for _t, y in series]
        if not vals:
            _canvas_note(canvas, "No RTT points available for this session.")
            return
        hst = histogram(vals, bins=bins)
        if not hst.counts:
            _canvas_note(canvas, "No histogram data.")
            return

        canvas.update_idletasks()
        w = max(10, int(canvas.winfo_width()))
        h = max(10, int(canvas.winfo_height()))
        margin = 50
        plot_w = max(1, w - 2 * margin)
        plot_h = max(1, h - 2 * margin)

        _draw_axes(canvas, w, h, margin, x_label="RTT (ms)", y_label="count")

        vmax = max(hst.counts) if hst.counts else 1
        vmax = max(1, int(vmax))

        # Bars
        nb = len(hst.counts)
        bar_w = plot_w / max(1, nb)
        for i, c in enumerate(hst.counts):
            x0 = margin + i * bar_w
            x1 = margin + (i + 1) * bar_w
            bh = (c / vmax) * plot_h
            y0 = (h - margin) - bh
            y1 = h - margin
            canvas.create_rectangle(x0 + 1, y0, x1 - 1, y1, fill="#6baed6", outline="")

        p50 = percentile(vals, 50.0)
        p95 = percentile(vals, 95.0)
        if hst.bin_edges:
            x_min = hst.bin_edges[0]
            x_max = hst.bin_edges[-1]
        else:
            x_min, x_max = min(vals), max(vals)
        x_rng = max(1e-6, float(x_max - x_min))

        def x_to_px(v: float) -> float:
            return margin + ((v - x_min) / x_rng) * plot_w

        if p50 is not None:
            px = x_to_px(float(p50))
            canvas.create_line(px, margin, px, h - margin, fill="#2ca02c", width=2)
            canvas.create_text(px + 3, margin + 3, anchor="nw", text="p50", fill="#2ca02c")
        if p95 is not None:
            px = x_to_px(float(p95))
            canvas.create_line(px, margin, px, h - margin, fill="#d62728", width=2)
            canvas.create_text(px + 3, margin + 18, anchor="nw", text="p95", fill="#d62728")

        canvas.create_text(
            margin,
            h - margin + 12,
            anchor="nw",
            text=f"n={len(vals)}  p50={_fmt_ms(p50)}  p95={_fmt_ms(p95)}",
            fill="#111",
        )

    def _plot_throughput(
        self, canvas: "tkinter.Canvas", sess: TCPSession, *, bucket_s: float, as_rate: bool
    ) -> None:
        canvas.delete("all")
        rows = throughput_buckets(sess, bucket_s=bucket_s)
        if not rows:
            _canvas_note(canvas, "No payload data to plot throughput.")
            return

        t = [x for x, _a, _b in rows]
        a = [float(x0) for _t, x0, _x1 in rows]
        b = [float(x1) for _t, _x0, x1 in rows]
        if as_rate:
            a = [x / bucket_s for x in a]
            b = [x / bucket_s for x in b]
            y_label = "bytes/s"
        else:
            y_label = "bytes"

        x_max = max(t) if t else 1.0
        y_max = max(a + b) if (a or b) else 1.0
        x_max = max(1e-6, float(x_max))
        y_max = max(1e-6, float(y_max))

        canvas.update_idletasks()
        w = max(10, int(canvas.winfo_width()))
        h = max(10, int(canvas.winfo_height()))
        margin = 50
        plot_w = max(1, w - 2 * margin)
        plot_h = max(1, h - 2 * margin)

        _draw_axes(canvas, w, h, margin, x_label="time (s)", y_label=y_label)

        def series_coords(vals: list[float]) -> list[float]:
            coords: list[float] = []
            for x, y in zip(t, vals, strict=True):
                px = margin + (x / x_max) * plot_w
                py = (h - margin) - (y / y_max) * plot_h
                coords.extend([px, py])
            return coords

        c0 = series_coords(a)
        c1 = series_coords(b)
        if len(c0) >= 4:
            canvas.create_line(*c0, fill="#1f77b4", width=2)
        if len(c1) >= 4:
            canvas.create_line(*c1, fill="#ff7f0e", width=2)

        labels = _direction_labels(sess)
        canvas.create_text(margin + 6, margin + 6, anchor="nw", text=labels[0], fill="#1f77b4")
        canvas.create_text(margin + 6, margin + 22, anchor="nw", text=labels[1], fill="#ff7f0e")

    def _plot_top_bars(
        self, canvas: "tkinter.Canvas", items: list[tuple[TCPSession, float]], *, metric: str
    ) -> None:
        canvas.delete("all")
        if not items:
            _canvas_note(canvas, "No data for this metric (try another).")
            return

        canvas.update_idletasks()
        w = max(10, int(canvas.winfo_width()))
        h = max(10, int(canvas.winfo_height()))
        margin = 18
        label_w = 360
        plot_w = max(1, w - label_w - margin * 2)
        row_h = max(16, int((h - margin * 2) / max(1, len(items))))
        vmax = max(v for _s, v in items)
        vmax = max(1e-9, float(vmax))

        canvas.create_text(margin, margin, anchor="nw", text=f"Top: {metric}", fill="#111")

        y = margin + 24
        for s, v in items:
            flow = _ellipsize(s.key.label(), 60)
            canvas.create_text(margin, y + row_h / 2, anchor="w", text=flow, fill="#111")
            x0 = margin + label_w
            bw = (float(v) / vmax) * plot_w
            canvas.create_rectangle(x0, y + 2, x0 + bw, y + row_h - 2, fill="#ff7f0e", outline="")
            canvas.create_text(x0 + bw + 6, y + row_h / 2, anchor="w", text=_fmt_val(v), fill="#111")
            y += row_h

    def _plot_scatter(
        self,
        canvas: "tkinter.Canvas",
        pts: list[tuple[float, float, TCPSession]],
        *,
        y_metric: str,
    ) -> None:
        canvas.delete("all")
        if not pts:
            _canvas_note(canvas, "No sessions with required metrics (median RTT + Y).")
            return

        xs = [x for x, _y, _s in pts]
        ys = [y for _x, y, _s in pts]
        x_max = max(xs)
        y_max = max(ys)
        x_max = max(1e-6, float(x_max))
        y_max = max(1e-6, float(y_max))

        canvas.update_idletasks()
        w = max(10, int(canvas.winfo_width()))
        h = max(10, int(canvas.winfo_height()))
        margin = 55
        plot_w = max(1, w - 2 * margin)
        plot_h = max(1, h - 2 * margin)

        _draw_axes(canvas, w, h, margin, x_label="median RTT (ms)", y_label=y_metric)

        self._scatter_hover_points = []
        self._scatter_pick_points = []
        for x, y, s in pts:
            px = margin + (x / x_max) * plot_w
            py = (h - margin) - (y / y_max) * plot_h
            color = _score_color(s.metrics.quality_score)
            canvas.create_oval(px - 3, py - 3, px + 3, py + 3, fill=color, outline="")
            sess_label = s.key.label()
            label = f"{_ellipsize(sess_label, 80)}\nmedian_rtt={x:.1f}ms  {y_metric}={y:.3f}"
            if s.metrics.quality_score is not None:
                label += f"  score={s.metrics.quality_score}"
            self._scatter_hover_points.append((px, py, label))
            self._scatter_pick_points.append((px, py, sess_label))


    # ---------------- Search / export ----------------

    def _ensure_http_cache(self) -> list[HttpMessage]:
        if self.state.http_cache_all is not None:
            return self.state.http_cache_all
        sessions = self.state.active_sessions or []
        msgs = http_messages_for_sessions(sessions)
        self.state.http_cache_all = msgs
        return msgs

    def _ensure_security_cache(self) -> list[HttpSensitiveFinding]:
        if self.state.security_cache_all is not None:
            return self.state.security_cache_all
        msgs = self._ensure_http_cache()
        findings = analyze_http_security(msgs)
        self.state.security_cache_all = findings
        return findings

    def search_http(self) -> None:
        pattern = self.var_regex.get().strip()
        if not pattern:
            return
        try:
            rx = re.compile(pattern, flags=re.IGNORECASE)
        except re.error as exc:
            self._show_error("Invalid regex", exc)
            return

        msgs = self._ensure_http_cache()
        hits: list[HttpMessage] = []
        for m in msgs:
            hay = m.start_line + "\n" + "\n".join([f"{k}: {v}" for k, v in m.headers.items()])
            preview_text = m.body_preview.decode("iso-8859-1", errors="replace")
            hay += "\n" + preview_text
            if rx.search(hay):
                hits.append(m)
                if len(hits) >= 200:
                    break

        self.search_tree.delete(*self.search_tree.get_children())
        for idx, m in enumerate(hits, start=1):
            self.search_tree.insert(
                "",
                "end",
                iid=str(idx),
                tags=("odd",) if (idx % 2) else ("even",),
                values=(idx, m.session, m.direction, m.kind, _ellipsize(m.start_line, 180), m.body_len),
            )
        self.var_status.set(f"Search matches: {len(hits)} (of {len(msgs)})")

    def export_sessions_csv_dialog(self) -> None:
        if filedialog is None:
            return
        sessions = self.state.active_sessions
        if not sessions:
            return
        path = filedialog.asksaveasfilename(
            title="Export sessions CSV",
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        export_sessions_csv(path, sessions)
        self.var_status.set(f"Wrote {path}")

    def export_sessions_json_dialog(self) -> None:
        if filedialog is None:
            return
        sessions = self.state.active_sessions
        if not sessions:
            return
        path = filedialog.asksaveasfilename(
            title="Export sessions JSON",
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return
        export_sessions_json(path, sessions)
        self.var_status.set(f"Wrote {path}")

    def export_http_csv_dialog(self) -> None:
        if filedialog is None:
            return
        sessions = self.state.active_sessions
        if not sessions:
            return
        path = filedialog.asksaveasfilename(
            title="Export HTTP CSV",
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        msgs = self._ensure_http_cache()
        export_http_csv(path, msgs)
        self.var_status.set(f"Wrote {path}")

    def export_http_json_dialog(self) -> None:
        if filedialog is None:
            return
        sessions = self.state.active_sessions
        if not sessions:
            return
        path = filedialog.asksaveasfilename(
            title="Export HTTP JSON",
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return
        msgs = self._ensure_http_cache()
        export_http_json(path, msgs)
        self.var_status.set(f"Wrote {path}")

    def export_http_perf_csv_dialog(self) -> None:
        if filedialog is None:
            return
        if not self._perf_summaries:
            return
        path = filedialog.asksaveasfilename(
            title="Export HTTP perf summary CSV",
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        export_http_perf_csv(path, self._perf_summaries)
        self.var_status.set(f"Wrote {path}")

    def export_http_perf_json_dialog(self) -> None:
        if filedialog is None:
            return
        if not self._perf_summaries:
            return
        path = filedialog.asksaveasfilename(
            title="Export HTTP perf summary JSON",
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return
        export_http_perf_json(path, self._perf_summaries, self._perf_transactions)
        self.var_status.set(f"Wrote {path}")

    # ---------------- Analysis ----------------

    def show_analysis(self) -> None:
        sessions = self.state.active_sessions
        if not sessions:
            return

        def work():
            top_retr = sorted(sessions, key=lambda s: s.metrics.retransmit_bytes, reverse=True)[:15]
            top_miss = sorted(sessions, key=lambda s: s.metrics.missing_bytes, reverse=True)[:15]
            top_rtt = sorted(
                [s for s in sessions if s.metrics.median_rtt_s() is not None],
                key=lambda s: s.metrics.median_rtt_s() or 0.0,
                reverse=True,
            )[:15]
            return (top_retr, top_miss, top_rtt)

        self._run_bg("analysis", work)

    def _show_analysis_dialog(
        self, top_retr: list[TCPSession], top_miss: list[TCPSession], top_rtt: list[TCPSession]
    ) -> None:
        if messagebox is None:
            return

        def fmt(items: list[TCPSession], key: Callable[[TCPSession], str]) -> str:
            return "\n".join([f"- {key(s)}" for s in items]) if items else "- (none)"

        retr = fmt(top_retr, lambda s: f"{s.metrics.retransmit_bytes}B  {s.key.label()}")
        miss = fmt(top_miss, lambda s: f"{s.metrics.missing_bytes}B  {s.key.label()}")
        rtt = fmt(
            top_rtt,
            lambda s: f"{(s.metrics.median_rtt_s() or 0.0) * 1000.0:.2f}ms  {s.key.label()}",
        )
        messagebox.showinfo(
            "Top Analysis",
            f"Top Retransmit Bytes:\n{retr}\n\nTop Missing Bytes:\n{miss}\n\nTop Median RTT:\n{rtt}",
        )


def _ellipsize(s: str, max_len: int) -> str:
    if len(s) <= max_len:
        return s
    if max_len <= 1:
        return s[:max_len]
    if max_len <= 3:
        return s[:max_len]
    return s[: max_len - 3] + "..."


def _fmt_ms(x: float | None) -> str:
    if x is None:
        return ""
    return f"{float(x):.1f}"


def _is_none(x: object) -> bool:
    return x is None


def _parse_number(s: str) -> float | None:
    t = s.strip().replace(",", "")
    if not t:
        return None

    cleaned: list[str] = []
    for i, ch in enumerate(t):
        if ch.isdigit():
            cleaned.append(ch)
            continue
        if ch in "+-" and i == 0:
            cleaned.append(ch)
            continue
        if ch == ".":
            cleaned.append(ch)
            continue
        if cleaned:
            break
    num = "".join(cleaned)
    if num in ("", "+", "-", "+.", "-."):
        return None
    try:
        return float(num)
    except Exception:
        return None


_T = TypeVar("_T")


def _sort_none_last(items: list[_T], key: Callable[[_T], Any], *, reverse: bool) -> list[_T]:
    with_key: list[tuple[Any, _T]] = []
    none_items: list[_T] = []
    for it in items:
        v = key(it)
        if v is None:
            none_items.append(it)
        else:
            with_key.append((v, it))
    with_key.sort(key=lambda t: t[0], reverse=reverse)
    return [it for _v, it in with_key] + none_items

def _canvas_note(canvas: "tkinter.Canvas", text: str) -> None:
    canvas.create_text(10, 10, anchor="nw", text=text, fill="#111")


def _draw_axes(
    canvas: "tkinter.Canvas",
    w: int,
    h: int,
    margin: int,
    *,
    x_label: str,
    y_label: str,
) -> None:
    canvas.create_line(margin, h - margin, w - margin, h - margin, fill="#333")
    canvas.create_line(margin, margin, margin, h - margin, fill="#333")
    canvas.create_text(margin, margin - 14, anchor="nw", text=y_label, fill="#111")
    canvas.create_text(w - margin, h - margin + 10, anchor="ne", text=x_label, fill="#111")
    canvas.create_text(margin - 6, h - margin, anchor="e", text="0", fill="#111")
    canvas.create_text(margin, h - margin + 12, anchor="nw", text="0", fill="#111")


def _draw_corner_stats(
    canvas: "tkinter.Canvas", w: int, margin: int, *, stats: dict[str, str]
) -> None:
    lines = [f"{k}: {v}" for k, v in stats.items() if v]
    if not lines:
        return
    canvas.create_text(w - margin, margin, anchor="ne", text="\n".join(lines), fill="#111")


def _nearest_label(
    points: list[tuple[float, float, str]], x: float, y: float, *, radius: float
) -> str | None:
    if not points:
        return None
    r2 = float(radius) * float(radius)
    best: tuple[float, str] | None = None
    for px, py, label in points:
        dx = float(px) - x
        dy = float(py) - y
        d2 = dx * dx + dy * dy
        if d2 <= r2 and (best is None or d2 < best[0]):
            best = (d2, label)
    return None if best is None else best[1]


def _score_color(score: int | None) -> str:
    if score is None:
        return "#7f7f7f"
    s = max(0, min(100, int(score)))
    r = int(round(255 * (100 - s) / 100.0))
    g = int(round(200 * s / 100.0))
    b = 64
    return f"#{r:02x}{g:02x}{b:02x}"


def _fmt_val(v: float) -> str:
    x = float(v)
    ax = abs(x)
    if ax >= 1_000_000_000:
        return f"{x/1_000_000_000:.2f}G"
    if ax >= 1_000_000:
        return f"{x/1_000_000:.2f}M"
    if ax >= 1_000:
        return f"{x/1_000:.2f}K"
    if ax >= 100:
        return f"{x:.0f}"
    if ax >= 10:
        return f"{x:.1f}"
    return f"{x:.3f}"


def _direction_labels(sess: TCPSession) -> tuple[str, str]:
    try:
        cd = sess.ensure_client_direction(TCP_SYN, TCP_ACK)
    except Exception:
        cd = 0
    if cd == 0:
        return ("c->s (a->b)", "s->c (b->a)")
    return ("c->s (b->a)", "s->c (a->b)")


def _flags_to_str(flags: int) -> str:
    parts: list[str] = []
    if flags & TCP_SYN:
        parts.append("SYN")
    if flags & TCP_ACK:
        parts.append("ACK")
    if flags & TCP_FIN:
        parts.append("FIN")
    if flags & TCP_RST:
        parts.append("RST")
    if flags & TCP_PSH:
        parts.append("PSH")
    if flags & TCP_URG:
        parts.append("URG")
    if flags & TCP_ECE:
        parts.append("ECE")
    if flags & TCP_CWR:
        parts.append("CWR")
    return ",".join(parts) if parts else "-"


def _dpkt_available() -> bool:
    try:
        if __package__ in (None, ""):
            import speed.pcap as pcap_mod
        else:
            from . import pcap as pcap_mod  # type: ignore[assignment]
        return getattr(pcap_mod, "dpkt", None) is not None
    except Exception:
        return False


def _is_missing_dpkt_error(exc: Exception) -> bool:
    text = str(exc).lower()
    return ("dpkt is required" in text) or ("no module named 'dpkt'" in text)


if __name__ == "__main__":
    raise SystemExit(main())
