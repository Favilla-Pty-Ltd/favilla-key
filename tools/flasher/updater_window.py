"""The Favilla KEY Updater window, in the house style (favillakey.io, the iPhone app):
dark ground, brass #C9A45C, ink #F4F2EE, the Entropy Ember and the FAVILLA KEY
wordmark, Archivo for text and JetBrains Mono for the log (both shipped in assets/
and loaded privately on Windows, so nothing is installed on the PC).

Square corners throughout. Tracked capitals (step labels, buttons, badges) are drawn
on canvases one letter at a time, because Tk has no letter spacing. Every size is
given in pixels at 96 dpi and scaled for the screen (px()).

All the decisions (what may be written, refusals) stay in favilla_updater.py; this
file only draws and wires them up.
"""
import os
import re
import sys
import tempfile
import threading
import time

import favilla_updater as fu

C = dict(bg="#0E0D0C", card="#1A1817", line="#2A2725", brass="#C9A45C", brass_hi="#D8B771",
         brass_dim="#5C4A2C", edge="#4A3F2A", ink="#F4F2EE", grey="#A8A29A", faint="#6F6A64",
         good="#9CCBA0", good_edge="#2F4A33", bad="#F2A08A", bad_edge="#5A2E24", log="#090808",
         on_brass="#0E0D0C", off="#3A3633")
EMBER = [[0, 0, 1, 0, 0], [0, 2, 3, 2, 0], [1, 3, 4, 3, 1], [0, 2, 3, 2, 0], [0, 0, 1, 0, 0]]
EMBER_COL = ["#262626", "#5C4A2C", "#7A6238", "#C9A45C", "#F4F2EE"]
SUPPORT = "support@favillakey.io"
FONT_FILES = ["Archivo-300.ttf", "Archivo-400.ttf", "Archivo-600.ttf", "Archivo-700.ttf", "JetBrainsMono-400.ttf"]


def asset(name):
    return fu.resource(os.path.join("assets", name))


def load_fonts():
    """Windows: make the shipped fonts usable by this process only (FR_PRIVATE)."""
    if sys.platform != "win32":
        return
    import ctypes
    for f in FONT_FILES:
        p = asset(f)
        if os.path.isfile(p):
            try:
                ctypes.windll.gdi32.AddFontResourceExW(p, 0x10, 0)
            except Exception:
                pass


def dpi_aware():
    if sys.platform != "win32":
        return
    import ctypes
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def dark_title_bar(root):
    """Windows 10/11: a dark title bar to match (and the brand black on 11)."""
    if sys.platform != "win32":
        return
    import ctypes
    try:
        root.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        on = ctypes.c_int(1)
        for attr in (20, 19):   # DWMWA_USE_IMMERSIVE_DARK_MODE (newer, older builds)
            if ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(on), 4) == 0:
                break
        black = ctypes.c_int(0x000C0D0E)   # COLORREF is 0x00BBGGRR
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 35, ctypes.byref(black), 4)
    except Exception:
        pass


def fmt_secs(s):
    s = int(round(s))
    return "%d s" % s if s < 60 else "%d min %d s" % (s // 60, s % 60)


def main(demo=None):
    """demo: a name from DEMOS draws that state with sample data and no KEY (for screenshots)."""
    dpi_aware()
    load_fonts()
    import tkinter as tk
    import tkinter.font as tkfont
    from tkinter import filedialog, messagebox, ttk

    pubkey = fu.resource(fu.PUBKEY_NAME)
    has_key = os.path.isfile(pubkey) and "BEGIN PUBLIC KEY" in open(pubkey, encoding="ascii", errors="ignore").read()

    root = tk.Tk()
    root.withdraw()
    root.title(fu.APP_NAME)
    root.configure(bg=C["bg"])
    root.resizable(False, False)
    try:
        if sys.platform == "win32":
            root.iconbitmap(default=asset("ember.ico"))
        else:
            root.iconphoto(True, tk.PhotoImage(file=asset("ember.png")))
    except Exception:
        pass

    scale = root.winfo_fpixels("1i") / 96.0

    def px(n):
        return int(round(n * scale))

    fams = set(tkfont.families(root))

    def fam(want, fallback):
        return want if want in fams else fallback

    SANS = "Segoe UI" if sys.platform == "win32" else "DejaVu Sans"
    F_REG = fam("Favilla Archivo", SANS)
    F_LIGHT = fam("Favilla Archivo Light", F_REG)
    F_SEMI = fam("Favilla Archivo SemiBold", F_REG)
    F_MONO = fam("JetBrains Mono", "Consolas" if sys.platform == "win32" else "DejaVu Sans Mono")

    def font(family, size, bold=False):
        return tkfont.Font(root=root, family=family, size=-px(size), weight="bold" if bold else "normal")

    f_body = font(F_REG, 13)
    f_body_semi = font(F_SEMI, 13)
    f_small = font(F_REG, 12)
    f_label = font(F_SEMI, 11)
    f_btn = font(F_SEMI, 12)
    f_btn_big = font(F_SEMI, 13)
    f_badge = font(F_SEMI, 10)
    f_word = font(F_REG, 19, bold=True)
    f_word_key = font(F_LIGHT, 19)
    f_drop = font(F_REG, 15, bold=True)
    f_title = font(F_SEMI, 17)
    f_pct = font(F_REG, 30, bold=True)
    f_mono = font(F_MONO, 11)
    f_foot = font(F_REG, 11)
    f_foot_b = font(F_SEMI, 11)

    W = px(640)            # window width
    PAD = px(24)           # window side margin
    CPAD = px(16)          # card inner margin
    INNER = W - 2 * PAD - 2 * CPAD - 2   # text width inside a card

    # ---------------------------------------------------------- small widgets
    class Tracked(tk.Canvas):
        """Text with letter spacing. parts = [(text, colour)]; track in em."""

        def __init__(self, master, parts, fnt, track=0.16, bg=None, command=None):
            super().__init__(master, highlightthickness=0, bd=0, bg=bg or master["bg"])
            self.fnt, self.track, self.command = fnt, track, command
            self.set(parts)
            if command:
                self.configure(cursor="hand2")
                self.bind("<Button-1>", lambda e: self.command())

        def set(self, parts):
            if isinstance(parts, str):
                parts = [(parts, C["grey"])]
            self.delete("all")
            sp = self.fnt.cget("size")
            sp = abs(sp) if sp < 0 else sp * 96 / 72 * scale
            gap = sp * self.track
            x = 0
            h = self.fnt.metrics("linespace")
            for text, col in parts:
                for ch in text:
                    if ch != " ":
                        self.create_text(x, h / 2, text=ch, font=self.fnt, fill=col, anchor="w")
                    x += self.fnt.measure(ch) + gap
            self.configure(width=max(1, int(x - gap + 1)), height=h)

    class Btn(tk.Canvas):
        """A square button: kind 'outline' (brass line) or 'fill' (brass block)."""

        def __init__(self, master, text, command, kind="outline", width=None, height=34, fnt=None):
            super().__init__(master, highlightthickness=0, bd=0, bg=master["bg"], height=px(height),
                             width=width or 10, cursor="hand2")
            self.text, self.command, self.kind = text, command, kind
            self.fnt = fnt or f_btn
            self.enabled, self.hover, self.auto = True, False, width is None
            self.bind("<Enter>", lambda e: self._hov(True))
            self.bind("<Leave>", lambda e: self._hov(False))
            self.bind("<Button-1>", lambda e: self.command() if self.enabled else None)
            self.bind("<Configure>", lambda e: self.draw())
            if self.auto:
                self.configure(width=self._text_w() + px(32))
            self.draw()

        def _text_w(self):
            sp = abs(self.fnt.cget("size"))
            return int(sum(self.fnt.measure(c) for c in self.text) + sp * 0.14 * (len(self.text) - 1))

        def _hov(self, on):
            self.hover = on
            self.draw()

        def set_enabled(self, on):
            self.enabled = on
            self.configure(cursor="hand2" if on else "arrow")
            self.draw()

        def draw(self):
            self.delete("all")
            w, h = self.winfo_width(), self.winfo_height()
            if w < 5:
                w, h = int(self["width"]), int(self["height"])
            if self.kind == "fill":
                bgc = (C["brass_hi"] if self.hover else C["brass"]) if self.enabled else C["off"]
                fg = C["on_brass"] if self.enabled else C["faint"]
                self.create_rectangle(0, 0, w, h, fill=bgc, outline=bgc)
            else:
                line = (C["brass_hi"] if self.hover else C["brass"]) if self.enabled else C["line"]
                fg = line if self.enabled else C["faint"]
                if self.hover and self.enabled:
                    self.create_rectangle(0, 0, w, h, fill="#231F18", outline="")
                self.create_rectangle(0, 0, w - 1, h - 1, outline=line)
            sp = abs(self.fnt.cget("size"))
            x = (w - self._text_w()) / 2
            for ch in self.text:
                if ch != " ":
                    self.create_text(x, h / 2, text=ch, font=self.fnt, fill=fg, anchor="w")
                x += self.fnt.measure(ch) + sp * 0.14

    def tick(master, colour=None, size=12):
        c = tk.Canvas(master, width=px(size), height=px(size), highlightthickness=0, bd=0, bg=master["bg"])
        s = px(size)
        c.create_line(s * 0.12, s * 0.55, s * 0.4, s * 0.82, s * 0.9, s * 0.2, fill=colour or C["good"],
                      width=max(1.5, px(1.6)), capstyle="round", joinstyle="round")
        return c

    def ember(master, size):
        c = tk.Canvas(master, width=px(size), height=px(size), highlightthickness=0, bd=0, bg=master["bg"])
        u = px(size) / 100.0
        for r, row in enumerate(EMBER):
            for col, v in enumerate(row):
                x0, y0 = round((7 + col * 18) * u), round((7 + r * 18) * u)
                x1, y1 = round((21 + col * 18) * u), round((21 + r * 18) * u)
                c.create_rectangle(x0, y0, x1 - 1, y1 - 1, fill=EMBER_COL[v], outline="")
        return c

    class Bar(tk.Canvas):
        """6 px bar: set(p) for a percentage, spin() for 'working'."""

        def __init__(self, master):
            super().__init__(master, height=px(6), highlightthickness=0, bd=0, bg=C["line"])
            self.p, self.colour, self.spinning, self.phase = 0.0, C["brass"], False, 0.0
            self.bind("<Configure>", lambda e: self.draw())

        def set(self, p, colour=None):
            self.spinning = False
            self.p = max(0.0, min(100.0, p))
            self.colour = colour or C["brass"]
            self.draw()

        def spin(self):
            if not self.spinning:
                self.spinning = True
                self._step()

        def _step(self):
            if not self.spinning:
                return
            self.phase = (self.phase + 0.012) % 1.25
            self.draw()
            self.after(16, self._step)

        def draw(self):
            self.delete("all")
            w, h = self.winfo_width(), self.winfo_height()
            if self.spinning:
                x = (self.phase - 0.25) * w
                self.create_rectangle(max(0, x), 0, min(w, x + w * 0.25), h, fill=C["brass"], outline="")
            elif self.p > 0:
                self.create_rectangle(0, 0, w * self.p / 100.0, h, fill=self.colour, outline="")

    def label(master, text, fnt=None, fg=None, wrap=None, **kw):
        return tk.Label(master, text=text, font=fnt or f_body, fg=fg or C["grey"], bg=master["bg"],
                        justify="left", anchor="w", wraplength=wrap or 0, bd=0, padx=0, pady=0, **kw)

    class Card(tk.Frame):
        """A step card: number + name, a tick when done, CHANGE on the right, an
        accent edge on the left (brass while it is the step in hand, green when done
        last, red when it stopped)."""

        def __init__(self, master, num, name, on_change=None):
            super().__init__(master, bg=C["card"], highlightthickness=1, highlightbackground=C["line"],
                             highlightcolor=C["line"])
            self.edge = tk.Frame(self, bg=C["card"], width=px(3))
            self.edge.pack(side="left", fill="y")
            self.inner = tk.Frame(self, bg=C["card"])
            self.inner.pack(side="left", fill="both", expand=True, padx=(CPAD - px(3), CPAD), pady=px(14))
            top = tk.Frame(self.inner, bg=C["card"])
            top.pack(fill="x")
            Tracked(top, [(num + "  ", C["brass"]), (name, C["grey"])], f_label).pack(side="left")
            self.tk_ = tick(top)
            self.change = Tracked(top, [("CHANGE", C["brass"])], f_label, track=0.12, command=on_change) if on_change else None
            self.body = tk.Frame(self.inner, bg=C["card"])
            self.body.pack(fill="x", pady=(px(10), 0))

        def mark(self, done=False, change=False, accent=None):
            if done:
                self.tk_.pack(side="left", padx=(px(8), 0))
            else:
                self.tk_.pack_forget()
            if self.change is not None:
                if change:
                    self.change.pack(side="right")
                else:
                    self.change.pack_forget()
            border = {"brass": C["edge"], "good": C["good_edge"], "bad": C["bad_edge"]}.get(accent, C["line"])
            self.configure(highlightbackground=border, highlightcolor=border)
            self.edge.configure(bg={"brass": C["brass"], "good": C["good"], "bad": C["bad"]}.get(accent, C["card"]))

        def clear(self):
            for w in self.body.winfo_children():
                w.pack_forget()

    # ---------------------------------------------------------- state
    state = {"image": None, "path": None, "info": None, "release": False, "verified": False, "label": "",
             "drop": "", "ports": [], "port": "", "phase": "ready", "open1": False, "open2": True,
             "msg2": "", "fail": "", "t0": 0.0, "t_first": 0.0, "secs": 0.0, "checked": False,
             "verified_write": False, "details": False, "picked": False,
             "fetching": False}
    logs = []

    def ui(fn, *a):
        root.after(0, lambda: fn(*a))

    # ---------------------------------------------------------- layout
    outer = tk.Frame(root, bg=C["bg"])
    outer.pack(fill="both", expand=True, padx=PAD, pady=(px(22), px(16)))
    tk.Frame(outer, bg=C["bg"], width=W - 2 * PAD, height=0).pack()   # holds the width

    head = tk.Frame(outer, bg=C["bg"])
    head.pack(fill="x")
    lock = tk.Frame(head, bg=C["bg"])
    lock.pack(side="left")
    ember(lock, 30).pack(side="left")
    wm = tk.Frame(lock, bg=C["bg"])
    wm.pack(side="left", padx=(px(13), 0))
    Tracked(wm, [("FAVILLA", C["ink"])], f_word, track=0.02).pack(side="left")
    Tracked(wm, [("KEY", C["brass"])], f_word_key, track=0.18).pack(side="left", padx=(px(7), 0))
    chip = tk.Frame(head, bg=C["bg"])
    chip.pack(side="right")
    chip_dot = tk.Frame(chip, bg=C["faint"], width=px(7), height=px(7))
    chip_dot.pack(side="left", padx=(0, px(7)))
    chip_txt = Tracked(chip, [("NO KEY", C["faint"])], f_label, track=0.14)
    chip_txt.pack(side="left")

    label(outer, "Updates the KEY's firmware over USB. Your keys, PINs, vault and settings stay on the KEY.",
          wrap=W - 2 * PAD).pack(fill="x", pady=(px(14), px(18)))

    # ---- 01
    def open1():
        state["open1"] = True
        render()

    card1 = Card(outer, "01", "CONNECT THE KEY", on_change=open1)
    card1.pack(fill="x", pady=(0, px(10)))
    c1_help = tk.Text(card1.body, height=2, wrap="word", bg=C["card"], fg=C["grey"], font=f_body, bd=0,
                      highlightthickness=0, padx=0, pady=0, cursor="arrow", width=1, spacing2=px(2))
    c1_help.insert("end", "Plug the KEY in with a USB-C data cable. On the KEY open ")
    c1_help.insert("end", "Settings > Device > Flash mode", "b")
    c1_help.insert("end", " and press ENTER.")
    c1_help.tag_configure("b", foreground=C["ink"], font=f_body_semi)
    c1_help.configure(state="disabled")

    def fit_help():
        try:
            n = c1_help.count("1.0", "end", "displaylines")
            n = n[0] if isinstance(n, tuple) else n
            if n and int(c1_help["height"]) != n:
                c1_help.configure(height=n)
        except Exception:
            pass
    c1_help.bind("<Configure>", lambda e: fit_help())
    c1_row = tk.Frame(card1.body, bg=C["card"])
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("F.TCombobox", fieldbackground=C["bg"], background=C["card"], foreground=C["ink"],
                    arrowcolor=C["grey"], bordercolor=C["line"], lightcolor=C["bg"], darkcolor=C["bg"],
                    selectbackground=C["bg"], selectforeground=C["ink"], padding=(px(8), px(6)), arrowsize=px(12))
    style.map("F.TCombobox", fieldbackground=[("readonly", C["bg"])], foreground=[("readonly", C["ink"])],
              selectbackground=[("readonly", C["bg"])], selectforeground=[("readonly", C["ink"])],
              background=[("active", C["card"]), ("readonly", C["card"])], bordercolor=[("focus", C["brass_dim"])],
              arrowcolor=[("active", C["brass"])])
    root.option_add("*TCombobox*Listbox.background", C["card"])
    root.option_add("*TCombobox*Listbox.foreground", C["ink"])
    root.option_add("*TCombobox*Listbox.selectBackground", C["brass"])
    root.option_add("*TCombobox*Listbox.selectForeground", C["on_brass"])
    root.option_add("*TCombobox*Listbox.font", f_body)
    root.option_add("*TCombobox*Listbox.borderWidth", 0)
    port_var = tk.StringVar()
    port_box = ttk.Combobox(c1_row, textvariable=port_var, state="readonly", style="F.TCombobox", font=f_body)
    port_box.pack(side="left", fill="x", expand=True, padx=(0, px(8)))
    port_box.bind("<<ComboboxSelected>>", lambda e: (port_box.selection_clear(), pick_port()))
    Btn(c1_row, "REFRESH", lambda: refresh_ports(force_log=True)).pack(side="left")
    c1_sum = label(card1.body, "", fg=C["ink"])
    c1_wait = tk.Frame(card1.body, bg=C["card"])
    c1_wait_dot = tk.Frame(c1_wait, bg=C["faint"], width=px(7), height=px(7))
    c1_wait_dot.pack(side="left", padx=(0, px(10)))
    label(c1_wait, "Waiting for the KEY ...", fg=C["grey"]).pack(side="left")
    Btn(c1_wait, "REFRESH", lambda: refresh_ports(force_log=True)).pack(side="right")

    # ---- 02
    def open2():
        state["open2"] = True
        render()

    card2 = Card(outer, "02", "FIRMWARE", on_change=open2)
    card2.pack(fill="x", pady=(0, px(10)))
    src_var = tk.StringVar(value="latest")
    radios = []

    def radio(text, value):
        row = tk.Frame(card2.body, bg=C["card"], cursor="hand2")
        box = tk.Canvas(row, width=px(14), height=px(14), highlightthickness=0, bd=0, bg=C["card"])
        box.pack(side="left", padx=(0, px(10)))
        lab = label(row, text)
        lab.pack(side="left")

        def draw():
            on = src_var.get() == value
            box.delete("all")
            box.create_rectangle(0, 0, px(14) - 1, px(14) - 1, outline=C["brass"] if on else C["faint"])
            if on:
                box.create_rectangle(px(4), px(4), px(10) - 1, px(10) - 1, fill=C["brass"], outline="")
            lab.configure(fg=C["ink"] if on else C["grey"])

        for w in (row, box, lab):
            w.bind("<Button-1>", lambda e: (src_var.set(value), [r() for r in radios]))
        radios.append(draw)
        draw()
        return row

    c2_r1 = radio("Newest Favilla release (recommended)", "latest")
    c2_r2 = radio("A file I built or downloaded myself (advanced)", "file")
    c2_btnrow = tk.Frame(card2.body, bg=C["card"])
    c2_get = Btn(c2_btnrow, "GET FIRMWARE", lambda: threading.Thread(target=get_firmware, daemon=True).start())
    c2_get.pack(side="left")
    c2_busy = label(c2_btnrow, "", fnt=f_small)
    c2_busy.pack(side="left", padx=(px(12), 0))
    c2_msg = label(card2.body, "", fg=C["bad"], wrap=INNER)
    c2_line = tk.Frame(card2.body, bg=C["card"])
    c2_drop = label(c2_line, "", fnt=f_drop, fg=C["ink"])
    c2_drop.pack(side="left")
    c2_ver = label(c2_line, "", fnt=f_mono)
    c2_ver.pack(side="left", padx=(px(10), px(10)))
    c2_badge_wrap = tk.Frame(c2_line, bg=C["card"], highlightthickness=1, highlightbackground=C["brass_dim"])
    c2_badge = Tracked(c2_badge_wrap, "", f_badge, bg=C["card"])
    c2_badge.pack(padx=px(7), pady=px(3))
    c2_badge_wrap.pack(side="left")
    c2_note = label(card2.body, "", wrap=INNER)

    # ---- 03
    card3 = Card(outer, "03", "UPDATE")
    card3.pack(fill="x")
    c3_go = Btn(card3.body, "UPDATE THE KEY", lambda: threading.Thread(target=do_update, daemon=True).start(),
                kind="fill", width=INNER, height=40, fnt=f_btn_big)
    c3_hint = label(card3.body, "", fnt=f_small)
    c3_top = tk.Frame(card3.body, bg=C["card"])
    c3_title = label(c3_top, "", fnt=f_body, fg=C["ink"])
    c3_title.configure(font=font(F_REG, 14))
    c3_title.pack(side="left", anchor="s")
    c3_pct = label(c3_top, "", fnt=f_pct, fg=C["ink"])
    c3_pct.pack(side="right")
    c3_done = tk.Frame(card3.body, bg=C["card"])
    c3_tickbox = tk.Frame(c3_done, bg=C["card"], highlightthickness=1, highlightbackground=C["good"],
                          width=px(40), height=px(40))
    c3_tickbox.pack_propagate(False)
    c3_tickbox.pack(side="left", padx=(0, px(16)))
    tick(c3_tickbox, size=18).place(relx=0.5, rely=0.5, anchor="center")
    c3_dtext = tk.Frame(c3_done, bg=C["card"])
    c3_dtext.pack(side="left", fill="x")
    c3_dtitle = label(c3_dtext, "", fnt=f_title, fg=C["ink"])
    c3_dtitle.pack(anchor="w")
    c3_dsub = label(c3_dtext, "It restarts by itself. You can unplug it once its screen comes on.", wrap=INNER - px(60))
    c3_dsub.pack(anchor="w")
    c3_fail = label(card3.body, "", fg=C["bad"], wrap=INNER)
    c3_bar = Bar(card3.body)
    c3_sub = tk.Frame(card3.body, bg=C["card"])
    c3_sub_l = label(c3_sub, "", fnt=f_small)
    c3_sub_l.pack(side="left")
    c3_sub_r = label(c3_sub, "", fnt=f_small)
    c3_sub_r.pack(side="right")
    c3_again = Btn(card3.body, "TRY AGAIN", lambda: threading.Thread(target=do_update, daemon=True).start())
    c3_sep = tk.Frame(card3.body, bg=C["line"], height=1)
    c3_foot = tk.Frame(card3.body, bg=C["card"])
    c3_last = label(c3_foot, "", fnt=f_small)
    c3_last.pack(side="left")
    c3_det = Tracked(c3_foot, [("SHOW DETAILS", C["brass"])], f_label, track=0.12, bg=C["card"],
                     command=lambda: toggle_details())
    c3_det.pack(side="right")
    c3_copy = Tracked(c3_foot, [("COPY LOG", C["brass"])], f_label, track=0.12, bg=C["card"],
                      command=lambda: copy_log())

    logbox = tk.Text(outer, height=9, wrap="word", bg=C["log"], fg=C["grey"], font=f_mono, bd=0,
                     highlightthickness=1, highlightbackground=C["line"], padx=px(12), pady=px(10),
                     insertbackground=C["ink"], spacing2=px(3))
    logbox.configure(state="disabled")

    foot = tk.Frame(outer, bg=C["bg"])
    foot.pack(fill="x", pady=(px(14), 0))
    label(foot, SUPPORT, fnt=f_foot, fg=C["faint"]).pack(side="left")
    fr = tk.Frame(foot, bg=C["bg"])
    fr.pack(side="right")
    label(fr, "Updater ", fnt=f_foot, fg=C["faint"]).pack(side="left")
    label(fr, fu.APP_VERSION, fnt=f_foot_b, fg=C["grey"]).pack(side="left")

    # ---------------------------------------------------------- log
    def log(msg):
        msg = msg.rstrip()
        if not msg:
            return
        logs.append(msg)

        def put():
            logbox.configure(state="normal")
            logbox.insert("end", msg + "\n")
            logbox.see("end")
            logbox.configure(state="disabled")
            last = re.sub(r"\s*\[[=> ]*\].*$", "", msg.splitlines()[-1].strip())
            if state["phase"] != "done":
                c3_last.configure(text=last if len(last) <= 64 else last[:61] + "...")
        root.after(0, put)

    def toggle_details():
        state["details"] = not state["details"]
        c3_det.set([("HIDE DETAILS" if state["details"] else "SHOW DETAILS", C["brass"])])
        if state["details"]:
            logbox.pack(fill="x", pady=(px(10), 0), before=foot)
        else:
            logbox.pack_forget()

    def copy_log():
        root.clipboard_clear()
        root.clipboard_append("%s %s\n%s\n" % (fu.APP_NAME, fu.APP_VERSION, "\n".join(logs)))
        c3_copy.set([("COPIED", C["good"])])
        root.after(1500, lambda: c3_copy.set([("COPY LOG", C["brass"])]))

    # ---------------------------------------------------------- drawing the state
    def render():
        ports, ph = state["ports"], state["phase"]
        working = ph in ("checking", "writing")
        # header chip
        if ports:
            chip_dot.configure(bg=C["good"])
            chip_txt.set([("KEY CONNECTED", C["grey"])])
        else:
            chip_dot.configure(bg=C["faint"])
            chip_txt.set([("NO KEY", C["faint"])])
        # 01: folded once exactly one KEY is there, unless the owner opened it
        folded1 = bool(state["port"]) and not state["open1"] and (len(ports) == 1 or state["picked"])
        card1.clear()
        if folded1:
            c1_sum.configure(text="KEY found on %s" % state["port"])
            c1_sum.pack(anchor="w")
            card1.mark(done=True, change=not working)
        else:
            c1_help.pack(fill="x")
            (c1_row if ports else c1_wait).pack(fill="x", pady=(px(12), 0))
            card1.mark(done=False, change=False, accent=None if state["image"] or ports else "brass")
        # 02
        card2.clear()
        if state["image"] and not state["open2"]:
            c2_drop.configure(text=state["label"])
            c2_ver.configure(text=state["info"].version or "")
            if state["verified"]:
                c2_badge.set([("SIGNED BY FAVILLA", C["good"])])
                c2_badge_wrap.configure(highlightbackground=C["good_edge"])
            elif state["info"].signed:
                c2_badge.set([("SIGNED, NOT CHECKED", C["brass"])])
                c2_badge_wrap.configure(highlightbackground=C["brass_dim"])
            else:
                c2_badge.set([("DEV BUILD", C["brass"])])
                c2_badge_wrap.configure(highlightbackground=C["brass_dim"])
            c2_line.pack(anchor="w")
            first = "Checksum matches the release." if state["release"] else "Your own file, checked as a KEY app image."
            if state["verified"]:
                rest = " Signed by Favilla."
            elif state["info"].signed:
                rest = " Signed, but this copy cannot check the signature yet, so only a KEY without Secure Boot can take it."
            else:
                rest = " Unsigned, so only a KEY without Secure Boot can take it."
            c2_note.configure(text=first + rest)
            c2_note.pack(anchor="w", pady=(px(8), 0))
            card2.mark(done=True, change=not working)
        else:
            c2_r1.pack(anchor="w", pady=px(3))
            c2_r2.pack(anchor="w", pady=px(3))
            c2_btnrow.pack(anchor="w", pady=(px(12), 0))
            if state["msg2"]:
                c2_msg.configure(text=state["msg2"])
                c2_msg.pack(anchor="w", pady=(px(10), 0))
            card2.mark(done=False, change=False, accent="brass" if folded1 and not state["image"] else None)
        # 03
        card3.clear()
        ready = bool(state["port"] and state["image"])
        if ph == "ready":
            c3_go.set_enabled(ready)
            c3_go.pack(fill="x")
            c3_hint.configure(text="Writes the firmware only. Keep the KEY plugged in until it restarts." if ready
                              else "Get the firmware first." if state["port"]
                              else "Connect the KEY first." if state["image"]
                              else "Connect the KEY and get the firmware first.")
            c3_hint.pack(anchor="w", pady=(px(10), 0))
            card3.mark(accent="brass" if ready else None)
        elif working:
            c3_title.configure(text="Checking the KEY" if ph == "checking" else "Writing the firmware")
            c3_top.pack(fill="x")
            c3_bar.pack(fill="x", pady=(px(10), 0))
            c3_sub.pack(fill="x", pady=(px(8), 0))
            card3.mark(accent="brass")
        elif ph == "done":
            c3_dtitle.configure(text="The KEY is on %s" % (state["drop"] or "the new firmware"))
            c3_done.pack(fill="x")
            c3_bar.set(100, C["good"])
            c3_bar.pack(fill="x", pady=(px(14), 0))
            card3.mark(done=True, accent="good")
        elif ph == "failed":
            c3_fail.configure(text=state["fail"])
            c3_fail.pack(anchor="w")
            c3_again.pack(anchor="w", pady=(px(12), 0))
            card3.mark(accent="bad")
        # the line under step 3: latest log line, links
        c3_sep.pack(fill="x", pady=(px(12), 0))
        c3_foot.pack(fill="x", pady=(px(10), 0))
        c3_copy.pack_forget()
        if ph == "done":
            secs = state["secs"]
            c3_last.configure(text=("Written and verified in %s" if state["verified_write"] else "Written in %s") % fmt_secs(secs))
        if ph in ("done", "failed"):
            c3_copy.pack(side="right", padx=(0, px(20)))
        c2_get.set_enabled(not working and not state["fetching"])
        root.after(0, fit_help)

    # ---------------------------------------------------------- the KEY's port
    def pick_port():
        state["port"] = port_var.get().split("  ")[0].strip()
        state.update(picked=True, open1=False)
        render()

    def refresh_ports(force_log=False):
        try:
            ports = fu.key_ports()
        except Exception:
            ports = []
        names = [d for d, _ in ports]
        changed = names != [d for d, _ in state["ports"]]
        if changed and names and not state["ports"] and state["phase"] in ("done", "failed"):
            state["phase"] = "ready"
            c3_bar.set(0)
        state["ports"] = ports
        if changed or force_log:
            log("KEY ports found: %s" % (", ".join(names) or "none"))
            port_box["values"] = ["%s  %s" % (d, desc) for d, desc in ports]
            if state["port"] not in names:
                state["port"] = names[0] if names else ""
                state["picked"] = False
            if state["port"]:
                port_box.current(names.index(state["port"]))
            else:
                port_var.set("")
            if not names:
                state["open1"] = False
            render()

    def poll_ports():
        if state["phase"] not in ("checking", "writing"):
            refresh_ports()
        root.after(1500, poll_ports)

    # ---------------------------------------------------------- firmware
    def get_firmware():
        def busy_text(t):
            ui(lambda: c2_busy.configure(text=t))

        state.update(msg2="", fetching=True)
        ui(lambda: c2_get.set_enabled(False))
        try:
            if src_var.get() == "latest":
                busy_text("Fetching the newest release ...")
                log("Fetching the newest release from %s ..." % fu.RELEASES_REPO)
                tag, manifest, data = fu.latest_release()
                bad = fu.check_manifest(manifest, data)
                drop = str(manifest.get("drop", tag))
                label_ = "KEY %s" % drop
                release = True
                log("Release %s: drop %s, %d bytes" % (tag, drop, len(data)))
            else:
                path = []
                ui(lambda: path.append(filedialog.askopenfilename(
                    title="Choose a KEY firmware image", filetypes=[("Firmware image", "*.bin"), ("All files", "*.*")])))
                while not path:
                    time.sleep(0.05)
                if not path[0]:
                    return
                busy_text("Checking the file ...")
                data = open(path[0], "rb").read()
                bad, drop, label_, release = [], "", os.path.basename(path[0]), False
                log("Own file: %s, %d bytes" % (path[0], len(data)))
            info = fu.inspect_image(data)
            bad += info.problems
            fd, tmp = tempfile.mkstemp(suffix=".bin")
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            verified = False
            if info.signed and has_key:
                verified, _ = fu.verify_signature(tmp, pubkey)
            if release:
                bad += fu.release_signature_problems(info, has_key, verified)
            log("version %s, built %s" % (info.version or "?", info.date or "?"))
            log("sha256 %s" % info.sha256)
            log("Favilla signature: %s" % ("verified" if verified else "not signed" if not info.signed else
                                           "does NOT verify" if has_key else "not checked (no key built in yet)"))
            if release and not bad:
                log("Checksum matches the release manifest.")
            if bad:
                os.remove(tmp)
                state.update(image=None, path=None, info=None, msg2="Refused: " + "; ".join(bad) + ". Nothing will be written.")
                log("REFUSED: " + "; ".join(bad))
            else:
                state.update(image=data, path=tmp, info=info, verified=verified, label=label_, drop=drop,
                             release=release, open2=False)
                if state["phase"] in ("done", "failed"):
                    state["phase"] = "ready"
        except Exception as e:
            state.update(msg2="Could not get the firmware: %s" % e)
            log("Could not get the firmware: %s" % e)
        finally:
            state["fetching"] = False
            busy_text("")
            ui(render)

    # ---------------------------------------------------------- update
    def show_pct(p):
        now = time.time()
        if p > 0 and not state["t_first"]:
            state["t_first"], state["p_first"] = now, p

        def put():
            if state["phase"] != "writing":
                state["phase"] = "writing"
                render()
            c3_pct.configure(text="%d%%" % int(p))
            c3_bar.set(p)
            size = len(state["image"] or b"")
            c3_sub_r.configure(text="%.1f of %.1f MB" % (size * p / 100 / 1e6, size / 1e6))
            left = ""
            if state["t_first"] and p > state.get("p_first", 0) + 2 and p < 100:
                rate = (p - state["p_first"]) / (now - state["t_first"])
                if rate > 0:
                    left = " About %s left." % fmt_secs((100 - p) / rate)
            c3_sub_l.configure(text="Keep the KEY plugged in." + left)
        root.after(0, put)

    def fail(msg):
        state.update(phase="failed", fail=msg)
        ui(render)

    def do_update():
        port = state["port"]
        if not port or not state["image"]:
            return
        state.update(phase="checking", t0=time.time(), t_first=0.0, verified_write=False)

        def start():
            render()
            c3_pct.configure(text="")
            c3_sub_l.configure(text="Asking the KEY whether Secure Boot is on ...")
            c3_sub_r.configure(text="")
            c3_bar.spin()
        ui(start)
        log("Asking the KEY on %s about Secure Boot ..." % port)
        code, out, port, sb, fe = fu.security_info(port, log)
        if sb is None or fe is None:
            log(out)
            log("Could not read the KEY. Nothing was written.")
            return fail("Could not reach the KEY. Check the cable, and that the KEY shows "
                        "\"Ready to flash\" (Settings > Device > Flash mode). Nothing was written.")
        log("Secure Boot %s, flash encryption %s" % ("ON" if sb else "off", "ON" if fe else "off"))
        if fe:
            log("REFUSED: flash encryption is on. Nothing was written.")
            return fail("Refused: this KEY has flash encryption on, and this program never writes to an "
                        "encrypted KEY. Nothing was written.")
        if sb and not state["verified"]:
            log("REFUSED: Secure Boot on and the image is not verified as signed by Favilla. Nothing was written.")
            return fail("Refused: this KEY has Secure Boot on, and this firmware is not verified as signed by "
                        "Favilla, so the KEY would not start it. Nothing was written.")
        ok = []
        ui(lambda: ok.append(messagebox.askyesno(fu.APP_NAME, "Write %s to the KEY on %s?\n\nOnly the firmware is "
                                                  "replaced. Keep the KEY plugged in until it restarts." % (state["label"], port))))
        while not ok:
            time.sleep(0.05)
        if not ok[0]:
            log("Cancelled. Nothing was written.")
            state["phase"] = "ready"
            ui(lambda: (c3_bar.set(0), render()))
            return
        state["port"] = port
        log("Writing the firmware (the app only, at 0x%X) ..." % fu.APP_OFFSET)
        ui(lambda: c3_sub_l.configure(text="Starting the write ..."))
        t_write = time.time()
        code, out = fu.write_app(port, state["path"], sb, show_pct)
        log(out[-1500:])
        if code == 0:
            state.update(phase="done", secs=time.time() - t_write, verified_write="Hash of data verified" in out)
            log("Done. The KEY restarts on the new firmware.")
            ui(render)
        else:
            log("The write did not finish. The KEY's keys are untouched.")
            fail("The write did not finish. Your keys, PINs and vault are untouched: plug the KEY back in, "
                 "put it in Flash mode, and try again.")

    def start_over():
        state.update(phase="ready")
        c3_bar.set(0)
        render()

    # ---------------------------------------------------------- sample states (no KEY)
    def run_demo(name):
        info = fu.ImageInfo()
        info.version, info.signed, info.size = "efd62c96-dirty", False, 4781312
        state["ports"] = [("COM17", "USB Serial Device")] if name != "start" else []
        port_box["values"] = ["COM17  USB Serial Device"] if state["ports"] else []
        if state["ports"]:
            port_box.current(0)
            state["port"] = "COM17"
        for m in ("Fetching the newest release from %s ..." % fu.RELEASES_REPO, "Release key-11hp: drop 11hp, 4781312 bytes",
                  "Checksum matches the release manifest.", "Asking the KEY on COM17 about Secure Boot ...",
                  "Secure Boot off, flash encryption off", "Writing the firmware (the app only, at 0x10000) ...",
                  "Writing at 0x0015c000 [=============>               ]  46.0% 1334272/2900000 bytes..."):
            log(m)
        if name not in ("start", "connected"):
            state.update(image=b"\0" * 4781312, info=info, label="KEY 11hp", drop="11hp", release=True, open2=False)
        if name == "writing":
            state.update(phase="writing", t_first=time.time() - 20, p_first=5.0)
            render()
            show_pct(46.0)
        elif name == "done":
            state.update(phase="done", secs=72, verified_write=True)
            render()
        elif name == "failed":
            state.update(phase="failed", fail="Could not reach the KEY. Check the cable, and that the KEY shows "
                                              "\"Ready to flash\" (Settings > Device > Flash mode). Nothing was written.")
            render()
        elif name == "details":
            state.update(phase="done", secs=72, verified_write=True)
            render()
            toggle_details()
        else:
            render()

    # ---------------------------------------------------------- go
    if not has_key:
        log("Note: no Favilla public key is built into this copy yet. Releases are checked by their checksum, "
            "and only KEYs without Secure Boot (the dev units) can be updated.")
    if demo:
        run_demo(demo)
    else:
        refresh_ports(force_log=True)
        render()
        poll_ports()
    root.deiconify()
    dark_title_bar(root)
    root.mainloop()
