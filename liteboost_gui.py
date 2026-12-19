# -*- coding: utf-8 -*-
"""
LiteBoost GUI — окно с галочками: что разгрузить, а что оставить.

Показывает запущенные программы, которые можно разгружать (по rules.json).
Вы отмечаете галочками, что закрыть/заморозить, а кнопкой «Оставить» —
что не трогать никогда. Есть переключатель тёмной/светлой темы.
"""
import json
import os
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk

import psutil

import liteboost as lb

APP_TITLE = "LiteBoost — разгрузка системы"

STRATEGY_LABEL = {
    "close": "закрыть мягко (если не выйдет — заморозить)",
    "suspend": "заморозить (пауза, состояние сохраняется)",
}

THEMES = {
    "light": {
        "bg": "#f4f6fa", "surface": "#ffffff", "text": "#101828", "muted": "#667085",
        "accent": "#2563eb", "accent_hover": "#1d4ed8", "accent_text": "#ffffff",
        "border": "#d0d5dd", "head_bg": "#eaecf0", "head_text": "#344054",
        "select": "#dbeafe", "off": "#98a2b3", "frozen": "#175cd3", "btn": "#ffffff",
        "btn_text": "#101828", "log_bg": "#ffffff", "log_text": "#101828",
    },
    "dark": {
        "bg": "#12141a", "surface": "#1b1e27", "text": "#e6e8ee", "muted": "#98a2b3",
        "accent": "#3b82f6", "accent_hover": "#2563eb", "accent_text": "#ffffff",
        "border": "#2c3140", "head_bg": "#252a37", "head_text": "#c9d0de",
        "select": "#26324a", "off": "#5a6273", "frozen": "#7cb2ff", "btn": "#252a37",
        "btn_text": "#e6e8ee", "log_bg": "#161922", "log_text": "#d5d9e2",
    },
}


def resources_dir():
    """Папка, где лежат rules.json и state.json (рядом с .exe / скриптом)."""
    here = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else os.path.dirname(os.path.abspath(__file__))
    for d in (here, os.path.join(here, "data"), os.path.join(os.path.dirname(here), "data")):
        if os.path.exists(os.path.join(d, "rules.json")):
            return d
    return here


def _ensure_stdio():
    """В собранном .exe без консоли (--windowed) подменяем потоки, чтобы
    print() внутри liteboost.py нигде не падал."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


class LiteBoostApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1080x700")
        self.minsize(900, 600)
        self.events = queue.Queue()
        self.busy = False
        self.items = []
        self._checked = {}
        self._set_paths(resources_dir())
        self.theme_name = self._load_theme()
        self.c = THEMES[self.theme_name]
        self.configure(bg=self.c["bg"])
        self._build_style()
        self._build_ui()
        self.refresh()
        self.after(120, self._pump)

    def _set_paths(self, folder):
        lb.RULES_PATH = os.path.join(folder, "rules.json")
        lb.STATE_PATH = os.path.join(folder, "state.json")
        lb.LOG_PATH = os.path.join(folder, "liteboost.log")
        self.settings_path = os.path.join(folder, "settings.json")

    def _load_theme(self):
        try:
            with open(self.settings_path, encoding="utf-8") as f:
                name = json.load(f).get("theme", "light")
            return name if name in THEMES else "light"
        except Exception:
            return "light"

    def _save_theme(self):
        try:
            data = {}
            if os.path.exists(self.settings_path):
                with open(self.settings_path, encoding="utf-8") as f:
                    data = json.load(f) or {}
            data["theme"] = self.theme_name
            with open(self.settings_path, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    # ------------------------------------------------------------ оформление
    def _build_style(self):
        c = self.c
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        self.configure(bg=c["bg"])
        style.configure("TFrame", background=c["bg"])
        style.configure("TButton", padding=(10, 6), font=("Segoe UI", 10),
                        background=c["btn"], foreground=c["btn_text"],
                        bordercolor=c["border"], focuscolor=c["accent"], relief="flat")
        style.map("TButton",
                  background=[("disabled", c["border"]), ("active", c["select"]), ("pressed", c["select"])],
                  foreground=[("disabled", c["muted"])],
                  bordercolor=[("active", c["accent"])])
        style.configure("Accent.TButton", padding=(14, 8), font=("Segoe UI Semibold", 10),
                        background=c["accent"], foreground=c["accent_text"], bordercolor=c["accent"])
        style.map("Accent.TButton",
                  background=[("disabled", c["border"]), ("active", c["accent_hover"]), ("pressed", c["accent_hover"])],
                  foreground=[("disabled", c["muted"])])
        style.configure("TLabel", font=("Segoe UI", 10), background=c["bg"], foreground=c["text"])
        style.configure("Muted.TLabel", font=("Segoe UI", 9), foreground=c["muted"], background=c["bg"])
        style.configure("Title.TLabel", font=("Segoe UI Semibold", 14), background=c["bg"], foreground=c["text"])
        style.configure("Treeview", rowheight=28, font=("Segoe UI", 10),
                        background=c["surface"], fieldbackground=c["surface"], foreground=c["text"],
                        bordercolor=c["border"], borderwidth=1)
        style.map("Treeview", background=[("selected", c["select"])], foreground=[("selected", c["text"])])
        style.configure("Treeview.Heading", font=("Segoe UI Semibold", 9),
                        background=c["head_bg"], foreground=c["head_text"], relief="flat")
        style.map("Treeview.Heading", background=[("active", c["select"])])
        style.configure("Vertical.TScrollbar", background=c["btn"], troughcolor=c["bg"],
                        bordercolor=c["bg"], arrowcolor=c["muted"])

    def _build_ui(self):
        c = self.c
        head = ttk.Frame(self)
        head.pack(fill="x", padx=14, pady=(12, 2))
        ttk.Label(head, text="LiteBoost — что разгрузить?", style="Title.TLabel").pack(side="left")
        self.btn_theme = ttk.Button(head, text=self._theme_button_text(), command=self.toggle_theme)
        self.btn_theme.pack(side="right")
        self.lbl_res = ttk.Label(head, text="", style="Muted.TLabel")
        self.lbl_res.pack(side="right", padx=(0, 10))

        ttk.Label(
            self,
            text="Отметьте программы, которые хотите закрыть или заморозить, и нажмите «Разгрузить выбранное». "
                 "Кнопка «Оставить» снимает галочку и больше не предлагает эту программу. "
                 "Системные процессы, антивирус и список «не трогать» из rules.json защищены — их тронуть нельзя.",
            style="Muted.TLabel", wraplength=1040, justify="left",
        ).pack(anchor="w", padx=14, pady=(0, 6))

        # ---- таблица
        frame = ttk.Frame(self)
        frame.pack(fill="both", expand=True, padx=14, pady=4)
        cols = ("check", "name", "pid", "mem", "strategy", "reason")
        self.tree = ttk.Treeview(frame, columns=cols, show="headings", selectmode="extended")
        self.tree.heading("check", text="☑")
        self.tree.heading("name", text="Программа")
        self.tree.heading("pid", text="PID")
        self.tree.heading("mem", text="Память")
        self.tree.heading("strategy", text="Что сделает")
        self.tree.heading("reason", text="Почему можно / почему нельзя")
        self.tree.column("check", width=44, anchor="center", stretch=False)
        self.tree.column("name", width=220, anchor="w")
        self.tree.column("pid", width=72, anchor="e", stretch=False)
        self.tree.column("mem", width=92, anchor="e", stretch=False)
        self.tree.column("strategy", width=270, anchor="w")
        self.tree.column("reason", width=330, anchor="w")
        vsb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.tree.bind("<Button-1>", self._on_click)
        self.tree.bind("<space>", self._on_space)
        self._apply_tag_colors()

        # ---- сводка и журнал
        self.lbl_sum = ttk.Label(self, text="", style="TLabel")
        self.lbl_sum.pack(anchor="w", padx=14, pady=(6, 0))
        logf = ttk.Frame(self)
        logf.pack(fill="x", padx=14, pady=(2, 4))
        self.txt_log = tk.Text(logf, height=7, font=("Consolas", 9), bg=c["log_bg"], fg=c["log_text"],
                               insertbackground=c["text"], bd=1, relief="solid", wrap="word", state="disabled",
                               highlightthickness=1, highlightbackground=c["border"])
        self.txt_log.pack(fill="x")

        # ---- кнопки
        btns = ttk.Frame(self)
        btns.pack(fill="x", padx=14, pady=(6, 4))
        self.btn_boost = ttk.Button(btns, text="Разгрузить выбранное", style="Accent.TButton",
                                    command=self.on_boost)
        self.btn_boost.pack(side="left")
        ttk.Button(btns, text="Обновить список", command=self.refresh).pack(side="left", padx=(8, 0))
        ttk.Button(btns, text="Отметить всё", command=self.on_check_all).pack(side="left", padx=(8, 0))
        ttk.Button(btns, text="Снять всё", command=self.on_uncheck_all).pack(side="left", padx=(8, 0))
        ttk.Button(btns, text="Вернуть всё как было", command=self.on_restore).pack(side="right")
        ttk.Button(btns, text="Оставить (не трогать)", command=self.on_leave).pack(side="right", padx=(0, 8))
        self.status = ttk.Label(self, text="Готово", style="Muted.TLabel")
        self.status.pack(anchor="w", padx=14, pady=(0, 8))

    def _apply_tag_colors(self):
        c = self.c
        self.tree.tag_configure("off", foreground=c["off"])
        self.tree.tag_configure("can", foreground=c["text"])
        self.tree.tag_configure("frozen", foreground=c["frozen"])
        self.tree.tag_configure("left", foreground=c["muted"])

    def _theme_button_text(self):
        return "☀ Светлая тема" if self.theme_name == "dark" else "☾ Тёмная тема"

    def toggle_theme(self):
        self.theme_name = "dark" if self.theme_name == "light" else "light"
        self.c = THEMES[self.theme_name]
        self._save_theme()
        self._build_style()
        self.btn_theme.config(text=self._theme_button_text())
        c = self.c
        self.txt_log.configure(bg=c["log_bg"], fg=c["log_text"], highlightbackground=c["border"],
                               insertbackground=c["text"])
        self._apply_tag_colors()
        self._repaint_all()

    def _repaint_all(self):
        for i in range(len(self.items)):
            self.tree.item(str(i), values=self._row_values(i), tags=(self._row_tag(self.items[i]),))

    # ------------------------------------------------------------ данные
    def _collect(self):
        rules = lb.load_rules()
        infos = [i for i in (lb.process_info(p) for p in psutil.process_iter()) if i]
        match = {c[0]["pid"]: c for c in lb.match_procs(rules, infos)}
        sup = lb.already_suspended_pids()
        left = lb.left_pids()
        items = []
        for pi in sorted(infos, key=lambda x: x["mem"], reverse=True):
            if pi["pid"] in sup:
                items.append({"info": pi, "can": False, "rule": None,
                              "reason": "уже заморожен LiteBoost", "strategy": "suspend",
                              "frozen": True, "left": False})
                continue
            if pi["pid"] in match:
                _, rule, reason = match[pi["pid"]]
                if pi["pid"] in left:
                    items.append({"info": pi, "can": False, "rule": rule,
                                  "reason": "вы просили оставить", "strategy": rule.get("strategy", "close"),
                                  "frozen": False, "left": True})
                else:
                    items.append({"info": pi, "can": True, "rule": rule, "reason": reason,
                                  "strategy": rule.get("strategy", "close"),
                                  "frozen": False, "left": False})
                continue
            if self._in_rules(pi, rules):
                why = self._why_not(pi, rules, infos)
                items.append({"info": pi, "can": False, "rule": None, "reason": why,
                              "strategy": "", "frozen": False, "left": False})
        return items

    @staticmethod
    def _in_rules(pi, rules):
        nm = lb.norm(pi["name"])
        for r in rules.get("rules", []):
            if r.get("enabled", True) and nm in [lb.norm(n) for n in r.get("names", [])]:
                return True
        return False

    def _why_not(self, pi, rules, infos):
        if lb.is_protected(pi):
            return "защищённый процесс"
        for r in rules.get("rules", []):
            nm = lb.norm(pi["name"])
            if not r.get("enabled", True) or nm not in [lb.norm(n) for n in r.get("names", [])]:
                continue
            names = [lb.norm(n) for n in r.get("names", [])]
            total = sum(p["mem"] for p in infos if lb.norm(p["name"]) in names)
            if pi["mem"] < (r.get("min_mem_mb", 0) or 0) * 1048576 and total < (r.get("min_mem_mb", 0) or 0) * 1048576:
                return f"мало памяти (< {r.get('min_mem_mb')} МБ)"
            if r.get("single_main_process"):
                same = [p for p in infos if lb.norm(p["name"]) == nm]
                main = lb.pick_main_process(same, r)
                if main is None or main["pid"] != pi["pid"]:
                    return "служебный процесс — уйдёт вместе с главным"
            if r.get("cmdline_contains") and r["cmdline_contains"].lower() not in pi["cmdline"]:
                return "не совпала командная строка"
            if r.get("cmdline_not_contains") and r["cmdline_not_contains"].lower() in pi["cmdline"]:
                return "подходит под исключение"
            if r.get("skip_foreground", True) and lb.is_foreground_pid(pi["pid"]):
                return "окно сейчас активно — не трогаю"
        return "не подходит под правило"

    # ------------------------------------------------------------ отрисовка
    def refresh(self):
        self.set_status("Сканирую процессы…")
        self.update_idletasks()
        try:
            items = self._collect()
        except Exception as e:
            messagebox.showerror(APP_TITLE, f"Не удалось прочитать список процессов:\n{e}")
            return
        self.items = items
        self.tree.delete(*self.tree.get_children())
        self._checked = {}
        for i, it in enumerate(items):
            can = it["can"] and not it["left"]
            self._checked[i] = bool(can and it["strategy"] == "close")
            self.tree.insert("", "end", iid=str(i), values=self._row_values(i), tags=(self._row_tag(it),))
        self._update_summary()
        self.set_status("Готово")
        self._update_resources()

    def _row_tag(self, it):
        if it["frozen"]:
            return "frozen"
        if it["can"]:
            return "can"
        return "left" if it.get("left") else "off"

    def _row_values(self, idx):
        it = self.items[idx]
        pi = it["info"]
        if it["frozen"]:
            check = "⏸"
        elif it["left"] or not it["can"]:
            check = "—"
        else:
            check = "☑" if self._checked.get(idx) else "☐"
        strat = STRATEGY_LABEL.get(it["strategy"], "") if it["can"] else ""
        return (check, pi["name"], pi["pid"], lb.mb(pi["mem"]), strat, it["reason"])

    def _update_summary(self):
        sel = [self.items[i] for i, v in self._checked.items() if v]
        total = sum(it["info"]["mem"] for it in sel)
        can_total = sum(it["info"]["mem"] for it in self.items if (it["can"] and not it["left"]) or it["frozen"])
        if sel:
            self.lbl_sum.config(text=f"Отмечено: {len(sel)}  ·  освободится ~{lb.mb(total)}  ·  "
                                     f"всего можно разгрузить ~{lb.mb(can_total)}")
        else:
            self.lbl_sum.config(text="Галочек нет. Отметьте программы (клик по квадратику или пробел) "
                                     "или нажмите «Отметить всё».")
        self.btn_boost.config(state="disabled" if self.busy else "normal")

    def _update_resources(self):
        try:
            vm = psutil.virtual_memory()
            self.lbl_res.config(text=f"RAM занято {vm.percent:.0f}% · свободно {vm.available / 2**30:.2f} ГБ")
        except Exception:
            pass

    def set_status(self, text):
        self.status.config(text=text)

    def _log(self, text):
        self.txt_log.configure(state="normal")
        self.txt_log.insert("end", time.strftime("%H:%M:%S  ") + text + "\n")
        self.txt_log.see("end")
        self.txt_log.configure(state="disabled")

    # ------------------------------------------------------------ события
    def _row_at(self, event):
        row = self.tree.identify_row(event.y)
        if not row:
            return None
        col = self.tree.identify_column(event.x)
        return row, col

    def _on_click(self, event):
        hit = self._row_at(event)
        if not hit:
            return
        row, col = hit
        if col in ("#1", "#5"):
            self._toggle(int(row))
            return "break"

    def _on_space(self, event):
        for row in self.tree.selection():
            self._toggle(int(row))

    def _toggle(self, idx):
        it = self.items[idx]
        if self.busy:
            return
        if it["frozen"]:
            self.set_status("Процесс уже заморожен — вернуть его можно кнопкой «Вернуть всё как было».")
            return
        if not it["can"]:
            if it.get("left"):
                it["left"] = False
                it["can"] = True
            else:
                self.set_status(f"{it['info']['name']} не трогаю: {it['reason']}.")
                return
        self._checked[idx] = not self._checked.get(idx)
        self.tree.item(str(idx), values=self._row_values(idx), tags=(self._row_tag(it),))
        self._update_summary()

    def on_check_all(self):
        for i, it in enumerate(self.items):
            if it["can"] and not it["left"] and it["strategy"] == "close":
                self._checked[i] = True
                self.tree.item(str(i), values=self._row_values(i), tags=(self._row_tag(it),))
        self._update_summary()

    def on_uncheck_all(self):
        for i in self._checked:
            self._checked[i] = False
        self._repaint_all()
        self._update_summary()

    def on_leave(self):
        """Снять галочки с выделенных и запомнить их как «оставить»."""
        if self.busy:
            return
        rows = [int(r) for r in self.tree.selection()]
        # если ничего не выделено — берём все отмеченные галочками
        if not rows:
            rows = [i for i, v in self._checked.items() if v]
        pids = [self.items[i]["info"]["pid"] for i in rows if self.items[i]["can"]]
        if not pids:
            messagebox.showinfo(APP_TITLE, "Выделите строки (или отметьте галочки), которые нужно оставить.")
            return
        if not self.tree.selection():
            ans = messagebox.askyesno(
                APP_TITLE, f"Ничего не выделено. Пометить «оставить» все отмеченные галочками "
                           f"программы ({len(pids)} шт.)?")
            if not ans:
                return
        lb.mark_left(pids)
        for i in rows:
            it = self.items[i]
            if it["can"]:
                it["can"] = False
                it["left"] = True
                it["reason"] = "вы просили оставить"
                self._checked[i] = False
                self.tree.item(str(i), values=self._row_values(i), tags=(self._row_tag(it),))
        self._update_summary()
        self.set_status(f"Оставлено без разгрузки: {len(pids)}. Эти программы больше не предлагаются.")

    # ------------------------------------------------------------ действия
    def on_boost(self):
        if self.busy:
            return
        sel = [self.items[i] for i, v in self._checked.items() if v]
        if not sel:
            messagebox.showinfo(APP_TITLE, "Ничего не отмечено. Поставьте галочки у программ, которые можно разгрузить.")
            return
        pids = {it["info"]["pid"] for it in sel}
        self.busy = True
        self.btn_boost.config(state="disabled")
        self.set_status(f"Разгружаю {len(pids)} программ(ы)…")
        threading.Thread(target=self._worker_boost, args=(pids,), daemon=True).start()

    def _worker_boost(self, pids):
        try:
            actions, freed, _ = lb.boost(True, 0, pids)
            self.events.put(("boost_done", actions, freed))
        except Exception as e:  # noqa: BLE001
            self.events.put(("error", str(e), None))

    def on_restore(self):
        if self.busy:
            return
        self.busy = True
        self.btn_boost.config(state="disabled")
        self.set_status("Возвращаю всё как было…")
        threading.Thread(target=self._worker_restore, daemon=True).start()

    def _worker_restore(self):
        try:
            resumed, gone, failed = lb.restore(relaunch=True)
            state = lb.load_state()
            state["left"] = {}
            lb.save_state(state)
            self.events.put(("restore_done", (resumed, gone, failed), None))
        except Exception as e:  # noqa: BLE001
            self.events.put(("error", str(e), None))

    def _pump(self):
        try:
            while True:
                kind, a, b = self.events.get_nowait()
                if kind == "boost_done":
                    self.busy = False
                    for status, label in a:
                        self._log(f"[{status}] {label}")
                    if a:
                        self._log(f"Итого освобождено примерно {lb.mb(b)}. "
                                  f"Вернуть как было — кнопка «Вернуть всё как было».")
                    else:
                        self._log("Ничего не изменилось: выбранные процессы уже не требуют разгрузки.")
                    self.refresh()
                elif kind == "restore_done":
                    self.busy = False
                    resumed, gone, failed = a
                    self._log(f"Возвращено: возобновлено {resumed}, уже закрыто {gone}, ошибок {failed}.")
                    self.refresh()
                elif kind == "error":
                    self.busy = False
                    self._log(f"Ошибка: {a}")
                    messagebox.showerror(APP_TITLE, f"Ошибка:\n{a}")
                    self.refresh()
        except queue.Empty:
            pass
        self._update_resources()
        self.after(150, self._pump)


def main():
    _ensure_stdio()
    app = LiteBoostApp()
    app.mainloop()


if __name__ == "__main__":
    main()
