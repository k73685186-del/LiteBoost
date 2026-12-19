# -*- coding: utf-8 -*-
"""
LiteBoost — безопасная разгрузка Windows.

Идея: не «убивать всё подряд», а временно останавливать только фоновые
программы, которые всё равно вернутся (мессенджеры, лаунчеры, утилиты в трее).
Закрытие — мягкое (как крестик), а если программа не закрывается, она
замораживается (suspend), а не убивается: состояние не теряется,
и её можно вернуть командой restore.

Команды:
    python liteboost.py status          — что сейчас ест память/CPU
    python liteboost.py scan            — кого можно разгрузить (без действий)
    python liteboost.py boost           — разгрузить систему (по умолчанию dry-run)
    python liteboost.py boost --apply   — реально применить
    python liteboost.py restore         — вернуть всё как было
    python liteboost.py watch           — следить и разгружать при нехватке RAM
"""
import argparse
import ctypes
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import psutil

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

__version__ = "2.0.0"

HERE = Path(__file__).resolve().parent
RULES_PATH = HERE / "rules.json"
STATE_PATH = HERE / "state.json"
LOG_PATH = HERE / "liteboost.log"

# Процессы, которые нельзя трогать никогда (имя образа в нижнем регистре).
HARD_PROTECTED = {
    "system", "system idle process", "registry", "memory compression", "smss.exe",
    "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "lsaiso.exe", "fontdrvhost.exe", "dwm.exe", "sihost.exe", "taskhostw.exe",
    "ctfmon.exe", "explorer.exe", "shellexperiencehost.exe", "startmenuexperiencehost.exe",
    "searchhost.exe", "searchapp.exe", "runtimebroker.exe", "applicationframehost.exe",
    "textinputhost.exe", "securityhealthsystray.exe", "securityhealthservice.exe",
    "msmpeng.exe", "nissrv.exe", "audiodg.exe", "conhost.exe",
    "cmd.exe", "powershell.exe", "pwsh.exe", "windowsterminal.exe", "openconsole.exe",
    "taskmgr.exe", "winstore.app.exe", "lockapp.exe", "logonui.exe", "consent.exe",
    # searchindexer.exe, spoolsv.exe, widgets.exe, phoneexperiencehost.exe и т.п.
    # намеренно НЕ здесь: их можно заморозить по правилу «Системные, но необязательные»
    # (strategy=suspend, allow_system=true) — они перезапускаются/возобновляются.
    "userinit.exe", "sppsvc.exe", "wuauclt.exe", "msiexec.exe", "trustedinstaller.exe",
    "tiworker.exe", "svchost.exe", "msedgewebview2.exe",
    # защищённые программы пользователя (не закрывать и не замораживать)
    "windhawk.exe", "windhawk64.exe", "explorer.exe", "systemsettings.exe",
}
# Подстроки имён, которые не трогаем никогда. Это значение по умолчанию;
# рабочий список берётся из rules.json -> "never_touch" (если ключ есть).
PROTECTED_SUBSTRINGS = ("python", "crashhandler", "crashreport", "werfault", "antivirus",
                        "defender", "kaspersky", "drweb", "eset", "avast", "nvidia",
                        "klever", "windhawk", "sharex", "astra", "opencode", "node")
# «Системные» каталоги: процессы оттуда не трогаем, если у правила нет
# "allow_system": true. Program Files сюда НЕ входят намеренно — там живут
# обычные пользовательские программы (Steam, Discord, браузеры и т.д.).
SYSTEM_DIRS = ("c:\\windows\\", "c:\\programdata\\")
_never_touch_cache = {"stamp": None, "value": None}


def never_touch():
    """Список защищённых подстрок из rules.json["never_touch"] (с кэшем по mtime)."""
    try:
        path = Path(RULES_PATH)
        stamp = path.stat().st_mtime
        if _never_touch_cache["stamp"] != stamp:
            data = json.loads(path.read_text(encoding="utf-8"))
            value = data.get("never_touch")
            _never_touch_cache["value"] = tuple(s.lower() for s in value) if value is not None else None
            _never_touch_cache["stamp"] = stamp
    except Exception:
        pass
    value = _never_touch_cache["value"]
    return value if value is not None else PROTECTED_SUBSTRINGS


# ------------------------------------------------------------------ утилиты
def norm(name):
    n = (name or "").lower()
    return n[:-4] if n.endswith(".exe") else n


def log(msg):
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + msg
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass
    if os.environ.get("LITEBOOST_QUIET") != "1":
        print(msg)


def mb(n):
    return f"{n / 1048576:.0f} МБ"


# ------------------------------------------------------------------ правила
def load_rules():
    with open(RULES_PATH, encoding="utf-8") as f:
        return json.load(f)


def process_info(proc):
    try:
        with proc.oneshot():
            name = proc.name()
            exe = (proc.exe() or "").lower()
            cmd = " ".join(proc.cmdline()).lower()
            return {
                "pid": proc.pid,
                "name": name,
                "exe": exe,
                "cmdline": cmd,
                "mem": proc.memory_info().rss,
                "user": (proc.username() or "").lower(),
                "username_raw": proc.username() or "",
                "create_time": proc.create_time(),
                "status": proc.status(),
                "ppid": proc.ppid(),
            }
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return None


def hard_protected(info):
    """Абсолютная защита: системные ядра, службы, антивирусы, сам LiteBoost и
    всё из rules.json["never_touch"]. Не снимается никакими правилами."""
    name = norm(info["name"])
    if not name or info["pid"] in (0, 4, os.getpid(), os.getppid()):
        return True
    if info["name"].lower() in HARD_PROTECTED or name in HARD_PROTECTED:
        return True
    if name in ("liteboost", "liteboost_gui"):
        return True
    if any(s in name for s in never_touch()):
        return True
    return False


def is_protected(info):
    """Системные процессы и защищённые программы трогать нельзя никогда.
    Правило с "allow_system": true может снять только «системность»
    (служба/SYSTEM/Program Files), но не hard_protected()."""
    if hard_protected(info):
        return True
    if info["user"].endswith(("system", "local service", "network service")):
        return True
    if info["exe"] and any(info["exe"].startswith(p) for p in SYSTEM_DIRS):
        return True
    return False


def is_foreground_pid(pid):
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return False
        fg_pid = ctypes.c_ulong()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(fg_pid))
        if fg_pid.value == pid:
            return True
        try:
            p = psutil.Process(fg_pid.value)
            return p.ppid() == pid and p.parent() is not None
        except Exception:
            return False
    except Exception:
        return False


def pick_main_process(cands, rule):
    """Главный процесс приложения среди нескольких экземпляров.
    Для браузеров это процесс без служебных флагов в командной строке
    (--type=, -contentproc и т.п.); запасной вариант — самый тяжёлый."""
    exclude = [s.lower() for s in rule.get("main_process_exclude_cmdline", [])]
    if exclude:
        mains = [c for c in cands if not any(s in c["cmdline"] for s in exclude)]
        if mains:
            return max(mains, key=lambda p: p["mem"])
    return max(cands, key=lambda p: p["mem"]) if cands else None


def system_note(rules, name):
    """Пояснение «что делает этот системный процесс» из rules.json["system_notes"]."""
    notes = rules.get("system_notes") or {}
    low = (name or "").lower()
    for key, text in notes.items():
        for part in str(key).split("/"):
            if part.strip().lower() == low:
                return text
    return None


def match_procs(rules, current_infos):
    """Возвращает список (info, rule, reason)."""
    result, seen = [], set()
    for rule in rules.get("rules", []):
        if not rule.get("enabled", True):
            continue
        names = [norm(n) for n in rule.get("names", [])]
        min_mb = rule.get("min_mem_mb", 0) or 0
        total_mem = sum(p["mem"] for p in current_infos if norm(p["name"]) in names)
        for pi in current_infos:
            if pi["pid"] in seen or norm(pi["name"]) not in names:
                continue
            if hard_protected(pi):
                continue
            if is_protected(pi) and not rule.get("allow_system"):
                continue
            # Порог памяти: либо сам процесс, либо сумма всех экземпляров программы
            # (важно для Electron- приложений вроде Discord с десятком процессов).
            if pi["mem"] < min_mb * 1048576 and total_mem < min_mb * 1048576:
                continue
            if rule.get("single_main_process"):
                same = [p for p in current_infos if norm(p["name"]) == norm(pi["name"])]
                main = pick_main_process(same, rule)
                if main is None or main["pid"] != pi["pid"]:
                    continue
            cmd_need = rule.get("cmdline_contains")
            if cmd_need and cmd_need.lower() not in pi["cmdline"]:
                continue
            cmd_not = rule.get("cmdline_not_contains")
            if cmd_not and cmd_not.lower() in pi["cmdline"]:
                continue
            if rule.get("skip_foreground", True) and is_foreground_pid(pi["pid"]):
                continue
            seen.add(pi["pid"])
            reason = rule.get("reason", "автозапуск")
            note = system_note(rules, pi["name"])
            if note:
                reason = f"{reason}. {note}"
            result.append((pi, rule, reason))
    return result


def rule_children_protect(infos, chosen):
    """Не трогаем дочерние процессы выбранных программ (их завершит родитель)."""
    chosen_pids = {c[0]["pid"] for c in chosen}
    out = []
    for item in chosen:
        pi = item[0]
        parent = next((p for p in infos if p["pid"] == pi["ppid"]), None)
        if parent and parent["pid"] in chosen_pids:
            continue
        out.append(item)
    return out


# ------------------------------------------------------------------ состояние
def load_state():
    path = Path(STATE_PATH)
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("suspended", {})
                data.setdefault("closed", {})
                data.setdefault("left", {})
                return data
        except Exception:
            pass
    return {"suspended": {}, "closed": {}, "left": {}}


def save_state(state):
    path = Path(STATE_PATH)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def already_suspended_pids():
    return {int(k) for k in load_state()["suspended"].keys()}


# ------------------------------------------------------------------ заморозка
PROCESS_SUSPEND_RESUME = 0x0800


def _open_pid(pid, access):
    return ctypes.windll.kernel32.OpenProcess(access, False, pid)


def suspend_pid(pid):
    h = _open_pid(pid, PROCESS_SUSPEND_RESUME)
    if not h:
        return False
    try:
        return ctypes.WinDLL("ntdll").NtSuspendProcess(ctypes.c_void_p(h)) == 0
    except Exception:
        return False
    finally:
        ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(h))


def resume_pid(pid):
    h = _open_pid(pid, PROCESS_SUSPEND_RESUME)
    if not h:
        return False
    try:
        return ctypes.WinDLL("ntdll").NtResumeProcess(ctypes.c_void_p(h)) == 0
    except Exception:
        return False
    finally:
        ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(h))


def is_stopped(proc):
    try:
        return proc.status() == psutil.STATUS_STOPPED
    except Exception:
        return False


def resume_until_running(pid, attempts=4, pause=0.25):
    """Возобновляет процесс и проверяет, что он реально вышел из STATUS_STOPPED.
    NtSuspendProcess считает вложенные заморозки, поэтому одного
    NtResumeProcess может не хватить — повторяем, пока процесс не оживёт."""
    for _ in range(attempts):
        if not psutil.pid_exists(pid):
            return False
        try:
            if not is_stopped(psutil.Process(pid)):
                return True
        except psutil.NoSuchProcess:
            return False
        if not resume_pid(pid):
            return False
        time.sleep(pause)
    try:
        return not is_stopped(psutil.Process(pid))
    except psutil.NoSuchProcess:
        return False


# ------------------------------------------------------------------ закрытие
def graceful_close(pid, wait_sec):
    """Просит программу закрыться (как крестик): без /F, поэтому
    программа успевает сохранить данные или свернуться в трей."""
    try:
        subprocess.run(["taskkill", "/PID", str(pid)], capture_output=True, timeout=10,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except Exception:
        return False
    deadline = time.time() + wait_sec
    while time.time() < deadline:
        try:
            if not psutil.pid_exists(pid):
                return True
            p = psutil.Process(pid)
            if p.status() in (psutil.STATUS_ZOMBIE, psutil.STATUS_DEAD):
                return True
        except psutil.NoSuchProcess:
            return True
        except Exception:
            return False
        time.sleep(0.25)
    return not psutil.pid_exists(pid)


def boost(apply_changes, max_count, only_pids=None):
    rules = load_rules()
    state = load_state()
    infos = [i for i in (process_info(p) for p in psutil.process_iter()) if i]
    chosen = match_procs(rules, infos)
    chosen = rule_children_protect(infos, chosen)
    already = already_suspended_pids()
    chosen = [c for c in chosen if c[0]["pid"] not in already]
    if only_pids:
        chosen = [c for c in chosen if c[0]["pid"] in only_pids]
    chosen.sort(key=lambda c: c[0]["mem"], reverse=True)
    if max_count:
        chosen = chosen[:max_count]

    freed = 0
    actions = []
    for pi, rule, reason in chosen:
        strategy = rule.get("strategy", "close")
        label = f"{pi['name']} (PID {pi['pid']}, {mb(pi['mem'])}) — {reason}, стратегия: {strategy}"
        removed_left = state.get("left", {}).pop(str(pi["pid"]), None)
        if not apply_changes:
            actions.append(("DRY-RUN", label))
            freed += pi["mem"]
            continue
        done = False
        if strategy == "close":
            if graceful_close(pi["pid"], rule.get("close_wait_sec", 4) or 4):
                actions.append(("ЗАКРЫТО", label))
                state.setdefault("closed", {})[str(pi["pid"])] = {
                    "name": pi["name"], "exe": pi["exe"], "time": time.time(),
                    "rule": rule.get("name", ""),
                }
                done = True
            else:
                strategy = "suspend"
        if not done and strategy == "suspend":
            if suspend_pid(pi["pid"]):
                state["suspended"][str(pi["pid"])] = {
                    "name": pi["name"], "create_time": pi["create_time"],
                    "exe": pi["exe"], "mem": pi["mem"], "time": time.time(),
                }
                actions.append(("ЗАМОРОЖЕНО", label))
                done = True
            else:
                actions.append(("ПРОПУЩЕНО (нет доступа — попробуйте от имени администратора)", label))
        else:
            if not done:
                _remember_left(state, pi)
        if removed_left is not None and done:
            actions[-1] = (actions[-1][0], actions[-1][1] + " (был помечен «оставить»)")
        log(actions[-1][0] + ": " + label)

    if apply_changes:
        save_state(state)
    return actions, freed, state


def _remember_left(state, pi):
    state.setdefault("left", {})[str(pi["pid"])] = {
        "name": pi["name"], "create_time": pi["create_time"], "time": time.time(),
    }


def mark_left(pids, names=None):
    """Запомнить процессы, которые пользователь попросил «оставить»:
    при refresh они остаются в списке, но снятыми галочками."""
    state = load_state()
    for pid in pids:
        try:
            p = psutil.Process(pid)
            state["left"][str(pid)] = {"name": p.name(), "create_time": p.create_time(),
                                       "time": time.time()}
        except Exception:
            pass
    save_state(state)


def left_pids():
    """PID-ы «оставленных» процессов, которые всё ещё живы (с проверкой create_time)."""
    state = load_state()
    out = set()
    for pid_s, rec in state.get("left", {}).items():
        try:
            pid = int(pid_s)
            if psutil.pid_exists(pid):
                out.add(pid)
        except Exception:
            pass
    return out


# ------------------------------------------------------------------ restore
def restore(relaunch=False, quiet=False):
    state = load_state()
    resumed, gone, failed = 0, 0, 0
    for pid_s, rec in list(state["suspended"].items()):
        pid = int(pid_s)
        try:
            if not psutil.pid_exists(pid):
                gone += 1
                state["suspended"].pop(pid_s, None)
                continue
            proc = psutil.Process(pid)
            if abs(proc.create_time() - rec.get("create_time", 0)) > 2:
                gone += 1
                state["suspended"].pop(pid_s, None)
                continue
            if not resume_until_running(pid):
                failed += 1
            else:
                resumed += 1
                state["suspended"].pop(pid_s, None)
                if not quiet:
                    log(f"ВОЗОБНОВЛЁН: {rec.get('name')} (PID {pid})")
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            gone += 1
            state["suspended"].pop(pid_s, None)
    save_state(state)
    if relaunch:
        _relaunch_autostart_running()
    return resumed, gone, failed


def split_launch(target):
    """Разбирает строку запуска на (путь_к_exe, [аргументы]).
    «"C:\\Program Files\\App\\app.exe" --minimized» -> (путь, ["--minimized"]).
    Если строка без кавычек и целиком существует как путь — это просто путь."""
    target = os.path.expandvars(target or "").strip()
    if not target:
        return None, []
    if target.startswith('"'):
        end = target.find('"', 1)
        if end == -1:
            return target.strip('"'), []
        return target[1:end], target[end + 1:].split()
    if os.path.exists(target):
        return target, []
    parts = target.split()
    if len(parts) > 1 and os.path.exists(parts[0]):
        return parts[0], parts[1:]
    # путь с пробелами без кавычек: ищем самый длинный существующий префикс
    for i in range(len(parts) - 1, 0, -1):
        head = " ".join(parts[:i])
        if os.path.exists(head):
            return head, parts[i:]
    return target, []


def _relaunch_autostart_running():
    """Запускает обратно приложения, которые LiteBoost закрыл сам
    (только если приложение ещё не запущено)."""
    rules = load_rules()
    state = load_state()
    closed = state.get("closed") or {}
    if not closed:
        return
    by_name = {}
    for rule in rules.get("rules", []):
        for n in rule.get("names", []):
            by_name[norm(n)] = rule
    running = {norm(i["name"]) for i in (process_info(p) for p in psutil.process_iter()) if i}
    changed = False
    for pid_s, rec in list(closed.items()):
        nm = norm(rec.get("name"))
        rule = by_name.get(nm)
        if rule is not None and not rule.get("enabled", True):
            closed.pop(pid_s, None)
            changed = True
            continue
        if nm in running:
            closed.pop(pid_s, None)
            changed = True
            continue
        target = None
        exe = rec.get("exe") or ""
        if exe and os.path.exists(exe):
            target = exe
        elif rule and rule.get("relaunch_path"):
            target = os.path.expandvars(rule["relaunch_path"])
        if not target:
            continue
        try:
            exe_path, args = split_launch(target)
            if args or exe_path.lower().endswith("update.exe"):
                subprocess.Popen([exe_path, *args],
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0))
            else:
                os.startfile(exe_path)
            log(f"ЗАПУЩЕНО ОБРАТНО: {rec.get('name')} ({target})")
            closed.pop(pid_s, None)
            changed = True
            running.add(nm)
            time.sleep(1)
        except Exception as e:
            log(f"не удалось запустить {target}: {e}")
            closed.pop(pid_s, None)
            changed = True
    state["closed"] = closed
    if changed:
        save_state(state)


# ------------------------------------------------------------------ автозапуск
def read_autostart():
    """Читает автозапуск текущего пользователя (HKCU Run + папка «Автозагрузка»).
    Возвращает (names, paths): нормализованное имя exe -> путь запуска."""
    names, paths = set(), {}
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
            i = 0
            while True:
                try:
                    _, val, _ = winreg.EnumValue(key, i)
                except OSError:
                    break
                i += 1
                val = str(val).strip()
                exe = val
                if val.startswith('"'):
                    exe = val.split('"')[1]
                else:
                    exe = val.split(" ")[0]
                nm = norm(os.path.basename(exe))
                if nm:
                    names.add(nm)
                    paths.setdefault(nm, os.path.expandvars(val.strip('"')))
    except Exception:
        pass
    try:
        startdir = Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"
        if startdir.is_dir():
            for lnk in startdir.iterdir():
                if lnk.suffix.lower() == ".lnk":
                    names.add(norm(lnk.stem))
    except Exception:
        pass
    return names, paths


# ------------------------------------------------------------------ вывод
def cmd_status():
    vm = psutil.virtual_memory()
    print(f"Память: занято {vm.percent:.0f}%  (свободно {vm.available / 2**30:.1f} ГБ из {vm.total / 2**30:.1f} ГБ)")
    print(f"CPU: {psutil.cpu_percent(interval=0.5):.0f}%   процессов: {len(psutil.pids())}")
    sw = psutil.swap_memory()
    print(f"Файл подкачки: занято {sw.percent:.0f}%")
    print("\nТоп-10 процессов по памяти:")
    infos = [i for i in (process_info(p) for p in psutil.process_iter()) if i]
    for pi in sorted(infos, key=lambda x: x["mem"], reverse=True)[:10]:
        flag = "" if not is_protected(pi) else "  [системный/защищён]"
        print(f"  {mb(pi['mem']):>9}  {pi['name']} (PID {pi['pid']}){flag}")
    state = load_state()
    if state["suspended"]:
        print(f"\nЗаморожено LiteBoost: {len(state['suspended'])}")
        for pid, rec in state["suspended"].items():
            print(f"  {rec['name']} (PID {pid}), {mb(rec.get('mem', 0))}")


def cmd_scan(args):
    rules = load_rules()
    infos = [i for i in (process_info(p) for p in psutil.process_iter()) if i]
    chosen = rule_children_protect(infos, match_procs(rules, infos))
    already = already_suspended_pids()
    chosen = [c for c in chosen if c[0]["pid"] not in already]
    if not getattr(args, "all", False):
        left = left_pids()
        chosen = [c for c in chosen if c[0]["pid"] not in left]
    chosen.sort(key=lambda c: c[0]["mem"], reverse=True)
    if not chosen:
        print("Кандидатов на разгрузку нет.")
        return
    total = sum(c[0]["mem"] for c in chosen)
    auto_names, _ = read_autostart()
    print(f"Кандидаты на разгрузку (потенциально освободится ~{mb(total)}):")
    for pi, rule, reason in chosen:
        extra = "  [в автозапуске Windows]" if norm(pi["name"]) in auto_names else ""
        print(f"  {mb(pi['mem']):>9}  {pi['name']} (PID {pi['pid']})  {rule.get('strategy', 'close')}  — {reason}{extra}")
    print("\nПодсказка: приложения из автозапуска можно вернуть командой restore --relaunch")


def cmd_boost(args):
    vm_before = psutil.virtual_memory()
    actions, freed, state = boost(args.apply, args.max, args.pid)
    print()
    for status, label in actions:
        print(f"  [{status}] {label}")
    if not actions:
        print("  Ничего разгружать не нужно.")
        return 0
    vm_after = psutil.virtual_memory()
    if args.apply:
        print(f"\nОсвобождено примерно {mb(freed)}. Свободно памяти: "
              f"{vm_before.available / 2**30:.2f} -> {vm_after.available / 2**30:.2f} ГБ")
        print("Вернуть всё как было:  python liteboost.py restore --relaunch")
    else:
        print(f"\nЭто пробный прогон, ничего не изменено. Может освободиться ~{mb(freed)}.")
        print("Чтобы применить:       python liteboost.py boost --apply\n")
    return 0


def cmd_restore(args):
    resumed, gone, failed = restore(args.relaunch)
    if not args.quiet:
        print(f"Возобновлено: {resumed}, уже не существует: {gone}, ошибок: {failed}")
    return 0


def cmd_watch(args):
    """Следит за RAM и разгружает только при реальной нехватке ресурсов."""
    print(f"Наблюдение запущено (порог RAM {args.ram_threshold}%, проверка каждые {args.interval} с). Ctrl+C — выход.")
    cooldown_until = 0
    try:
        while True:
            vm = psutil.virtual_memory()
            if vm.percent >= args.ram_threshold and time.time() >= cooldown_until:
                print(f"\nRAM занята на {vm.percent:.0f}% (свободно {vm.available / 2**30:.2f} ГБ) — разгружаю…")
                actions, freed, _ = boost(True, args.max, None)
                for status, label in actions:
                    print(f"  [{status}] {label}")
                if actions:
                    time.sleep(3)
                    after = psutil.virtual_memory().percent
                    print(f"  Занятость RAM после разгрузки: {after:.0f}%")
                    resume, gone, failed = restore(relaunch=False)
                    if resume:
                        print(f"  Возобновлено приостановленных: {resume}")
                    _relaunch_autostart_running()
                cooldown_until = time.time() + args.cooldown
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nОстановлено. Замороженные процессы можно вернуть: python liteboost.py restore --relaunch")
    return 0


# ------------------------------------------------------------------ CLI
def build_parser():
    p = argparse.ArgumentParser(prog="liteboost", description="LiteBoost — безопасная разгрузка Windows")
    p.add_argument("--version", action="version", version=f"LiteBoost {__version__}")
    sub = p.add_subparsers(dest="cmd")

    sub.add_parser("status", help="показать нагрузку и топ процессов")
    s = sub.add_parser("scan", help="показать, кого можно разгрузить (без действий)")
    s.add_argument("--all", action="store_true", help="показать и процессы, помеченные «оставить»")

    b = sub.add_parser("boost", help="разгрузить систему")
    b.add_argument("--apply", action="store_true", help="реально применить (по умолчанию пробный прогон)")
    b.add_argument("--max", type=int, default=0, help="максимум процессов за раз (0 = без лимита)")
    b.add_argument("--pid", type=int, nargs="*", default=None, help="разгрузить только указанные PID")

    r = sub.add_parser("restore", help="возобновить замороженные процессы")
    r.add_argument("--relaunch", action="store_true", help="заодно запустить обратно закрытые приложения")

    w = sub.add_parser("watch", help="следить за RAM и разгружать при нехватке")
    w.add_argument("--ram-threshold", type=int, default=85, help="порог занятости RAM в %% (по умолчанию 85)")
    w.add_argument("--interval", type=int, default=30, help="интервал проверки, сек")
    w.add_argument("--cooldown", type=int, default=600, help="пауза между разгрузками, сек")
    w.add_argument("--max", type=int, default=3, help="максимум процессов за одну разгрузку")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.cmd == "status":
        cmd_status()
    elif args.cmd == "scan":
        cmd_scan(args)
    elif args.cmd == "boost":
        if args.pid:
            args.pid = set(args.pid)
        return cmd_boost(args)
    elif args.cmd == "restore":
        return cmd_restore(args)
    elif args.cmd == "watch":
        return cmd_watch(args)
    else:
        build_parser().print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
