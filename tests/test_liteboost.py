# -*- coding: utf-8 -*-
"""Тесты LiteBoost. Запуск: python -m pytest -q (нужен Windows)."""
import json
import subprocess
import sys
import time
from pathlib import Path

import psutil
import pytest

import liteboost as lb

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    """Свои rules.json/state.json/лог в tmp_path — реальные файлы не трогаем."""
    rules = tmp_path / "rules.json"
    rules.write_text((ROOT / "rules.json").read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(lb, "RULES_PATH", rules)
    monkeypatch.setattr(lb, "STATE_PATH", tmp_path / "state.json")
    monkeypatch.setattr(lb, "LOG_PATH", tmp_path / "liteboost.log")
    monkeypatch.setenv("LITEBOOST_QUIET", "1")
    lb._never_touch_cache.update(stamp=None, value=None)
    yield tmp_path
    lb._never_touch_cache.update(stamp=None, value=None)


def fake(name, pid=999999, mem=500 * 1048576, exe=None, cmdline="", user="desktop\\user"):
    exe = exe if exe is not None else "c:\\program files\\app\\" + name.lower()
    return {"pid": pid, "name": name, "exe": exe, "cmdline": cmdline, "mem": mem,
            "user": user, "username_raw": user, "create_time": 0.0, "status": "running", "ppid": 1}


# ------------------------------------------------------------------ правила
def test_rules_file_is_valid():
    data = json.loads((ROOT / "rules.json").read_text(encoding="utf-8"))
    assert data["rules"], "должно быть хотя бы одно правило"
    for rule in data["rules"]:
        assert rule["names"], f"правило без имён: {rule.get('name')}"
        assert rule.get("strategy", "close") in ("close", "suspend")
        for n in rule["names"]:
            assert n.lower().endswith(".exe"), n
    assert isinstance(data["never_touch"], list)
    assert isinstance(data.get("system_notes", {}), dict)


def test_rules_do_not_touch_never_touch(isolated, monkeypatch):
    monkeypatch.setattr(lb, "is_foreground_pid", lambda pid: False)
    rules = lb.load_rules()
    for rule in rules["rules"]:
        for n in rule["names"]:
            pi = fake(n)
            if rule.get("allow_system"):
                # даже с allow_system hard_protected снимать нельзя
                assert not lb.hard_protected(pi), f"{n} в правиле {rule['name']} жёстко защищён"
            else:
                assert not lb.is_protected(pi), f"{n} в правиле {rule['name']} защищён и не сработает"


def test_system_rule_is_suspend_and_allow_system(isolated):
    rules = lb.load_rules()
    sys_rules = [r for r in rules["rules"] if r.get("allow_system")]
    assert sys_rules, "нужно правило для необязательных системных процессов"
    for r in sys_rules:
        assert r["strategy"] == "suspend"
    assert "searchindexer.exe" in [n.lower() for n in sys_rules[0]["names"]]


# ------------------------------------------------------------------ защита
@pytest.mark.parametrize("name", ["System", "csrss.exe", "lsass.exe", "dwm.exe", "svchost.exe",
                                  "explorer.exe", "msmpeng.exe", "Registry", "Memory Compression"])
def test_hard_protected_system(name):
    assert lb.hard_protected(fake(name, pid=12345))


@pytest.mark.parametrize("name", ["python.exe", "node.exe", "Klever.exe", "ShareX.exe",
                                  "Windhawk.exe", "nvcontainer.exe", "NVIDIA Overlay.exe",
                                  "chrome.exe", "msedge.exe", "firefox.exe", "LiteBoost.exe"])
def test_never_touch_substrings(isolated, name):
    assert lb.hard_protected(fake(name, pid=12345))


def test_python_runner_itself_is_protected(isolated):
    import os
    assert lb.hard_protected(fake("whatever.exe", pid=os.getpid()))


def test_system_dirs_and_users(isolated):
    win = fake("SomeApp.exe", exe="c:\\windows\\system32\\someapp.exe", user="desktop\\user")
    svc = fake("OtherApp.exe", user="nt authority\\system")
    pf = fake("Steam.exe", exe="c:\\program files (x86)\\steam\\steam.exe")
    assert lb.is_protected(win) and lb.is_protected(svc)
    assert not lb.is_protected(pf)
    assert not lb.hard_protected(win)  # allow_system может снять только «системность»


def test_never_touch_comes_from_rules(isolated):
    data = json.loads(Path(lb.RULES_PATH).read_text(encoding="utf-8"))
    data["never_touch"] = ["mycoolapp"]
    Path(lb.RULES_PATH).write_text(json.dumps(data), encoding="utf-8")
    lb._never_touch_cache.update(stamp=None, value=None)
    assert lb.hard_protected(fake("MyCoolApp.exe"))
    assert not lb.hard_protected(fake("Klever.exe"))  # старое значение по умолчанию больше не действует


def test_fake_python_does_not_shadow_real_python():
    # «python» есть в never_touch, но «pythonw»/«cpython» — только подстрока
    assert lb.hard_protected(fake("pythonw.exe", pid=12345))
    assert lb.hard_protected(fake("cpython.exe", pid=12345))


# ------------------------------------------------------------------ match_procs
def test_match_procs_respects_memory_and_foreground(isolated, monkeypatch):
    monkeypatch.setattr(lb, "is_foreground_pid", lambda pid: False)
    rules = lb.load_rules()
    small = fake("Spotify.exe", pid=101, mem=10 * 1048576)      # меньше min_mem_mb (30)
    assert lb.match_procs(rules, [small]) == []
    big = fake("Spotify.exe", pid=102, mem=200 * 1048576)
    hit = lb.match_procs(rules, [big])
    assert [h[0]["pid"] for h in hit] == [102]
    # total_mem: сам процесс мал, но вся программа в сумме больше порога
    hit2 = lb.match_procs(rules, [fake("Zoom.exe", pid=103, mem=20 * 1048576),
                                  fake("Zoom.exe", pid=104, mem=20 * 1048576)])
    assert {h[0]["pid"] for h in hit2} == {103, 104}


def test_match_procs_skips_foreground(isolated, monkeypatch):
    monkeypatch.setattr(lb, "is_foreground_pid", lambda pid: pid == 201)
    rules = lb.load_rules()
    hit = lb.match_procs(rules, [fake("Spotify.exe", pid=201, mem=200 * 1048576)])
    assert hit == []


def test_single_main_process():
    monkeypatch_rule = {"names": ["Discord.exe"], "single_main_process": True,
                        "main_process_exclude_cmdline": ["--type="], "enabled": True,
                        "strategy": "close", "min_mem_mb": 0, "skip_foreground": False}
    infos = [fake("Discord.exe", pid=301, mem=300 * 1048576),
             fake("Discord.exe", pid=302, mem=50 * 1048576, cmdline="discord.exe --type=renderer")]
    hit = lb.match_procs({"rules": [monkeypatch_rule]}, infos)
    assert [h[0]["pid"] for h in hit] == [301]


def test_rule_children_protect():
    infos = [fake("Discord.exe", pid=401), fake("Discord.exe", pid=402)]
    infos[1]["ppid"] = 401
    chosen = [(infos[0], {}, ""), (infos[1], {}, "")]
    out = lb.rule_children_protect(infos, chosen)
    assert [c[0]["pid"] for c in out] == [401]


def test_system_note_is_added_to_reason(isolated, monkeypatch):
    monkeypatch.setattr(lb, "is_foreground_pid", lambda pid: False)
    rules = lb.load_rules()
    pi = fake("SearchIndexer.exe", pid=501, mem=60 * 1048576,
              exe="c:\\windows\\system32\\searchindexer.exe", user="nt authority\\system")
    hit = lb.match_procs(rules, [pi])
    assert len(hit) == 1
    assert "Windows Search" in hit[0][2] and "индексирует" in hit[0][2]
    assert hit[0][1]["strategy"] == "suspend"


# ------------------------------------------------------------------ state / left
def test_state_roundtrip(isolated):
    state = lb.load_state()
    assert state == {"suspended": {}, "closed": {}, "left": {}}
    state["left"]["5"] = {"name": "x.exe"}
    lb.save_state(state)
    assert lb.load_state()["left"]["5"]["name"] == "x.exe"


def test_mark_left_and_left_pids(isolated):
    me = psutil.Process()
    lb.mark_left([me.pid])
    assert me.pid in lb.left_pids()
    assert str(me.pid) in lb.load_state()["left"]
    # чужой PID, помеченный «оставить», не считается живым
    lb.mark_left([999999999])
    assert 999999999 not in lb.left_pids()


# ------------------------------------------------------------------ заморозка
@pytest.fixture
def sleeper():
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            if psutil.Process(p.pid).status() == psutil.STATUS_RUNNING:
                break
        except psutil.NoSuchProcess:
            break
        time.sleep(0.05)
    yield p
    try:
        lb.resume_until_running(p.pid)
    except Exception:
        pass
    if p.poll() is None:
        p.kill()
    p.wait(timeout=10)


def _wait_status(pid, status, timeout=5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if psutil.Process(pid).status() == status:
            return True
        time.sleep(0.1)
    return False


@pytest.mark.skipif(sys.platform != "win32", reason="NtSuspendProcess только в Windows")
def test_suspend_then_restore(isolated, sleeper):
    pid = sleeper.pid
    assert lb.suspend_pid(pid)
    assert _wait_status(pid, psutil.STATUS_STOPPED), "процесс должен быть заморожен"
    state = lb.load_state()
    state["suspended"][str(pid)] = {"name": "sleeper", "create_time": psutil.Process(pid).create_time()}
    lb.save_state(state)
    resumed, gone, failed = lb.restore(quiet=True)
    assert (resumed, gone, failed) == (1, 0, 0)
    assert _wait_status(pid, psutil.STATUS_RUNNING)
    assert lb.load_state()["suspended"] == {}


@pytest.mark.skipif(sys.platform != "win32", reason="NtSuspendProcess только в Windows")
def test_restore_survives_nested_suspend(isolated, sleeper):
    pid = sleeper.pid
    # дважды замораживаем — NtSuspendProcess считает вложенные заморозки
    assert lb.suspend_pid(pid) and lb.suspend_pid(pid)
    assert _wait_status(pid, psutil.STATUS_STOPPED)
    state = lb.load_state()
    state["suspended"][str(pid)] = {"name": "sleeper", "create_time": psutil.Process(pid).create_time()}
    lb.save_state(state)
    resumed, gone, failed = lb.restore(quiet=True)
    assert (resumed, gone, failed) == (1, 0, 0)
    assert _wait_status(pid, psutil.STATUS_RUNNING)


@pytest.mark.skipif(sys.platform != "win32", reason="NtSuspendProcess только в Windows")
def test_resume_until_running_nested_direct(isolated, sleeper):
    pid = sleeper.pid
    lb.suspend_pid(pid)
    lb.suspend_pid(pid)
    assert lb.resume_until_running(pid)
    assert psutil.Process(pid).status() == psutil.STATUS_RUNNING


def test_restore_ignores_reused_pid(isolated):
    # запись о PID, который сейчас принадлежит другому процессу (create_time не совпал)
    me = psutil.Process()
    state = lb.load_state()
    state["suspended"][str(me.pid)] = {"name": "old.exe", "create_time": me.create_time() - 1000}
    lb.save_state(state)
    resumed, gone, failed = lb.restore(quiet=True)
    assert (resumed, gone, failed) == (0, 1, 0)
    assert lb.load_state()["suspended"] == {}
    assert me.status() != psutil.STATUS_STOPPED


# ------------------------------------------------------------------ запуск обратно
def test_split_launch(tmp_path):
    exe = tmp_path / "Update.exe"
    exe.write_text("")
    assert lb.split_launch(f'"{exe}" --processStart App.exe') == (str(exe), ["--processStart", "App.exe"])
    assert lb.split_launch(str(exe)) == (str(exe), [])
    assert lb.split_launch("") == (None, [])


def test_relaunch_running_does_not_start_when_already_running(isolated, sleeper):
    # sleeper уже запущен -> запись о закрытии должна просто исчезнуть, без запуска
    data = json.loads(Path(lb.RULES_PATH).read_text(encoding="utf-8"))
    data["rules"].append({"name": "sleeper", "names": ["python.exe"], "enabled": True,
                          "strategy": "close", "reason": "test"})
    Path(lb.RULES_PATH).write_text(json.dumps(data), encoding="utf-8")
    state = lb.load_state()
    state["closed"]["1"] = {"name": "python.exe", "exe": sys.executable}
    lb.save_state(state)
    lb._relaunch_autostart_running()
    assert lb.load_state()["closed"] == {}
