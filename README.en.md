# LiteBoost — safe Windows process unloading

**LiteBoost** frees RAM and CPU on Windows by gently closing or freezing only background
programs that would come back anyway (tray messengers, game launchers, autostart utilities)
and that you explicitly selected. It never hard-kills anything, never touches Windows
internals and everything can be undone with one button or command.

> ⚠️ **Windows 10/11 only.** LiteBoost works with your system processes — use at your own
> risk. The authors are not responsible for lost unsaved data or other consequences.
> LiteBoost does **not** kill processes: it asks them to close (like clicking the X) and
> freezes them (suspend) only if they don't.

## Download

Grab `LiteBoost.exe` (~13 MB, portable) from **[Releases](https://github.com/k73685186-del/LiteBoost/releases/latest)** and put
`rules.json` next to it. Or run from sources: `python liteboost_gui.py` (Python 3.9+, `psutil`).

## Screenshots

| Light theme | Dark theme |
|---|---|
| ![LiteBoost — light theme](docs/screenshots/light.png) | ![LiteBoost — dark theme](docs/screenshots/dark.png) |

## Features

- **Checklist GUI with a dark theme**: memory usage, what exactly will happen and why a
  process can (or cannot) be touched. Dark/light toggle is saved in `settings.json`.
- **«Leave alone»** button: unchecks selected programs and remembers them, so they are not
  offered again (click the row to bring it back).
- **Check all / Uncheck all**, **Restore everything** (resumes frozen processes and
  relaunches closed apps).
- **CLI**: `status`, `scan`, `boost`, `restore`, `watch`, `--version`.
- **Hard protection**: core Windows processes, services, antivirus, drivers and LiteBoost
  itself. Your own «never touch» list lives in `rules.json` → `never_touch`.
- **Reversible**: frozen/closed processes are stored in `state.json` and verified by
  `create_time`, so a reused PID is never resumed by mistake.
- **~120 program names** in 9 rules, including an optional rule for non-critical Windows
  processes (`SearchIndexer`, `spoolsv`, `wmpnetwk`, Phone Link, Xbox Game Bar, Widgets,
  Mail, Cortana) that are **frozen only**, with a human-readable explanation of what each
  one does (`system_notes` in `rules.json`).

## CLI quick start

```bat
python liteboost.py status
python liteboost.py scan            :: --all also shows «left alone» processes
python liteboost.py boost           :: dry-run
python liteboost.py boost --apply
python liteboost.py restore --relaunch
python liteboost.py watch --ram-threshold 85 --interval 30
```

## Rules

Each rule: `name`, `names` (exe files), `strategy` (`close` = graceful close, fallback to
suspend; `suspend` = freeze only), `min_mem_mb`, `skip_foreground`, optional
`single_main_process`, `relaunch_path`, `reason`. System rules need
`"allow_system": true` and `strategy: "suspend"` — `allow_system` never overrides
`HARD_PROTECTED` or `never_touch`.

## Limitations

- Windows only; suspend uses undocumented `NtSuspendProcess` / `NtResumeProcess`.
- A frozen process keeps its RAM (only CPU is freed).
- Graceful close (`taskkill` without `/F`) does not close windowless background processes —
  they are frozen instead.
- Without administrator rights SYSTEM processes are skipped.
- The PyInstaller build is unsigned, so SmartScreen may warn.

## Development

```bat
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

CI runs the tests on Windows and builds `LiteBoost.exe` on `v*` tags and attaches it to a
GitHub Release.

## License

[MIT](LICENSE).
