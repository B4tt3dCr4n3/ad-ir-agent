#!/usr/bin/env python3
"""Застосувати apply-caldera-runas.ps1 на Windows-хостах через WinRM (in-place, ADR 0014).

Перевести агента Caldera під привілейований акаунт домену його хоста:
  galactic -> galactic\\darth.vader, rebel -> rebel\\luke.skywalker.
Секрети не комітяться: WinRM-креди й паролі акторів читаються з .env.

Запуск:  uv run --with pywinrm python ludus/apply-caldera-runas.py [host ...]
Без аргументів — усі 4 хости. Напр. спершу один:  ... apply-caldera-runas.py mustafar
"""

from __future__ import annotations

import base64
import os
import sys
from pathlib import Path

import winrm
from dotenv import load_dotenv

# WinRM run_ps пакує весь скрипт у командний рядок (ліміт ~8 КБ), тож скрипт
# завантажуємо на хост чанками (base64) і запускаємо з диска через -File.
TMP_B64 = r"C:\Windows\Temp\adir_runas.b64"
TMP_PS1 = r"C:\Windows\Temp\adir_runas.ps1"
CHUNK = 1500

# host -> (ip, actor, env-змінна з паролем актора)
HOSTS = {
    "hoth": ("10.3.10.10", r"galactic\darth.vader", "DARTH_VADER_PASSWORD"),
    "mustafar": ("10.3.10.12", r"galactic\darth.vader", "DARTH_VADER_PASSWORD"),
    "coruscant": ("10.3.10.11", r"rebel\luke.skywalker", "LUKE_SKYWALKER_PASSWORD"),
    "tatooine": ("10.3.10.13", r"rebel\luke.skywalker", "LUKE_SKYWALKER_PASSWORD"),
}

SCRIPT = Path(__file__).with_name("apply-caldera-runas.ps1")


def ps_single_quoted(value: str) -> str:
    """Безпечний PowerShell single-quoted рядок (подвоєння ')."""
    return "'" + value.replace("'", "''") + "'"


def _upload(session: winrm.Session, b64: str) -> None:
    """Завантажити base64-скрипт на хост чанками й розкодувати у .ps1 (з UTF-8 BOM,
    щоб Windows PowerShell читав кирилицю як UTF-8, а не ANSI)."""
    session.run_ps(f"Remove-Item '{TMP_B64}','{TMP_PS1}' -Force -ErrorAction SilentlyContinue")
    for i in range(0, len(b64), CHUNK):
        r = session.run_ps(f"Add-Content -Path '{TMP_B64}' -Value '{b64[i:i + CHUNK]}' -NoNewline")
        if r.status_code != 0:
            raise RuntimeError(r.std_err.decode(errors="replace")[:300])
    decode = (
        f"[IO.File]::WriteAllBytes('{TMP_PS1}',"
        f"[Convert]::FromBase64String([IO.File]::ReadAllText('{TMP_B64}')))"
    )
    r = session.run_ps(decode)
    if r.status_code != 0:
        raise RuntimeError("decode: " + r.std_err.decode(errors="replace")[:300])


def main(argv: list[str]) -> int:
    load_dotenv()
    user = os.environ["WINRM_USERNAME"]
    password = os.environ["WINRM_PASSWORD"]
    b64 = base64.b64encode(b"\xef\xbb\xbf" + SCRIPT.read_bytes()).decode()  # UTF-8 BOM

    targets = argv or list(HOSTS)
    unknown = [h for h in targets if h not in HOSTS]
    if unknown:
        print(f"невідомі хости: {unknown}; доступні: {list(HOSTS)}", file=sys.stderr)
        return 2

    rc = 0
    for host in targets:
        ip, actor, pw_env = HOSTS[host]
        actor_pw = os.environ.get(pw_env)
        if not actor_pw:
            print(f"{host}: {pw_env} не задано в .env — пропуск", file=sys.stderr)
            rc = 1
            continue
        print(f"===== {host} ({ip}) -> {actor} =====")
        try:
            session = winrm.Session(
                f"http://{ip}:5985/wsman", auth=(user, password), transport="ntlm"
            )
            _upload(session, b64)
            run = (
                f"$u={ps_single_quoted(actor)}; $p={ps_single_quoted(actor_pw)}; "
                f"& '{TMP_PS1}' -User $u -Password $p"
            )
            result = session.run_ps(run)
            # cleanup окремо, щоб його успіх НЕ маскував помилку скрипта
            cleanup = f"Remove-Item '{TMP_B64}','{TMP_PS1}' -Force -ErrorAction SilentlyContinue"
            session.run_ps(cleanup)
            print(result.std_out.decode(errors="replace").strip() or "(порожній вивід)")
            if result.status_code != 0:
                err = result.std_err.decode(errors="replace")
                if err.startswith("#< CLIXML"):  # прибрати CLIXML-обгортку прогресу
                    err = err.split("</Objs>")[-1]
                print(f"  STDERR: {err.strip()[:800]}", file=sys.stderr)
                rc = 1
        except Exception as exc:  # noqa: BLE001 — діагностика per-host, не зупиняємо решту
            print(f"  ПОМИЛКА {type(exc).__name__}: {str(exc)[:300]}", file=sys.stderr)
            rc = 1
    return rc


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
