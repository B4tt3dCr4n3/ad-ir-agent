"""Генератор синтетичних прогонів (атаки + benign-вікна).

Будує еталон, події у форматі нормалізованих Event і алерти «покритих» технік,
імітуючи сліди, описані в docs/lab-reference.md. Імена хостів і акаунтів —
узагальнені, не з лабораторії. Детермінований за (scenario, seed).

Це лише телеметрія для тестів evaluator / collector / аналізаторів; жодної
атакувальної логіки тут немає.
"""

from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from adir.schemas import Alert, Event, GroundTruthStep, RunManifest

HOST_IPS = {"dc01": "10.0.10.10", "srv01": "10.0.10.12"}
DC = "dc01"

SECURITY = "Security"
SYSTEM = "System"
SYSMON = "Microsoft-Windows-Sysmon/Operational"

# Техніки, для яких у лабораторії очікуються алерти вбудованих правил (lab-reference.md)
COVERED = frozenset({"T1003.001", "T1003.006", "T1021.002"})

REPLICATION_GUIDS = (
    "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}",  # DS-Replication-Get-Changes
    "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}",  # DS-Replication-Get-Changes-All
)


@dataclass(frozen=True)
class StepSpec:
    technique_id: str
    host: str
    account: str
    target_host: str | None = None
    observable: bool = True


SCENARIOS: dict[str, tuple[StepSpec, ...]] = {
    "kerberoasting": (
        StepSpec("T1558.003", "srv01", "user.alpha"),
        StepSpec("T1110.002", "srv01", "user.alpha", observable=False),  # офлайн-крекінг
    ),
    "asrep_roasting": (StepSpec("T1558.004", "srv01", "user.alpha"),),
    "lsass_psexec": (
        StepSpec("T1003.001", "srv01", "user.alpha"),
        StepSpec("T1021.002", "srv01", "adm.charlie", target_host=DC),
    ),
    "dcsync": (StepSpec("T1003.006", "srv01", "adm.charlie", target_host=DC),),
    "benign": (),
}

BENIGN_WINDOW = timedelta(minutes=15)
WINDOW_TAIL = timedelta(minutes=2)


@dataclass(frozen=True)
class SyntheticRun:
    manifest: RunManifest
    steps: list[GroundTruthStep]
    events: list[Event]
    alerts: list[Alert]


@dataclass(frozen=True)
class _RawEvent:
    timestamp: datetime
    host: str
    channel: str
    code: str
    account: str | None
    raw: dict


def _between(rng: random.Random, start: datetime, end: datetime) -> datetime:
    return start + (end - start) * rng.random()


# --- сліди технік ---------------------------------------------------------------------


def _kerberoasting(spec, start, end, rng):
    services = rng.sample(["svc_sql", "svc_web", "svc_backup", "svc_report"], k=3)
    return [
        _RawEvent(
            _between(rng, start, end),
            DC,
            SECURITY,
            "4769",
            spec.account,
            {"ServiceName": svc, "TicketEncryptionType": "0x17", "IpAddress": HOST_IPS[spec.host]},
        )
        for svc in services
    ]


def _asrep_roasting(spec, start, end, rng):
    # У 4768 акаунт — той, на кого запитано TGT, а не ініціатор
    targets = rng.sample(["user.bravo", "user.foxtrot", "user.golf"], k=2)
    return [
        _RawEvent(
            _between(rng, start, end),
            DC,
            SECURITY,
            "4768",
            target,
            {"PreAuthType": "0", "TicketEncryptionType": "0x17", "IpAddress": HOST_IPS[spec.host]},
        )
        for target in targets
    ]


def _lsass_access(spec, start, end, rng):
    image = r"C:\Users\Public\tool.exe"
    t = _between(rng, start, end)
    return [
        _RawEvent(
            t,
            spec.host,
            SYSMON,
            "1",
            spec.account,
            {"Image": image, "ParentImage": r"C:\Windows\System32\cmd.exe"},
        ),
        _RawEvent(
            t + timedelta(seconds=2),
            spec.host,
            SYSMON,
            "10",
            spec.account,
            {
                "SourceImage": image,
                "TargetImage": r"C:\Windows\system32\lsass.exe",
                "GrantedAccess": "0x1010",
            },
        ),
    ]


def _psexec(spec, start, end, rng):
    t = _between(rng, start, end)
    svc = f"svc{rng.randrange(16**4):04x}"
    target = spec.target_host or DC
    return [
        _RawEvent(
            t,
            target,
            SECURITY,
            "4624",
            spec.account,
            {"LogonType": "3", "IpAddress": HOST_IPS[spec.host]},
        ),
        _RawEvent(
            t + timedelta(seconds=1),
            target,
            SYSTEM,
            "7045",
            None,
            {"ServiceName": svc, "ImagePath": rf"%SystemRoot%\{svc}.exe"},
        ),
        _RawEvent(
            t + timedelta(seconds=1), target, SECURITY, "4697", spec.account, {"ServiceName": svc}
        ),
    ]


def _dcsync(spec, start, end, rng):
    t = _between(rng, start, end)
    target = spec.target_host or DC
    events = [
        _RawEvent(
            t,
            target,
            SECURITY,
            "4624",
            spec.account,
            {"LogonType": "3", "IpAddress": HOST_IPS[spec.host]},
        ),
    ]
    events += [
        _RawEvent(
            t + timedelta(seconds=1 + i),
            target,
            SECURITY,
            "4662",
            spec.account,
            {"Properties": guid, "AccessMask": "0x100"},
        )
        for i, guid in enumerate(REPLICATION_GUIDS)
    ]
    return events


_TRACES: dict[str, Callable[..., list[_RawEvent]]] = {
    "T1558.003": _kerberoasting,
    "T1558.004": _asrep_roasting,
    "T1003.001": _lsass_access,
    "T1021.002": _psexec,
    "T1003.006": _dcsync,
}


# --- фонова активність ----------------------------------------------------------------


def _noise(t: datetime, rng: random.Random) -> _RawEvent:
    user = rng.choice(["user.delta", "user.echo", "user.hotel"])
    host = rng.choice(list(HOST_IPS))
    templates = [
        lambda: _RawEvent(
            t,
            host,
            SECURITY,
            "4624",
            user,
            {"LogonType": rng.choice(["2", "3"]), "IpAddress": HOST_IPS["srv01"]},
        ),
        lambda: _RawEvent(
            t,
            DC,
            SECURITY,
            "4769",
            user,
            {
                "ServiceName": rng.choice(["cifs/dc01", "ldap/dc01", "SRV01$"]),
                "TicketEncryptionType": "0x12",
                "IpAddress": HOST_IPS["srv01"],
            },
        ),
        lambda: _RawEvent(
            t,
            DC,
            SECURITY,
            "4768",
            user,
            {"PreAuthType": "2", "TicketEncryptionType": "0x12", "IpAddress": HOST_IPS["srv01"]},
        ),
        lambda: _RawEvent(
            t,
            host,
            SYSMON,
            "1",
            user,
            {
                "Image": r"C:\Windows\System32\svchost.exe",
                "ParentImage": r"C:\Windows\System32\services.exe",
            },
        ),
        # Легітимна реплікація між DC — «складний негатив» для DCSync
        lambda: _RawEvent(
            t,
            DC,
            SECURITY,
            "4662",
            "DC01$",
            {"Properties": REPLICATION_GUIDS[0], "AccessMask": "0x100"},
        ),
    ]
    return rng.choices(templates, weights=[4, 4, 3, 3, 1])[0]()


# --- збірка прогону -------------------------------------------------------------------


def generate_run(
    scenario: str,
    start: datetime,
    seed: int = 0,
    noise_per_minute: float = 6.0,
) -> SyntheticRun:
    """Синтетичний прогін: еталон, події (атака + шум), алерти покритих технік."""
    if start.tzinfo is None:
        raise ValueError("start має бути з часовим поясом")
    specs = SCENARIOS[scenario]
    rng = random.Random(f"{scenario}:{seed}")
    run_id = f"synthetic-{scenario}-s{seed}"

    steps: list[GroundTruthStep] = []
    raw: list[_RawEvent] = []
    cursor = start + timedelta(minutes=1)
    for n, spec in enumerate(specs, start=1):
        step_start = cursor
        step_end = step_start + timedelta(seconds=rng.randint(30, 90))
        steps.append(
            GroundTruthStep(
                step_id=f"{run_id}-step{n}",
                technique_id=spec.technique_id,
                host=spec.host,
                account=spec.account,
                target_host=spec.target_host,
                start=step_start,
                end=step_end,
                observable=spec.observable,
                source="synthetic",
            )
        )
        if spec.observable:
            raw += _TRACES[spec.technique_id](spec, step_start, step_end, rng)
        cursor = step_end + timedelta(minutes=rng.randint(2, 5))

    window_end = steps[-1].end + WINDOW_TAIL if steps else start + BENIGN_WINDOW
    n_noise = round((window_end - start).total_seconds() / 60 * noise_per_minute)
    raw += [_noise(_between(rng, start, window_end), rng) for _ in range(n_noise)]
    raw.sort(key=lambda e: e.timestamp)

    events = [
        Event(
            event_id=f"{run_id}-e{i:05d}",
            timestamp=e.timestamp,
            host=e.host,
            channel=e.channel,
            code=e.code,
            account=e.account,
            raw=e.raw,
        )
        for i, e in enumerate(raw)
    ]
    alerts = [
        Alert(
            alert_id=f"{run_id}-a{i:03d}",
            timestamp=s.start + timedelta(seconds=10),
            rule_id=f"synthetic-{s.technique_id}",
            rule_name=f"Synthetic rule for {s.technique_id}",
            rule_version=1,
            severity="high",
            host=s.target_host or s.host,
            account=s.account,
            technique_ids=[s.technique_id],
        )
        for i, s in enumerate(st for st in steps if st.technique_id in COVERED)
    ]
    manifest = RunManifest(
        run_id=run_id,
        scenario=scenario,
        window_start=start,
        window_end=window_end,
        created_at=start,
        tool_versions={"generator": "synthetic-v1"},
    )
    return SyntheticRun(manifest, steps, events, alerts)
