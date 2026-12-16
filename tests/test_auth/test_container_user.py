"""Containers run as an unprivileged user, not root.

The workers unpack, deobfuscate and detonate hostile phishing kits, so a
parser or browser exploit must not land as root.  Both images switch to a
fixed-UID user, and compose hands the kit volumes to that user before
anything that mounts them starts (volumes written by older, root-run
containers hold root-owned files).

These tests pin the wiring so a future Dockerfile or compose edit can't
silently put the containers back on root.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

_ROOT = Path(__file__).resolve().parents[2]
_DOCKERFILES = ["Dockerfile", "Dockerfile.browser"]
_UID = "10001"
_KIT_VOLUMES = {"downloads", "extracted"}


def _instructions(dockerfile: str) -> list[tuple[str, str]]:
    """(INSTRUCTION, arguments) pairs, with continuations joined and comments dropped."""
    joined: list[str] = []
    buf = ""
    for raw in (_ROOT / dockerfile).read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        joined.append(buf + line)
        buf = ""
    if buf:
        joined.append(buf)
    out = []
    for line in joined:
        keyword, _, args = line.partition(" ")
        out.append((keyword.upper(), args.strip()))
    return out


@pytest.fixture(scope="module")
def services() -> dict:
    return yaml.safe_load((_ROOT / "docker-compose.yml").read_text())["services"]


@pytest.mark.parametrize("dockerfile", _DOCKERFILES)
def test_image_ends_as_unprivileged_user(dockerfile: str) -> None:
    users = [args for kw, args in _instructions(dockerfile) if kw == "USER"]
    assert users, f"{dockerfile} never sets USER, so it runs as root"
    # Numeric, so runtimes enforcing runAsNonRoot can verify it.
    assert users[-1] == f"{_UID}:{_UID}"


@pytest.mark.parametrize("dockerfile", _DOCKERFILES)
def test_runtime_user_exists_with_fixed_uid(dockerfile: str) -> None:
    runs = " ".join(args for kw, args in _instructions(dockerfile) if kw == "RUN")
    assert re.search(rf"groupadd --gid {_UID} darla\b", runs)
    assert re.search(rf"useradd --uid {_UID} --gid darla\b", runs)


@pytest.mark.parametrize("dockerfile", _DOCKERFILES)
def test_kit_dirs_owned_by_runtime_user(dockerfile: str) -> None:
    """A new named volume copies its mount point's ownership from the image."""
    runs = [args for kw, args in _instructions(dockerfile) if kw == "RUN"]
    chowns = [r for r in runs if "chown darla:darla" in r]
    assert chowns, f"{dockerfile} leaves the kit dirs root-owned"
    for path in ("/app/downloads", "/app/extracted"):
        assert any(path in r for r in chowns), f"{path} not chowned in {dockerfile}"


def test_browser_binary_fetched_as_runtime_user() -> None:
    """Camoufox installs into the fetching user's cache dir; fetched as root
    it lands under /root, where the worker cannot reach it."""
    current_user = "root"
    for kw, args in _instructions("Dockerfile.browser"):
        if kw == "USER":
            current_user = args
        elif kw == "RUN" and "camoufox fetch" in args:
            assert current_user in ("darla", _UID, f"{_UID}:{_UID}")
            return
    pytest.fail("Dockerfile.browser no longer fetches the Camoufox binary")


def test_no_app_service_overrides_user_except_volume_init(services) -> None:
    for name, svc in services.items():
        if "build" in svc and name != "volume-init":
            assert "user" not in svc, f"{name} overrides the image's unprivileged USER"


def test_volume_init_is_minimal(services) -> None:
    init = services["volume-init"]
    assert init["user"] == "root"
    assert init["network_mode"] == "none"
    assert init["cap_drop"] == ["ALL"]
    assert set(init["cap_add"]) <= {"CHOWN", "DAC_READ_SEARCH"}
    # Change symlinks themselves, never what an attacker's symlink points at.
    command = init["command"]
    assert command[command.index("chown") + 1] == "-h"


def test_kit_volume_users_wait_for_volume_init(services) -> None:
    for name, svc in services.items():
        if name == "volume-init":
            continue
        mounted = {v.split(":", 1)[0] for v in svc.get("volumes", [])}
        if mounted & _KIT_VOLUMES:
            dep = svc.get("depends_on", {}).get("volume-init")
            assert dep == {"condition": "service_completed_successfully"}, (
                f"{name} mounts kit volumes without waiting for volume-init"
            )


def test_beat_schedule_kept_out_of_app_dir(services) -> None:
    """Celery beat writes its schedule to the working dir (/app) by default,
    which the runtime user cannot write."""
    command = services["worker-beat"]["command"].split()
    assert "-B" in command
    assert command[command.index("-s") + 1].startswith("/tmp/")
