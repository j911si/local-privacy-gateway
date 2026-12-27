from __future__ import annotations

import gc
import inspect
import os
import threading
from collections.abc import Iterator
from functools import cache
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from isolation_guard import Guard, GuardPlugin, protected_roots, real_homes

from privacy_gateway import Gateway
from privacy_gateway.config import Config, load_config

try:
    from privacy_gateway_proxy import server
except ImportError:  # the core alone is installed without the proxy's packages
    server = None

pytest_plugins = ("pytester",)

GUARD = Guard(roots=protected_roots(os.environ), homes=real_homes(os.environ))
GUARD.install()


def pytest_configure(config: pytest.Config) -> None:
    config.pluginmanager.register(GuardPlugin(GUARD), "isolation-guard")
    config.addinivalue_line("markers", "posix_only: needs POSIX permissions, symlinks, launchd or SIGALRM")


@cache
def _measures_time(module: ModuleType) -> bool:
    try:
        return "time.process_time()" in inspect.getsource(module)
    except (OSError, TypeError):
        return False


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Iterator[None]:
    """Timing tests run with the cyclic GC paused after a collection.

    GC pauses depend on the heap that earlier tests left, not on the input of the measured
    call, so in a full run they made a linear scan look superlinear.
    """
    module = getattr(item, "module", None)
    if module is None or not _measures_time(module) or not gc.isenabled():
        yield
        return
    gc.collect()
    gc.disable()
    try:
        yield
    finally:
        gc.enable()


SKIP_USER_CONFIG_ENV = {"PGW_SKIP_USER_CONFIG": "1"}
HOME_DIRS = {
    "XDG_CONFIG_HOME": ".config",
    "XDG_DATA_HOME": ".local/share",
    "XDG_STATE_HOME": ".local/state",
    "XDG_CACHE_HOME": ".cache",
}
UNSET_ENV = ("PGW_CONFIG", "PGW_PROXY_DEBUG_DIR", "PGW_PROXY_DEBUG_ORIGINALS")


@pytest.fixture(autouse=True)
def _audit_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Keep the daily proxy audit log of every test inside its tmp_path.

    HOME and the XDG directories point into tmp_path as well, so a test that drops one of
    the PGW_* paths below falls back to a `~` default under tmp_path, never the user's own
    vault, key or audit log.
    """
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for name, relative in HOME_DIRS.items():
        monkeypatch.setenv(name, str(home / relative))
    for name in UNSET_ENV:
        monkeypatch.delenv(name, raising=False)
    directory = tmp_path / "audit-v2" / "audit"
    monkeypatch.setenv("PGW_AUDIT_LOG_DIR", str(directory))
    for name, value in _private_paths(tmp_path).items():
        monkeypatch.setenv(name, value)
    return directory


@pytest.fixture(autouse=True)
def _stop_proxy_workers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stop a proxy app when its gateway closes or gets a new app; ASGITransport never does.

    Like the shutdown of the service this closes the vault in the worker thread that opened it.
    """
    if server is None:
        return
    running: list[tuple[Any, Any]] = []
    create, close = server.create_app, Gateway.close

    def stop(gateway: Any) -> None:
        for item in [item for item in running if item[0] is gateway]:
            running.remove(item)
            if gateway._vault is not None:
                item[1].submit(close, gateway).result(30)
            item[1].shutdown()

    def create_app(settings: Any, gateway: Any, client: Any = None) -> Any:
        if isinstance(gateway, Gateway):
            stop(gateway)
        gateway._served = False
        app = create(settings, gateway, client)
        running.append((gateway, app.state.worker))
        return app

    def close_gateway(self: Gateway) -> None:
        if not threading.current_thread().name.startswith("pgw-worker"):
            stop(self)
        close(self)

    monkeypatch.setattr(server, "create_app", create_app)
    monkeypatch.setattr(Gateway, "close", close_gateway)


def _private_paths(tmp_path: Path) -> dict[str, str]:
    """Vault, key and audit file under tmp_path, never the user's real ones."""
    root = tmp_path / "pgw-private"
    return {
        "PGW_VAULT_DB": str(root / "vault.db"),
        "PGW_VAULT_KEY_FILE": str(root / "vault.key"),
        "PGW_AUDIT_LOG": str(root / "audit.jsonl"),
    }


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    if os.name != "nt":
        return
    skip = pytest.mark.skip(reason="POSIX permissions, symlinks, launchd and SIGALRM are not available on Windows")
    for item in items:
        if "posix_only" in item.keywords:
            item.add_marker(skip)


@pytest.fixture
def default_config(tmp_path: Path) -> Config:
    """Bundled defaults only; the user's ~/.config file is ignored."""
    return load_config(env={**SKIP_USER_CONFIG_ENV, **_private_paths(tmp_path)})
