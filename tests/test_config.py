"""lookalikelog.config: where the data folder setting comes from."""
from pathlib import Path

import pytest

from lookalikelog import config


@pytest.fixture(autouse=True)
def fresh_settings():
    config.settings.cache_clear()
    yield
    config.settings.cache_clear()


@pytest.mark.parametrize("env, expected", [
    ({}, config.ROOT / "data"),
    ({"LOOKALIKELOG_DATA_DIR": ""}, config.ROOT / "data"),
    ({"LOOKALIKELOG_DATA_DIR": "/srv/new"}, Path("/srv/new")),
    ({"CYBERCHECK_DATA_DIR": "/srv/old"}, Path("/srv/old")),            # the name used before the rename
    ({"CYBERCHECK_DATA_DIR": "/srv/old", "LOOKALIKELOG_DATA_DIR": "/srv/new"}, Path("/srv/new")),
])
def test_data_dir(monkeypatch, env, expected):
    for name in ("LOOKALIKELOG_DATA_DIR", "CYBERCHECK_DATA_DIR"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert config.settings().data_dir == expected
