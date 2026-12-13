from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


@pytest.mark.parametrize("role", ["agent", "panel"])
def test_native_service_paths(role):
    name = "monitor-" + role
    unit = (SCRIPTS / f"{name}.service").read_text()
    assert f"User={name}\n" in unit
    assert f"WorkingDirectory=/opt/{name}/current\n" in unit
    assert f"EnvironmentFile=/etc/{name}/{role}.env\n" in unit
    assert f"ReadWritePaths=/var/lib/{name}\n" in unit
    assert "ProtectSystem=strict" in unit
    assert "TOKEN=" not in unit
    if role == "agent":
        assert "EnvironmentFile=-/etc/monitor-agent/credentials/token.env" in unit
    else:
        assert "CAP_NET" not in unit
        assert "--host 127.0.0.1" in unit
        assert "PANEL_ADMIN_PASSWORD_FILE=/etc/monitor-panel/credentials/" in (SCRIPTS / "panel.env.example").read_text()
