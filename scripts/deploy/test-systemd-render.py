#!/usr/bin/env python3
"""Exercise the guest fixture renderer without a service manager."""

from pathlib import Path
from tempfile import TemporaryDirectory

from systemd_fixture import render


def main():
    with TemporaryDirectory(prefix="setjoind-render-") as temp:
        root = Path(temp)
        for tls in (False, True):
            directory = root / ("tls" if tls else "plain")
            directory.mkdir()
            config = directory / "config.env"
            config.write_text(
                "TLS_CERT=/fixture/leaf\nTLS_KEY=/fixture/key\n" if tls else ""
            )
            units = render(directory, "http", 18090, https=18443 if tls else None)
            assert set(units) == (
                {f"{directory.name}.service", f"{directory.name}.socket"}
                | ({"tls-https.socket"} if tls else set())
            )
            assert (directory / "webmail/static-representations.v1.json").is_file()
            assert (directory / "webmail/_app/version.json").is_file()
            assert (directory / "webmail/index.html").read_text() == "setjoind guest\n"
            if tls:
                for file in ("config.env", "setjoind.env", "federation.env"):
                    text = (directory / file).read_text()
                    assert "cert-monitor" not in text, file
                    assert "http-tls" in text and "http-h2c" in text, file
            service = units[f"{directory.name}.service"]
            assert f"ExecStart={directory}/setjoind --subsystems=http\n" in service
            assert f"Requires={directory.name}.socket\n" in service
            assert "CapabilityBoundingSet=\n" in service
            assert "Type=notify\n" in service
            assert "TimeoutStopSec=40\n" in service
            assert (
                "StateDirectory=setjoin/" not in service
                and "postgresql.service" not in service
            )
            assert "config.env" not in service and "db-credentials.env" not in service
            assert (directory / "setjoind-auth.env").stat().st_mode & 0o777 == 0o600
            for name, unit in units.items():
                if name.endswith(".socket"):
                    assert f"Service={directory.name}.service\n" in unit
                    assert f"ConditionPathExists={directory}/setjoind\n" in unit
                    fd = "https" if name.endswith("-https.socket") else "http"
                    assert f"FileDescriptorName={fd}\n" in unit
                    assert "Accept=no\n" in unit
                    assert (
                        f"Environment=SETJOIND_SOCKET_{fd.upper()}=127.0.0.1:"
                        f"{18443 if fd == 'https' else 18090}\n" in service
                    )
                    assert (
                        f"ListenStream=127.0.0.1:{18443 if fd == 'https' else 18090}\n"
                        in unit
                    )
        directory = root / "protocols"
        directory.mkdir()
        (directory / "config.env").write_text(
            "DB_DSN=fixture-app\nDB_DIRECT_DSN=fixture-direct\nJWT_SECRET=fixture-private\n"
            "SMTP_INBOUND_ADDR=127.0.0.1:2525\nSMTP_INBOUND_TLS_ADDR=\n"
            "SMTP_SUBMISSION_ADDR=127.0.0.1:2587\n"
        )
        (directory / "db-credentials.env").write_text(
            "DB_WORKER_DSN=fixture-worker\nDB_OWNER_DSN=fixture-owner\n"
        )
        units = render(
            directory, "http,protocols,workers", 18090, smtp=True, federation=17443
        )
        assert set(units) == {
            "protocols.service",
            "protocols.socket",
            "protocols-smtp.socket",
            "protocols-submission.socket",
            "protocols-federation.socket",
        }
        assert sorted(
            line
            for line in units["protocols.service"].splitlines()
            if line.startswith("Environment=SETJOIND_SOCKET_")
        ) == [
            "Environment=SETJOIND_SOCKET_FEDERATION=127.0.0.1:17443",
            "Environment=SETJOIND_SOCKET_HTTP=127.0.0.1:18090",
            "Environment=SETJOIND_SOCKET_SMTP=127.0.0.1:2525",
            "Environment=SETJOIND_SOCKET_SUBMISSION=127.0.0.1:2587",
        ]
        for file in (
            "setjoind.env",
            "setjoind-auth.env",
            "federation.env",
            "smtp.env",
            "tls.env",
            "storage.env",
        ):
            text = (directory / file).read_text()
            assert "fixture-owner" not in text and "fixture-private" not in text
        print("Disposable setjoind service and socket rendering: PASS")


if __name__ == "__main__":
    main()
