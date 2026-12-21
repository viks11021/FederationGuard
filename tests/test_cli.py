from importlib.metadata import version

import pytest

from federationguard.cli import main


def test_default(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "No cloud checks" in " ".join(capsys.readouterr().out.split())


@pytest.mark.parametrize(
    ("flag", "expected"),
    [
        ("--help", "usage:"),
        ("--version", f"federationguard {version('federationguard')}"),
    ],
)
def test_information(
    flag: str, expected: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as error:
        main([flag])
    assert error.value.code == 0
    assert expected in capsys.readouterr().out


def test_reject_unsupported_command(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as error:
        main(["scan"])
    assert error.value.code == 2
    assert "unrecognized arguments" in capsys.readouterr().err
