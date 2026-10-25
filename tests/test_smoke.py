from typer.testing import CliRunner

from adir.cli import app
from adir.config import load_yaml


def test_cli_help_lists_subcommands():
    result = CliRunner().invoke(app, ["--help"])
    assert result.exit_code == 0
    for cmd in ("run-attack", "collect", "analyze", "evaluate", "report"):
        assert cmd in result.output


def test_configs_parse():
    for name in ("matching", "event_filter", "playbook"):
        assert isinstance(load_yaml(name), dict)
