"""CLI `adir`: run-attack | collect | analyze | evaluate | report."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

app = typer.Typer(
    no_args_is_help=True,
    help="AD Investigation & Response: порівняльна оцінка виявлення атак.",
)

RunDir = Annotated[Path, typer.Argument(help="Тека прогону в runs/")]


def _not_implemented(command: str) -> None:
    typer.echo(f"`{command}` ще не реалізовано.", err=True)
    raise typer.Exit(code=1)


@app.command("run-attack")
def run_attack(
    chain: Annotated[str, typer.Argument(help="Назва ланцюга з config/chains/")],
) -> None:
    """Запустити ланцюг атак через Caldera і записати еталон."""
    _not_implemented("run-attack")


@app.command()
def collect(run_dir: RunDir) -> None:
    """Вивантажити події й алерти з Elastic у заморожений знімок прогону."""
    _not_implemented("collect")


@app.command()
def analyze(
    run_dir: RunDir,
    analyzer: Annotated[str, typer.Option(help="rules | single_pass | agent")],
    repeats: Annotated[int, typer.Option(help="Кількість повторів для LLM-аналізаторів")] = 5,
) -> None:
    """Прогнати аналізатор на замороженому знімку подій."""
    _not_implemented("analyze")


@app.command()
def evaluate(run_dir: RunDir) -> None:
    """Зіставити висновки аналізаторів з еталоном і порахувати метрики."""
    _not_implemented("evaluate")


@app.command()
def report(
    runs: Annotated[list[Path], typer.Argument(help="Теки прогонів для звіту")],
) -> None:
    """Згенерувати HTML-звіт."""
    _not_implemented("report")


if __name__ == "__main__":
    app()
