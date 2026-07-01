from __future__ import annotations

from soc.cli import main


def test_eval_command_passes():
    assert main(["eval"]) == 0


def test_queue_command():
    assert main(["queue"]) == 0


def test_investigate_command():
    assert main(["investigate", "--id", "a3"]) == 0


def test_investigate_unknown_alert():
    assert main(["investigate", "--id", "does-not-exist"]) == 1


def test_demo_command():
    assert main(["demo"]) == 0
