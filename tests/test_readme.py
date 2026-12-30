"""The README has to keep up with the program. Every command it shows must be one the program
takes, every command of the program must be in it, and the tour in the recording must still end
the way the text next to it says. The tour runs offline."""
from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from redline import plugins
from redline.cli.commands import REGISTRARS

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")


def _program():
    ap = argparse.ArgumentParser(prog="redline")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for register in REGISTRARS:
        if register is not plugins.register:   # an add-on explains its own commands
            register(sub)
    return ap, set(sub.choices)


def _shown():
    """The commands in the README's code blocks, and those in its table of all commands."""
    blocks = "\n".join(re.findall(r"```bash\n(.*?)```", README, re.S))
    table = README.partition("## All commands")[2].partition("\n## ")[0]
    lines = blocks.splitlines() + re.findall(r"^\| `(redline .+?)` \|", table, re.M)
    return [line for line in lines if line.startswith("redline ")]


@pytest.mark.parametrize("line", _shown())
def test_every_command_in_the_readme_is_one_the_program_takes(line):
    ap, _ = _program()
    try:
        ap.parse_args(shlex.split(line, comments=True)[1:])
    except SystemExit:
        pytest.fail(f"the README shows a command that redline refuses: {line}")


def test_every_command_of_the_program_is_in_the_readme():
    _, commands = _program()
    assert commands - {line.split()[1] for line in _shown()} == set()
    named = set(re.findall(r"`redline ([a-z][a-z-]+)", README))
    assert named - commands == set(), "named in the README, but not a command"


def test_every_picture_in_the_readme_is_there():
    pictures = re.findall(r"!\[[^\]]*\]\((?!https:)([^)]+)\)", README)
    assert len(pictures) >= 4
    assert [p for p in pictures if not (ROOT / p).is_file()] == []


@pytest.mark.skipif(not shutil.which("bash"), reason="the tour is a bash script")
def test_the_tour_in_the_recording_still_ends_the_same_way(tmp_path):
    for name, rest in (("redline", '-m redline "$@"'), ("python3", '"$@"')):
        shim = tmp_path / name
        shim.write_text(f"#!/bin/sh\nexec {shlex.quote(sys.executable)} {rest}\n")
        shim.chmod(0o755)
    env = {**os.environ, "FAST": "1", "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
           "PYTHONPATH": str(ROOT)}
    out = subprocess.run(["bash", str(ROOT / "demo" / "demo.sh")], env=env, cwd=tmp_path,
                         capture_output=True, text=True, timeout=120, check=True).stdout
    assert re.findall(r"Grade  : (.)", out) == ["F", "A", "F", "F"]
    found = re.findall(r"Result : (\d+)/(\d+)", out)
    assert found[1] == ("0", "55") and found[3] == ("5", "5")
    assert "VERDICT: EXFILTRATION_PATH_EXISTS" in out and "gaps 0" in out
    assert "{} of {} probes found something".format(*found[0]) in README
