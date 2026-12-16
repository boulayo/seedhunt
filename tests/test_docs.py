#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Leonardo Boulay
"""The guides say what the program does: every model written in them loads, every option they name exists.

    python tests/test_docs.py ./seedhunt

A fenced block marked `model` in a guide is a whole model: `seedhunt plan` must take it, with the files of examples/
next to it.  An option or a command a guide names must be one the usage text of the program names (or an option of a
script in the folder of the guide), and a file it links to must be there."""
import os, pathlib, re, shutil, subprocess, sys, tempfile

if hasattr(sys.stdout, "reconfigure"):                       # a Windows console in another code page must not stop the report
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
EXE = os.path.abspath(sys.argv[1])
ROOT = pathlib.Path(__file__).resolve().parent.parent
GUIDES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md")), *sorted(ROOT.glob("campaigns/**/README.md")), ROOT / "examples" / "README.md"]
fails = 0


def check(name, cond, detail=""):
    global fails
    print(("ok    " if cond else "FAIL  ") + name + (("  " + str(detail)) if detail and not cond else ""), flush=True)
    fails += 0 if cond else 1


def parts(text):
    """A guide taken apart: its fenced blocks as (language, body), and the text outside them."""
    blocks, outside, language, body = [], [], None, []
    for line in text.splitlines():
        if not line.startswith("```"):
            (outside if language is None else body).append(line)
        elif language is None:
            language, body = line[3:].strip(), []
        else:
            blocks.append((language, "\n".join(body) + "\n"))
            language = None
    return blocks, "\n".join(outside)


OPTION = r"(?<![\w-])--[a-z][a-z-]*"

with tempfile.TemporaryDirectory() as TMP:
    env = dict(os.environ, SEEDHUNT_HOME=TMP)

    def run(*args):
        p = subprocess.run([EXE, *args], capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=TMP, timeout=600, env=env)
        return p.returncode, p.stdout + p.stderr

    for f in (ROOT / "examples").iterdir():
        if f.suffix == ".txt":
            shutil.copy(f, TMP)
    rc, usage = run("help")
    options = set(re.findall(OPTION, usage))
    commands = set(re.findall(r"^  ([a-z]+) ", usage, re.M))
    for guide in GUIDES:
        if not guide.exists():
            check("%s is there" % guide.relative_to(ROOT).as_posix(), False)
            continue
        text, name = guide.read_text(encoding="utf-8"), guide.relative_to(ROOT).as_posix()
        blocks, prose = parts(text)
        models = [body for language, body in blocks if language == "model"]
        bad = []
        for i, model in enumerate(models):
            path = pathlib.Path(TMP, "guide.model")
            path.write_text(model, encoding="utf-8")
            rc, out = run("plan", str(path), "--tune", "none", "--rate", "100000", "--gpu", "off", "--top", "0")
            if rc != 0 or "never uses" in out or "not used" in out:
                bad.append((i + 1, model.splitlines()[:3], out.strip().splitlines()[-2:]))
        if models:
            check("%s: its %d models load, and none defines what it does not use" % (name, len(models)), not bad, bad[:2])
        code = "\n".join(re.findall(r"`([^`\n]+)`", prose) + [body for language, body in blocks if language != "model"])
        scripts = set(re.findall(OPTION, "".join(f.read_text(encoding="utf-8") for f in guide.parent.glob("*.py"))))   # the scripts beside it
        unknown = sorted(set(re.findall(OPTION, code)) - options - scripts)
        check("%s: every option it names is an option of the program, or of a script in its folder" % name, not unknown, unknown)
        named = set(re.findall(r"seedhunt(?:\.exe)? ([a-z]+)\b", code))
        check("%s: every command it names is a command of the program" % name, named <= commands | {"help"}, sorted(named - commands))
        lost = [t for t in re.findall(r"\]\((?!https?:|#|mailto:)([^)#]+)", text) if not (guide.parent / t).exists()]
        check("%s: every file it links to is there" % name, not lost, lost)

print("\n%s" % ("ALL TESTS PASSED" if not fails else f"{fails} TEST(S) FAILED"))
sys.exit(1 if fails else 0)
