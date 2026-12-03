# pthole

pthole lists the code that Python runs by itself every time it starts, and tells you which of those hooks look wrong.

![pthole demo](docs/demo.gif)

## The problem

Drop a file ending in `.pth` into `site-packages` and Python reads it at startup. Most lines are plain folder paths. A line that begins with `import` is different: Python executes it, before your script, in every run, with no import in your code and nothing in your logs.

Packages use this for honest reasons (editable installs, namespace packages, coverage). Attackers use it for the same reason: in March 2026 a release of `litellm` shipped a `litellm_init.pth` that stole credentials, and the issue about it collected nearly 800 thumbs-up (https://github.com/BerriAI/litellm/issues/24512). Reading the package's Python code would not have shown it, because the payload never sat in the package's modules.

pip will not list these files for you. `pip list` shows packages, not startup hooks.

![pthole capture](docs/capture.png)

## Install

One command, no account, no dependencies besides Python 3.9 or newer:

```
pipx install git+https://github.com/MikeFTV/pthole
```

Or run it once without installing: `uvx --from git+https://github.com/MikeFTV/pthole pthole`

## Try it

With no argument, pthole checks the interpreter you are running. This is the real output in a fresh virtualenv with only pthole installed:

```
$ pthole
pthole 0.1.0  1 site dir, 0 .pth files, 0 startup hooks

Nothing suspicious runs at startup.
```

You can also point it at any virtualenv or `site-packages` folder, which is handy for the one you are about to ship in a Docker image:

```
$ pthole .venv
```

The demo above does this in a throwaway virtualenv with a harmless file named `fastjson_init.pth`. Its single line decodes a base64 string and runs it with `exec`, the same trick a real stealer would use, except this one only prints a sentence. Step by step:

1. `.venv/bin/python -c "print('hello from my script')"` prints the sentence from the hook twice, then your own line. The hook ran before your code. It ran twice, most likely because a Linux venv has a `lib64` link that points back to `lib`, so Python reads the same folder twice.
2. `pthole .venv` reports `DANGER fastjson_init.pth:1`. It shows the line, the reasons (runs text as code, decodes a hidden payload) and the fact that no installed package owns the file.
3. After the file is deleted, the same command says nothing suspicious runs at startup.

Useful flags:

```
pthole --all            also list the known and harmless hooks
pthole --json           machine readable report
pthole --fail-on danger exit 1 only for DANGER (default: WARN or worse)
pthole --no-color       plain text
```

Exit codes: 0 clean, 1 something at or above `--fail-on`, 2 bad argument. That makes it easy to drop into CI after `pip install`:

```yaml
- run: pip install -r requirements.txt
- run: pipx run --spec git+https://github.com/MikeFTV/pthole pthole --fail-on danger
```

## How it works

```
 site-packages/                          pthole
 ├─ *.pth  ──── lines starting "import" ──▶ keep only those lines
 ├─ sitecustomize.py / usercustomize.py ──▶ read whole file
 └─ *.dist-info/RECORD ───────────────────▶ which package owns this file?
                                              │
              score each line: exec/eval, decoding, subprocess, network,
              very long line, no owner  ──────┤
                                              ▼
                         ok (known and owned) / WARN / DANGER
```

The score is a plain sum of signals, defined in `pthole/scan.py`. A line that matches a hook shipped by setuptools, virtualenv, coverage or an editable install counts as known, but only if a `.dist-info/RECORD` claims the file. The same text in an orphan file gets a warning.

## Limits

- It reads files. It never imports or runs anything it finds.
- It is a heuristic. A patient attacker can write a hook that scores zero, for example one that only imports a module named like a real one. The owner check helps there, but a malicious package owns its own files too.
- Only `.pth` files, `sitecustomize.py` and `usercustomize.py` are covered. Code hidden inside a package's regular modules is out of scope.
- Environments built without `RECORD` files (some system packages) show every hook as unowned, so expect more warnings there.
- The `litellm` case is cited as the reason the tool exists. The demo uses a made-up package and a harmless payload.

## Development

```
pip install -e '.[dev]'
pytest
```

`scripts/make_demo.py` rebuilds `docs/demo.gif` and `docs/capture.png` by running the real tool in a temporary virtualenv. It needs Pillow.

MIT licence.
