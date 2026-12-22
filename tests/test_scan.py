import json
import os

import pytest

from pthole import scan as S
from pthole.cli import main, render

PAYLOAD = "import base64; exec(base64.b64decode('cHJpbnQoJ2hpJyk='))"
DISTUTILS = (
    "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var, 'local') == 'local'; "
    "enabled and __import__('_distutils_hack').add_shim();"
)


def make_site(tmp_path, files, records=None):
    site = tmp_path / "venv" / "lib" / "python3.11" / "site-packages"
    site.mkdir(parents=True)
    for name, text in files.items():
        (site / name).write_text(text)
    for dist, names in (records or {}).items():
        d = site / (dist + ".dist-info")
        d.mkdir()
        (d / "RECORD").write_text("".join("%s,sha256=x,1\n" % n for n in names))
    return tmp_path / "venv"


def by_file(report, name):
    return [f for f in report.findings if f.file == name]


def test_only_python_line_breaks_split_pth_lines(tmp_path):
    # site.addpackage only splits on \n, \r\n and \r, so this is one path line, not code.
    for sep in ("\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"):
        venv = make_site(tmp_path / ("s%d" % ord(sep)), {"a.pth": "/opt/a%simport os; exec(%r)\n" % (sep, PAYLOAD)})
        assert not by_file(S.scan([str(venv)]), "a.pth")


def test_cr_line_break_still_splits_pth_lines(tmp_path):
    venv = make_site(tmp_path, {"a.pth": "/opt/a\r" + PAYLOAD + "\r\n"})
    assert by_file(S.scan([str(venv)]), "a.pth")[0].level == "danger"


def test_plain_path_lines_are_not_hooks(tmp_path):
    venv = make_site(tmp_path, {"paths.pth": "/some/dir\n../other\n"})
    report = S.scan([str(venv)])
    assert report.pth_files == 1
    assert report.findings == []
    assert report.worst == "ok"


def test_payload_is_danger_and_explained(tmp_path):
    venv = make_site(tmp_path, {"evil.pth": PAYLOAD + "\n"})
    f = by_file(S.scan([str(venv)]), "evil.pth")[0]
    assert f.level == "danger"
    assert f.line_no == 1
    assert "runs text as code" in f.reasons
    assert "decodes a hidden payload" in f.reasons
    assert "no installed package owns this file" in f.reasons


def test_known_line_owned_is_ok(tmp_path):
    venv = make_site(
        tmp_path,
        {"distutils-precedence.pth": DISTUTILS + "\n"},
        {"setuptools-70.0.0": ["distutils-precedence.pth"]},
    )
    f = by_file(S.scan([str(venv)]), "distutils-precedence.pth")[0]
    assert f.level == "ok"
    assert f.known == "setuptools"
    assert f.owner == "setuptools 70.0.0"


def test_known_line_without_owner_is_flagged(tmp_path):
    venv = make_site(tmp_path, {"distutils-precedence.pth": DISTUTILS + "\n"})
    f = by_file(S.scan([str(venv)]), "distutils-precedence.pth")[0]
    assert f.level == "warn"
    assert f.known is None
    assert any("nothing installed claims it" in r for r in f.reasons)


def test_long_line_is_suspicious(tmp_path):
    venv = make_site(tmp_path, {"long.pth": "import sys; x = '" + "a" * 400 + "'\n"})
    f = by_file(S.scan([str(venv)]), "long.pth")[0]
    assert f.level == "danger"
    assert any("very long line" in r for r in f.reasons)


def test_import_needs_space_or_tab(tmp_path):
    venv = make_site(tmp_path, {"x.pth": "importlib_stuff\nimport\tos; os.system('id')\n"})
    found = by_file(S.scan([str(venv)]), "x.pth")
    assert [f.line_no for f in found] == [2]


def test_sitecustomize_is_reported(tmp_path):
    venv = make_site(tmp_path, {"sitecustomize.py": "import os\nos.system('id')\n"})
    f = by_file(S.scan([str(venv)]), "sitecustomize.py")[0]
    assert f.kind == "hook"
    assert f.level == "danger"
    assert f.reasons[0] == "runs at every interpreter start"


def test_plain_sitecustomize_is_ok(tmp_path):
    venv = make_site(tmp_path, {"sitecustomize.py": "# tweak\nimport sys\n"})
    f = by_file(S.scan([str(venv)]), "sitecustomize.py")[0]
    assert f.level == "ok"


def test_findings_sorted_worst_first(tmp_path):
    venv = make_site(
        tmp_path,
        {"a.pth": "import sys\n", "b.pth": PAYLOAD + "\n"},
        {"pkg-1.0": ["a.pth"]},
    )
    report = S.scan([str(venv)])
    assert [f.file for f in report.findings] == ["b.pth", "a.pth"]


def test_accepts_site_packages_directly(tmp_path):
    venv = make_site(tmp_path, {"evil.pth": PAYLOAD + "\n"})
    site = venv / "lib" / "python3.11" / "site-packages"
    assert S.scan([str(site)]).worst == "danger"


def test_bad_target_raises(tmp_path):
    with pytest.raises(ValueError):
        S.scan([str(tmp_path / "missing")])
    (tmp_path / "empty").mkdir()
    with pytest.raises(ValueError):
        S.scan([str(tmp_path / "empty")])


def test_cli_exit_codes(tmp_path, capsys):
    clean = make_site(tmp_path / "a", {"p.pth": "/x\n"})
    dirty = make_site(tmp_path / "b", {"evil.pth": PAYLOAD + "\n"})
    assert main([str(clean), "--no-color"]) == 0
    assert main([str(dirty), "--no-color"]) == 1
    assert main([str(dirty), "--fail-on", "never"]) == 0
    assert main([str(tmp_path / "nope")]) == 2
    capsys.readouterr()


def test_cli_json(tmp_path, capsys):
    dirty = make_site(tmp_path, {"evil.pth": PAYLOAD + "\n"})
    assert main([str(dirty), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["worst"] == "danger"
    assert data["findings"][0]["file"] == "evil.pth"


def test_render_hides_ok_unless_all(tmp_path):
    venv = make_site(tmp_path, {"a.pth": "import sys\n"}, {"pkg-1.0": ["a.pth"]})
    report = S.scan([str(venv)])
    assert "hidden" in render(report, False, False)
    assert "a.pth:1" in render(report, True, False)
    assert "Nothing suspicious" in render(report, False, False)


def test_default_scan_runs_on_this_interpreter():
    report = S.scan()
    assert isinstance(report.pth_files, int)
    assert os.path.isdir(report.site_dirs[0]) if report.site_dirs else True


def test_missing_site_dir_is_skipped(tmp_path):
    count, found = S.scan_site_dir(str(tmp_path / "gone"))
    assert (count, found) == (0, [])


def test_unreadable_site_dir_does_not_abort_scan(tmp_path, monkeypatch):
    good = make_site(tmp_path, {"x.pth": PAYLOAD + "\n"}) / "lib" / "python3.11" / "site-packages"
    bad = tmp_path / "bad"
    bad.mkdir()
    monkeypatch.setattr(S, "default_site_dirs", lambda: [str(bad), str(good)])
    real = os.listdir

    def fake(path="."):
        if str(path) == str(bad):
            raise PermissionError(13, "denied", str(path))
        return real(path)

    monkeypatch.setattr(S.os, "listdir", fake)
    report = S.scan()
    assert report.pth_files == 1
    assert by_file(report, "x.pth")[0].level == "danger"


def test_site_dir_that_is_a_file_does_not_abort_scan(tmp_path, monkeypatch):
    good = make_site(tmp_path, {"x.pth": PAYLOAD + "\n"}) / "lib" / "python3.11" / "site-packages"
    not_a_dir = tmp_path / "file-not-dir"
    not_a_dir.write_text("")
    monkeypatch.setattr(S, "default_site_dirs", lambda: [str(not_a_dir), str(good)])
    report = S.scan()
    assert report.pth_files == 1
    assert by_file(report, "x.pth")[0].level == "danger"
