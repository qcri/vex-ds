from pathlib import Path
from tests.unit.test_open_review_fixes import _run_coverage_runner


def _lib(tmp_path):
    lib = tmp_path / "site-packages" / "fakelib"
    lib.mkdir(parents=True)
    (lib / "__init__.py").write_text(
        "def load(s):\n    '''Doc.'''\n    return s\n\n\ndef other(s):\n    return s\n")
    return tmp_path / "site-packages"


def test_importing_the_library_is_not_reaching_its_function(tmp_path):
    """#42 review point 1: coverage marks a function's `def` line on import."""
    sp = _lib(tmp_path)
    app = "import fakelib\ndef main():\n    fakelib.other('x')\nmain()\n"
    tr = _run_coverage_runner(tmp_path, app, libreach_file="fakelib", libreach_func="load",
                              extra_syspath=[sp])
    assert tr["library_file_reached"] is True
    assert tr["library_function_reached"] is False


def test_calling_the_function_reaches_it(tmp_path):
    sp = _lib(tmp_path)
    app = "import fakelib\ndef main():\n    fakelib.load('x')\nmain()\n"
    tr = _run_coverage_runner(tmp_path, app, libreach_file="fakelib", libreach_func="load",
                              extra_syspath=[sp])
    assert tr["library_function_reached"] is True
