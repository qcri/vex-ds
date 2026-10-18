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


# #42 review, round 2, point 1: line coverage marks a body that sits on the `def`
# line when the module is imported, and a `main` that never ran when the module
# exits at top level. The runner now reads arcs (a jump INTO the function).

def _one_liner_lib(tmp_path, first_line=""):
    lib = tmp_path / "site-packages" / "onelib"
    lib.mkdir(parents=True)
    (lib / "__init__.py").write_text(first_line + "def load(s): return s\n")
    return tmp_path / "site-packages"


def test_a_one_line_function_is_not_reached_by_importing_it(tmp_path):
    sp = _one_liner_lib(tmp_path, "VERSION = 1\n")
    app = "import onelib\ndef main():\n    return 0\nmain()\n"
    tr = _run_coverage_runner(tmp_path, app, libreach_file="onelib", libreach_func="load",
                              extra_syspath=[sp])
    assert tr["library_file_reached"] is True and tr["library_function_reached"] is False


def test_a_one_line_function_is_reached_by_calling_it(tmp_path):
    sp = _one_liner_lib(tmp_path, "VERSION = 1\n")
    app = "import onelib\ndef main():\n    onelib.load('x')\nmain()\n"
    tr = _run_coverage_runner(tmp_path, app, libreach_file="onelib", libreach_func="load",
                              extra_syspath=[sp])
    assert tr["library_function_reached"] is True


def test_a_one_line_function_on_line_1_never_reads_as_reached(tmp_path):
    """Its entry arc is the module's own (-1, 1): ambiguous, so not counted. That
    can only reject a program, never admit one."""
    sp = _one_liner_lib(tmp_path)
    app = "import onelib\ndef main():\n    onelib.load('x')\nmain()\n"
    tr = _run_coverage_runner(tmp_path, app, libreach_file="onelib", libreach_func="load",
                              extra_syspath=[sp])
    assert tr["library_function_reached"] is False


def test_a_main_that_never_ran_is_not_the_location(tmp_path):
    """Cathrine's repro: the module exits at top level, `main` is never called."""
    app = "import sys\ndef main(): print('x')\nsys.exit(3)\n"
    tr = _run_coverage_runner(tmp_path, app, location_func="main")
    assert tr["location_reached"] is False and tr["app_started"] is False


def test_a_called_one_line_main_is_the_location(tmp_path):
    app = "import sys\ndef main(): print('x')\nmain()\n"
    tr = _run_coverage_runner(tmp_path, app, location_func="main")
    assert tr["location_reached"] is True and tr["app_started"] is True


def test_decorated_and_async_functions_are_reached_only_when_called(tmp_path):
    lib = tmp_path / "site-packages" / "declib"
    lib.mkdir(parents=True)
    (lib / "__init__.py").write_text(
        "import functools, asyncio\n\n"
        "@functools.lru_cache\n@functools.wraps(len)\ndef load(s):\n    return s\n\n"
        "async def aload(s):\n    return s\n")
    sp = tmp_path / "site-packages"
    for run in "abc":
        (tmp_path / run).mkdir()
    imported = _run_coverage_runner(tmp_path / "a", "import declib\ndef main():\n    return 0\nmain()\n",
                                    libreach_file="declib", libreach_func="load", extra_syspath=[sp])
    called = _run_coverage_runner(tmp_path / "b", "import declib\ndef main():\n    declib.load('x')\nmain()\n",
                                  libreach_file="declib", libreach_func="load", extra_syspath=[sp])
    awaited = _run_coverage_runner(
        tmp_path / "c", "import asyncio, declib\ndef main():\n    asyncio.run(declib.aload('x'))\nmain()\n",
        libreach_file="declib", libreach_func="aload", extra_syspath=[sp])
    assert imported["library_function_reached"] is False
    assert called["library_function_reached"] is True
    assert awaited["library_function_reached"] is True
