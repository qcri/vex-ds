"""The sink matcher on a submodule reached through its package: `pa.ipc.open_stream(...)`.

featurebyte (realworld-direct) reads its upload with `import pyarrow as pa` and
`pa.ipc.open_stream(buf)`; before the chain form was matched, V_spec found 0 calls in the app.
The chain form is matched only for a target that names the package (its V_spec `must_call`,
`pyarrow.ipc.open_stream`); a two-part target (`ipc.open_stream`, the seed's `fq_call`)
matches exactly what it matched before (#164 review: otherwise `otherlib.ipc`,
`settings.ipc` and the app's own `Cfg.ipc` would count as sink calls).
"""

import libcst as cst
import pytest

from vexds.verify.spec import _all_location_calls, app_sink_sites

FULL, SHORT = "pyarrow.ipc.open_stream", "ipc.open_stream"


def _n(source: str, target: str) -> int:
    return len(_all_location_calls(cst.parse_module(source), target))


@pytest.mark.parametrize("source", [
    "import pyarrow as pa\nr = pa.ipc.open_stream(b)\n",
    "import pyarrow\nr = pyarrow.ipc.open_stream(b)\n",
])
def test_the_chain_form_is_the_call_of_the_target_that_names_its_package(source):
    assert _n(source, FULL) == 1


@pytest.mark.parametrize("source", [
    "import pyarrow as pa\nr = pa.ipc.open_stream(b)\n",
    "import pyarrow\nr = pyarrow.ipc.open_stream(b)\n",
])
def test_a_two_part_target_does_not_take_the_chain_form(source):
    assert _n(source, SHORT) == 0


@pytest.mark.parametrize("source", [
    "import pyarrow.ipc as ipc\nr = ipc.open_stream(b)\n",
    "from pyarrow import ipc\nr = ipc.open_stream(b)\n",
])
@pytest.mark.parametrize("target", [FULL, SHORT])
def test_the_submodule_imported_directly_matches_either_target_as_before(source, target):
    assert _n(source, target) == 1


@pytest.mark.parametrize("source", [
    # an attribute of an object, not the module
    "import pyarrow as pa\nr = self.ipc.open_stream(b)\n",
    "import pyarrow as pa\nr = client.ipc.open_stream(b)\n",
    # another package's submodule of the same name
    "import otherlib as pa\nr = pa.ipc.open_stream(b)\n",
    "import otherlib\nr = otherlib.ipc.open_stream(b)\n",
    # an imported object, not a package
    "from cfg import settings\nr = settings.ipc.open_stream(x)\n",
    # the app's own class
    "class Cfg:\n    pass\nr = Cfg.ipc.open_stream(x)\n",
    # the same package, another submodule
    "import pyarrow as pa\nr = pa.flight.open_stream(b)\n",
    # deeper than the target
    "import pyarrow as pa\nr = pa.lib.ipc.open_stream(b)\n",
])
@pytest.mark.parametrize("target", [FULL, SHORT])
def test_a_lookalike_chain_is_not_the_call(source, target):
    assert _n(source, target) == 0


def test_the_two_part_forms_are_unchanged():
    src = "import pyarrow.parquet as pq\nt = pq.read_table(p)\nu = obj.reader.read_table(p)\n"
    assert _n(src, "parquet.read_table") == 1


# featurebyte 43650b9, featurebyte/common/utils.py dataframe_from_arrow_stream (abridged)
UTILS = ("from io import BytesIO\n\nimport pandas as pd\nimport pyarrow as pa\n\n\n"
         "def dataframe_from_arrow_stream(buffer):\n"
         "    if isinstance(buffer, bytes):\n        input_buffer = BytesIO(buffer)\n"
         "    else:\n        input_buffer = buffer\n\n"
         "    reader = pa.ipc.open_stream(input_buffer)\n"
         "    return reader.read_all().to_pandas()\n")


def test_featurebytes_reader_is_found_by_its_must_call_not_by_its_fq_call():
    files = {"featurebyte/common/utils.py": UTILS}
    assert app_sink_sites(files, FULL) == {"featurebyte/common/utils.py": 1}
    assert app_sink_sites(files, SHORT) == {}
