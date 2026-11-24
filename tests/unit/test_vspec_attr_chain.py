"""The sink matcher on a submodule reached through its package: `pa.ipc.open_stream(...)`.

featurebyte (realworld-direct) reads its upload with `import pyarrow as pa` and
`pa.ipc.open_stream(buf)`; before this form was matched, V_spec found 0 calls in the app.
"""

import libcst as cst
import pytest

from vexds.verify.spec import _all_location_calls, app_sink_sites


def _n(source: str, target: str) -> int:
    return len(_all_location_calls(cst.parse_module(source), target))


@pytest.mark.parametrize("target", ["ipc.open_stream", "pyarrow.ipc.open_stream"])
@pytest.mark.parametrize("source", [
    "import pyarrow as pa\nr = pa.ipc.open_stream(b)\n",
    "import pyarrow.ipc as ipc\nr = ipc.open_stream(b)\n",
    "from pyarrow import ipc\nr = ipc.open_stream(b)\n",
])
def test_every_way_of_reaching_the_submodule_is_the_call(source, target):
    assert _n(source, target) == 1


def test_a_plain_package_import_needs_the_target_to_name_the_package():
    # `import pyarrow` binds no alias (`_receiver_maps` records aliases and from-imports
    # only), so the chain's first name counts only when the target names it.
    src = "import pyarrow\nr = pyarrow.ipc.open_stream(b)\n"
    assert _n(src, "pyarrow.ipc.open_stream") == 1
    assert _n(src, "ipc.open_stream") == 0


@pytest.mark.parametrize("source", [
    # an attribute of an object, not the module
    "import pyarrow as pa\nr = self.ipc.open_stream(b)\n",
    "import pyarrow as pa\nr = client.ipc.open_stream(b)\n",
    # another package's submodule of the same name
    "import otherlib as pa\nr = pa.ipc.open_stream(b)\n",
    # the same package, another submodule
    "import pyarrow as pa\nr = pa.flight.open_stream(b)\n",
])
def test_a_lookalike_chain_is_not_the_call(source):
    assert _n(source, "pyarrow.ipc.open_stream") == 0


def test_the_two_part_forms_are_unchanged():
    src = "import pyarrow.parquet as pq\nt = pq.read_table(p)\nu = obj.reader.read_table(p)\n"
    assert _n(src, "parquet.read_table") == 1


def test_featurebytes_reader_is_a_sink_site():
    # featurebyte 43650b9, featurebyte/common/utils.py dataframe_from_arrow_stream (abridged)
    utils = ("from io import BytesIO\n\nimport pandas as pd\nimport pyarrow as pa\n\n\n"
             "def dataframe_from_arrow_stream(buffer):\n"
             "    if isinstance(buffer, bytes):\n        input_buffer = BytesIO(buffer)\n"
             "    else:\n        input_buffer = buffer\n\n"
             "    reader = pa.ipc.open_stream(input_buffer)\n"
             "    return reader.read_all().to_pandas()\n")
    assert app_sink_sites({"featurebyte/common/utils.py": utils}, "ipc.open_stream") == {
        "featurebyte/common/utils.py": 1}
