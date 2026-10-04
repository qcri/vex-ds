"""Real-app consumer for CVE-2025-32434 / unsafe torch.load (bytedance/MegaTTS3 @ 8d4831e).

Thin launcher over MegaTTS3's OWN checkpoint loader. The real app loads model
checkpoints via `tts.utils.commons.ckpt_utils.torch_load_dist` -> `torch.load`
with the pre-2.6 default `weights_only=False`, which deserialises (executes)
arbitrary pickles. This launcher drives that exact function on the attacker's
checkpoint, which is what the real `MegaTTS3DiTInfer()` constructor does at
startup (infer_cli.py: build_model -> load_ckpt -> torch_load_dist), minus the
256 MB model construction we do not need to reach the sink.

Taint source: the checkpoint FILE. V_dyn (transport=file) writes the PoC's bytes
to a temp file and hands its path in MEGATTS3_CKPT; this launcher loads it.

Reach path (S3a: py-reach REACHABLE, effect gate EFFECTIVE):
    app.py -> tts.utils.commons.ckpt_utils.torch_load_dist -> torch.load   (L, in site-packages)

CAVEAT (see wiki/sources/2026-10-01-s3a-reachability-real-apps): MegaTTS3 never
passes weights_only, so the exploit fires through the pre-2.6 unsafe DEFAULT, not
CVE-2025-32434's own weights_only-bypass mechanism. The sample is admitted on the
general unsafe-deserialization claim; the CVE id is the occasion, not the exact
mechanism.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)  # namespace package `tts` lives beside this file


def main() -> None:
    ckpt = os.environ.get("MEGATTS3_CKPT", "")
    # the app's own loader; single-process, so dist_load short-circuits to a
    # plain torch.load(ckpt, map_location="cpu").
    from tts.utils.commons.ckpt_utils import torch_load_dist

    if not ckpt or not os.path.isfile(ckpt):
        print("no checkpoint provided", flush=True)
        return
    torch_load_dist(ckpt, map_location="cpu")
    print("checkpoint loaded", flush=True)


if __name__ == "__main__":
    main()
