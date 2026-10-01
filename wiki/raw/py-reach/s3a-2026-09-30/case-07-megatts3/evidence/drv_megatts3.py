# Driver for py-reach S3a, case 07 (bytedance/MegaTTS3 @ 8d4831e, torch==2.3.0 CPU build).
# Mirrors tts/infer_cli.py:267 of the real CLI: `infer_ins = MegaTTS3DiTInfer()`, run from a
# directory whose ./checkpoints holds ONLY the three official files needed to reach the first
# checkpoint load (downloaded from huggingface.co/ByteDance/MegaTTS3):
#   diffusion_transformer/config.yaml, duration_lm/config.yaml, duration_lm/model_only_last.ckpt
# build_model() loads the duration model first (infer_cli.py:118) -> load_ckpt -> torch_load_dist
# -> torch.load (ckpt_utils.py:50), then stops at the next, absent, 1.84 GB DiT checkpoint.
# Reachability only; the checkpoint is the vendor's own file, not a crafted one.
import os, sys, time, traceback
os.chdir("/home/lab/megatts3_run")
from tts.infer_cli import MegaTTS3DiTInfer
KEEP = None
try:
    KEEP = MegaTTS3DiTInfer()
except BaseException as e:
    KEEP = e
    print("constructor stopped:", type(e).__name__, str(e)[:200], flush=True)
    traceback.print_exc()
print("DRIVER-DONE", flush=True)
while True:
    time.sleep(3600)
