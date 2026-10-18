"""Benign check of transformers' torch.load guard: save a tiny random BERT as pytorch_model.bin,
load it back with from_pretrained, and log torch.load's weights_only argument and the guard call."""
import json, sys, tempfile, traceback
import torch, transformers
from transformers import BertConfig, BertModel

log = []
real_load = torch.load
def traced_load(*a, **kw):
    log.append({"call": "torch.load", "weights_only": kw.get("weights_only"),
                "caller": [f"{f.filename.split('site-packages/')[-1].split('/w/')[-1]}:{f.lineno}" for f in traceback.extract_stack()[-4:-1]]})
    return real_load(*a, **kw)
torch.load = traced_load
guard = None
try:
    from transformers.utils import import_utils
    guard = getattr(import_utils, "check_torch_load_is_safe", None)
except Exception:
    pass
if guard:
    def traced_guard(*a, **kw):
        log.append({"call": "check_torch_load_is_safe"})
        return guard(*a, **kw)
    import_utils.check_torch_load_is_safe = traced_guard
    import transformers.modeling_utils as mu
    if hasattr(mu, "check_torch_load_is_safe"):
        mu.check_torch_load_is_safe = traced_guard

d = sys.argv[1]
if len(sys.argv) > 2 and sys.argv[2] == "save":
    cfg = BertConfig(vocab_size=50, hidden_size=16, num_hidden_layers=1, num_attention_heads=2, intermediate_size=32)
    torch.manual_seed(0)
    BertModel(cfg).save_pretrained(d, safe_serialization=False)   # an ordinary .bin, no payload
    print("saved", sorted(__import__("os").listdir(d))); sys.exit(0)
result = {"torch": torch.__version__, "transformers": transformers.__version__, "guard_defined": bool(guard)}
try:
    BertModel.from_pretrained(d, use_safetensors=False)
    result["loaded"] = True
except Exception as e:
    result["loaded"] = False; result["error"] = f"{type(e).__name__}: {str(e)[:220]}"
result["calls"] = [c for c in log if not (c["call"] == "torch.load" and any("drv_guard" in x for x in c["caller"]) and False)]
print(json.dumps(result, indent=1))
