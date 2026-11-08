import yaml
from flask import Flask, request
app = Flask(__name__)

@app.post("/a")
def a():
    with open("conf.yaml") as f:
        cfg = yaml.load(f.read(), Loader=yaml.Loader)
    return str(cfg) + request.get_data(as_text=True)
