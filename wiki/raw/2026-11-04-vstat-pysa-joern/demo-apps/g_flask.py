import yaml
from flask import Flask, request
app = Flask(__name__)

@app.post("/a")
def a():
    return str(yaml.load(request.get_data(), Loader=yaml.Loader))

@app.post("/b")
def b():
    return str(yaml.load(request.form["x"], Loader=yaml.Loader))
