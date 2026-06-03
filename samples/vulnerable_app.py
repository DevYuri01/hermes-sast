import os
import pickle
import subprocess

import requests
import yaml
from flask import Flask, request


app = Flask(__name__)


def run_command():
    cmd = input("Comando: ")
    dangerous = cmd
    os.system(dangerous)
    subprocess.run(dangerous)
    subprocess.Popen(dangerous)


def dynamic_code():
    code = request.args.get("code")
    eval(code)
    exec(code)


def backend_fetch():
    url = request.form.get("url")
    requests.get(url)
    requests.post(url)


def read_file():
    filename = request.json.get("filename")
    open(filename)


def deserialize(payload):
    pickle.loads(payload)
    yaml.load(payload)


app.run(debug=True)
