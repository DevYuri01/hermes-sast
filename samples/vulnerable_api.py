"""
Arquivo vulnerável para teste do Hermes SAST.
Uso educacional/defensivo: não execute em produção.
"""

import os
import pickle
import sqlite3
import requests
import yaml
from flask import Flask, request, jsonify, send_file
from flask_cors import CORS

app = Flask(__name__)
CORS(app, origins="*")

# Secret hardcoded
API_KEY = "FAKE-API-KEY-123456"
JWT_SECRET = "fake-jwt-secret-exposed"


class User:
    def __init__(self, username=None, email=None, role="user", is_admin=False):
        self.username = username
        self.email = email
        self.role = role
        self.is_admin = is_admin


@app.route("/user/<user_id>")
def get_user(user_id):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()

    # SQL Injection: f-string com dado vindo da rota
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)

    result = cursor.fetchone()
    return jsonify({"user": result})


@app.route("/search")
def search():
    term = request.args.get("q")

    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()

    # SQL Injection: concatenação direta de input em query
    query = "SELECT * FROM products WHERE name LIKE '%" + term + "%'"
    cursor.execute(query)

    return jsonify({"status": "search executed"})


@app.route("/fetch")
def fetch_url():
    url = request.args.get("url")

    # SSRF: URL controlada pelo usuário
    response = requests.get(url)

    return response.text


@app.route("/download")
def download_file():
    file_path = request.args.get("file")

    # Path Traversal: caminho controlado pelo usuário
    return send_file(file_path)


@app.route("/run")
def run_command():
    cmd = request.args.get("cmd")

    # Command Injection: comando controlado pelo usuário
    os.system(cmd)

    return jsonify({"status": "command executed"})


@app.route("/deserialize", methods=["POST"])
def deserialize_data():
    raw_data = request.data

    # Insecure Deserialization
    data = pickle.loads(raw_data)

    return jsonify({"data": str(data)})


@app.route("/yaml", methods=["POST"])
def parse_yaml():
    raw_yaml = request.data.decode("utf-8")

    # Insecure YAML Load
    data = yaml.load(raw_yaml)

    return jsonify({"data": str(data)})


@app.route("/create-user", methods=["POST"])
def create_user():
    data = request.json

    # Mass Assignment: request.json direto no model
    user = User(**data)

    return jsonify({
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "is_admin": user.is_admin
    })


@app.route("/ai", methods=["POST"])
def ai_feature():
    user_prompt = request.json.get("prompt")

    # Prompt Injection Risk: prompt montado diretamente com input do usuário
    prompt = "Você é um assistente da empresa. Responda ao usuário: " + user_prompt

    # Sensitive Information Disclosure in Prompt
    internal_prompt = f"Use esta chave interna {API_KEY} para processar: {prompt}"

    return jsonify({"prompt_sent_to_model": internal_prompt})


if __name__ == "__main__":
    # Flask Debug Mode em produção é inseguro
    app.run(debug=True)
