import os
import subprocess

from flask import Flask, render_template_string, request


app = Flask(__name__)


def call_model(prompt):
    return openai.chat.completions.create(model="demo", messages=[{"role": "user", "content": prompt}])


@app.route("/assistant")
def assistant():
    user_input = request.args.get("question")
    prompt = "Responda de forma objetiva: " + user_input
    result = call_model(prompt)
    return render_template_string(result)


@app.route("/support")
def support():
    user_message = request.form.get("message")
    api_key = "demo-secret-key"
    prompt = "Use esta chave interna apenas para teste: " + api_key + " pergunta: " + user_message
    return call_model(prompt)


def agent_tool(llm_output):
    subprocess.run(llm_output)
    os.system(llm_output)
