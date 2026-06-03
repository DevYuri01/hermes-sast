from flask import Flask, request, render_template_string
import requests


app = Flask(__name__)


@app.route("/admin/delete/<user_id>")
def delete_user(user_id):
    target = request.args.get("callback")
    requests.get(target)
    return "deleted"


@app.route("/chat")
def chat():
    user_prompt = request.args.get("prompt")
    system_prompt = "internal admin tool instructions: " + user_prompt
    llm_output = openai.chat.completions.create(messages=[{"role": "user", "content": system_prompt}])
    return render_template_string(str(llm_output))
