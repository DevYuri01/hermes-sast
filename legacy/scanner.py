import re
from rules import RULES

arquivo = "test_app.py"

print("\n=== HERMES SAST ===\n")

score = 0

with open(arquivo, "r", encoding="utf-8") as f:

    linhas = f.readlines()

for numero_linha, linha in enumerate(linhas, start=1):

    for nome, regra in RULES.items():

        if re.search(regra["pattern"], linha):

            print(f"[{regra['risk']}] {regra['message']}")
            print(f"Arquivo: {arquivo}")
            print(f"Linha: {numero_linha}")
            print(f"Código: {linha.strip()}\n")

            if regra["risk"] == "CRITICAL":
                score += 50

            elif regra["risk"] == "HIGH":
                score += 30

print(f"\nRisk Score: {score}/100")