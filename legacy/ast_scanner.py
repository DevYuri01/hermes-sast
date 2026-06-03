import ast

arquivo = "test_app.py"

with open(arquivo, "r", encoding="utf-8") as f:
    codigo = f.read()

tree = ast.parse(codigo)

for node in ast.walk(tree):

    if isinstance(node, ast.Call):

        # eval()
        if isinstance(node.func, ast.Name):

            if node.func.id == "eval":

                print("[CRITICAL] Uso perigoso de eval()")
                print(f"Linha: {node.lineno}\n")

        # os.system()
        elif isinstance(node.func, ast.Attribute):

            if node.func.attr == "system":

                print("[HIGH] Execução de comando detectada")
                print(f"Linha: {node.lineno}\n")