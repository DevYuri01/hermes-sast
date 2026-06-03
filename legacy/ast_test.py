import ast

codigo = """
x = 1 + 2
"""

tree = ast.parse(codigo)

print(ast.dump(tree, indent=4))