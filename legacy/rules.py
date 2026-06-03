RULES = {
    "eval_usage": {
        "pattern": r"eval\s*\(",
        "risk": "CRITICAL",
        "message": "Uso perigoso de eval()"
    },

    "os_system": {
        "pattern": r"os\.system\s*\(",
        "risk": "HIGH",
        "message": "Execução de comando detectada"
    },

    "hardcoded_password": {
        "pattern": r"admin_password\s*=\s*[\"'].*[\"']",
        "risk": "HIGH",
        "message": "Senha hardcoded encontrada"
    },
    "api_password": {
        "pattern": r"api_key\s*=\s*[\"'].*[\"']",
        "risk": "HIGH",
        "message": "API key hardcoded encontrada"
    }
}