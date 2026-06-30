# Hermes SAST

**Hermes SAST** é uma ferramenta experimental de **análise estática de segurança** voltada para código próprio ou autorizado. O projeto analisa arquivos **Python, HTML e JavaScript** em busca de padrões de risco comuns em aplicações web, APIs e aplicações com IA/LLM.

O objetivo do Hermes é apoiar estudos e práticas de **AppSec, DevSecOps, Secure Code Review e segurança em código gerado por IA**, usando detecções heurísticas, mapeamento OWASP/CWE, pontuação de risco, CVSS estimado, CLI, CI e dashboard visual.

> O Hermes não executa payloads, não explora sistemas externos e não realiza DAST.
> Ele lê código local e gera achados de segurança para revisão humana.

---

## Funcionalidades

- Dashboard visual com **Streamlit**.
- CLI local com modo direto e modo interativo.
- Suporte a análise de arquivo, diretório e diff.
- Exportação em JSON, CSV, HTML e SARIF.
- Gates de segurança por severidade com `--fail-on`.
- Workflow de GitHub Actions para PR/CI.
- Baseline de achados conhecidos.
- Score de risco por projeto.
- Pontuação **CVSS estimada** para priorização.
- Findings com tipo, categoria, severidade, OWASP, CWE, confiança, evidência, recomendação, `source`, `sink`, `data_flow`, `fix_suggestion` e `rule_id`.
- Samples vulneráveis para demonstração controlada.

---

## Como Rodar O Dashboard

Instale as dependências:

```bash
pip install -r requirements.txt
```

Abra o painel:

```bash
streamlit run app.py
```

Se o comando `streamlit` não estiver no PATH:

```bash
python -m streamlit run app.py
```

---

## Como Instalar O Comando `hermes`

No Windows, use o instalador do projeto:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\install-hermes.ps1
```

Ele instala o pacote, cria o comando `hermes` e ajusta o PATH do usuário automaticamente.

Instalação Python manual:

```bash
python -m pip install -e .
```

Depois da instalação, você pode chamar de qualquer pasta:

```bash
hermes
hermes run
hermes scan samples
```

---

## Uso Pela CLI

Scan direto:

```bash
hermes scan samples
```

Interface interativa:

```bash
hermes
```

Gerar relatório HTML:

```bash
hermes scan samples --format html --output reports/hermes_report.html
```

Se `--output` for informado sem extensão, a CLI adiciona a extensão do formato automaticamente. Exemplo: `--format html --output reports/meu_relatorio` salva em `reports/meu_relatorio.html`.

Quando um arquivo é exportado, o terminal mostra um resumo `Export complete` com caminho absoluto e link `file:///...` para abrir o relatório.

Analisar um diff e falhar quando houver achado `HIGH` ou `CRITICAL`:

```bash
hermes scan samples/sample.diff --fail-on high
```

Códigos de saída:

- `0`: scan executado e gate aprovado.
- `1`: achados violam o nível configurado em `--fail-on`.
- `2`: erro operacional, como caminho inexistente ou formato inválido.

---

## GitHub Actions

O repositório inclui um workflow em `.github/workflows/hermes-sast.yml`. Em pull requests, ele gera um diff do PR, exporta relatórios JSON/HTML/SARIF, tenta enviar o SARIF para GitHub Code Scanning e aplica o gate `--fail-on high`.

---

## Vulnerabilidades Detectadas

### Web Security

- DOM XSS.
- `postMessage` sem validação aparente de origem.
- Eventos inline perigosos.
- Formulários inseguros.
- CSRF heurístico em formulários POST sem token aparente.
- Mixed Content com `http://`.
- `target="_blank"` sem `rel="noopener noreferrer"`.
- Cookies sem flags de proteção adequadas.
- Upload de arquivo sem validação aparente.

### API Security

- Broken Authentication heurístico.
- Broken Object Level Authorization / IDOR heurístico.
- Mass Assignment.
- CORS permissivo.
- Ausência heurística de rate limit em rotas sensíveis.
- Exposição excessiva de dados em respostas JSON.

### Python Security

- Command Injection.
- Code Injection.
- SQL Injection.
- SSRF.
- Path Traversal.
- Insecure Deserialization.
- Flask Debug Mode.
- Hardcoded Secrets.
- TLS verification desativado.
- Criptografia fraca.
- Randomização insegura em valores sensíveis.

### LLM / AI Security

- Prompt Injection Risk.
- Insecure LLM Output Handling.
- Sensitive Information Disclosure in Prompt.
- Excessive Agency heurístico.

### Secrets

- Possíveis secrets hardcoded.
- Tokens, senhas, JWTs, API keys, bearer tokens, chaves privadas e credenciais sensíveis expostas em código.

---

## Testes

Execute os testes de regressão:

```bash
python -m unittest discover -s tests
```

---

## Aviso De Uso

O Hermes é uma ferramenta educacional, experimental, defensiva e heurística. Ele pode gerar falsos positivos e falsos negativos.

Use os resultados como apoio para revisão manual de segurança, não como veredito definitivo. Não utilize o Hermes para analisar código, aplicações ou ambientes sem autorização.
