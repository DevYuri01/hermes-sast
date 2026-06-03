# Hermes SAST

Hermes SAST e uma ferramenta experimental de analise estatica defensiva para
codigo autorizado. O projeto analisa arquivos Python, HTML e JavaScript em busca
de padroes de risco comuns em aplicacoes web, APIs e apps com IA/LLM.

O Hermes nao executa payloads, nao explora sistemas externos e nao faz DAST. Ele
apenas le codigo local e gera findings heuristicos para revisao humana.

## Destaques

- Dashboard em Streamlit com fluxo de analise por arquivo, diretorio, upload ou exemplos rapidos.
- Risk Score baseado em severidade: `CRITICAL=10`, `HIGH=7`, `MEDIUM=4`, `LOW=1`.
- Findings com OWASP, CWE, categoria, confianca, evidencia, recomendacao e `rule_id`.
- Exportacao JSON, CSV e HTML estatico.
- Testes de regressao com os samples vulneraveis.

## Como rodar o dashboard

Instale as dependencias:

```bash
pip install -r requirements.txt
```

Abra o dashboard:

```bash
streamlit run app.py
```

Se o comando `streamlit` nao estiver no PATH:

```bash
python -m streamlit run app.py
```

No dashboard, use **Exemplo rapido** para analisar:

- API vulneravel
- Frontend AI
- LLM app
- Pagina HTML
- Script JS
- Diretorio `samples/`

## Como analisar pela linha de comando

Analise padrao:

```bash
python hermes_engine.py
```

Analise do diretorio de samples:

```bash
python -c "from hermes_engine import scan_directory, save_report, save_html_report; result = scan_directory('samples'); save_report(result); save_html_report(result); print(result['metadata'])"
```

Relatorios gerados ficam em `reports/` e sao ignorados pelo Git, mantendo apenas
`reports/.gitkeep` versionado.

## Vulnerabilidades detectadas

### Web Security

- DOM XSS
- `postMessage` sem validacao de origem aparente
- eventos inline perigosos
- formularios inseguros
- risco de CSRF em formularios POST sem token aparente
- mixed content com `http://`
- `target="_blank"` sem `rel="noopener noreferrer"`

### API Security

- Broken Authentication heuristico
- Broken Object Level Authorization / IDOR heuristico
- Mass Assignment
- CORS permissivo
- ausencia heuristica de rate limit em rotas sensiveis

### Python Security

- Command Injection
- Code Injection
- SQL Injection
- SSRF
- Path Traversal
- Insecure Deserialization
- Flask Debug Mode

### LLM / AI Security

- Prompt Injection Risk
- Insecure LLM Output Handling
- Sensitive Information Disclosure in Prompt
- Excessive Agency

### Secrets

- Possiveis secrets hardcoded como tokens, senhas, JWTs, API keys, private keys e similares.

## Testes

Rode os testes de regressao:

```bash
python -m unittest discover -s tests
```

Os testes usam `samples/` e validam categorias principais, metadata, Risk Score e
presenca do campo `rule_id`.

## Screenshots

A pasta `screenshots/` esta pronta para receber imagens do dashboard. Adicione
manualmente `screenshots/dashboard.png` quando quiser publicar o print no GitHub.

## Samples vulneraveis

Os arquivos dentro de `samples/` sao vulneraveis de proposito e servem apenas
para demonstrar as deteccoes do Hermes. Nao execute esses exemplos em producao.

## Aviso de uso

O Hermes e educacional, experimental e heuristico. Ele pode gerar falsos
positivos e falsos negativos. Use apenas em codigo proprio ou autorizado e valide
os findings manualmente antes de tomar decisoes de seguranca.
