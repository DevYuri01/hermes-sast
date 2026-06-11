# Hermes SAST

**Hermes SAST** é uma ferramenta experimental de **análise estática de segurança** voltada para código autorizado. O projeto analisa arquivos **Python, HTML e JavaScript** em busca de padrões de risco comuns em aplicações web, APIs e aplicações com IA/LLM.

O objetivo do Hermes é apoiar estudos e práticas de **AppSec, DevSecOps, Secure Code Review e segurança em código gerado por IA**, utilizando detecções heurísticas, mapeamento OWASP/CWE, pontuação de risco e dashboard visual.

> O Hermes não executa payloads, não explora sistemas externos e não realiza DAST.
> Ele apenas lê código local e gera achados de segurança para revisão humana.

---

## Funcionalidades

* Dashboard visual com **Streamlit**
* Fluxo de análise por:

  * upload de arquivo
  * arquivo local
  * diretório
  * exemplos rápidos
* Suporte a arquivos:

  * `.py`
  * `.html`
  * `.htm`
  * `.js`
* Classificação visual de risco:

  * **Grave**
  * **Médio**
  * **Baixo**
* Pontuação de risco baseada em severidade:

  * `CRITICAL = 10`
  * `HIGH = 7`
  * `MEDIUM = 4`
  * `LOW = 1`
* Pontuação **CVSS estimada** para priorização
* Findings com:

  * tipo da vulnerabilidade
  * categoria
  * severidade técnica
  * gravidade visual
  * OWASP
  * CWE
  * confiança
  * evidência
  * recomendação
  * `rule_id`
* Exportação de relatórios:

  * JSON
  * CSV
  * HTML estatístico
* Testes de regressão com amostras vulneráveis
* Samples vulneráveis para demonstração controlada

---

## Tecnologias utilizadas

* Python
* Streamlit
* Pandas
* BeautifulSoup
* AST Parsing
* Regex
* Taint Analysis básico
* OWASP/CWE Mapping
* CVSS estimado

---

## Como rodar o dashboard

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

## Modos de análise

No dashboard, é possível analisar:

* arquivo enviado por upload
* arquivo local
* diretório local
* exemplos rápidos da pasta `samples/`

Exemplos disponíveis:

* API vulnerável
* Aplicação com IA/LLM
* Frontend com riscos de IA
* Página HTML vulnerável
* Script JavaScript vulnerável

---

## Como analisar pela linha de comando

Análise padrão:

```bash
python hermes_engine.py
```

Análise do diretório de amostras:

```bash
python -c "from hermes_engine import scan_directory, save_report, save_html_report; result = scan_directory('samples'); save_report(result); save_html_report(result); print(result['metadata'])"
```

Os relatórios gerados ficam em `reports/` e são ignorados pelo Git, mantendo apenas `reports/.gitkeep` versionado.

---

## Vulnerabilidades detectadas

### Web Security

* DOM XSS
* `postMessage` sem validação aparente de origem
* Eventos inline perigosos
* Formulários inseguros
* Risco de CSRF em formulários POST sem token aparente
* Mixed Content com `http://`
* `target="_blank"` sem `rel="noopener noreferrer"`

---

### API Security

* Broken Authentication heurístico
* Broken Object Level Authorization / IDOR heurístico
* Mass Assignment
* CORS permissivo
* Ausência heurística de rate limit em rotas sensíveis

---

### Python Security

* Command Injection
* Code Injection
* SQL Injection
* SSRF
* Path Traversal
* Insecure Deserialization
* Flask Debug Mode
* Hardcoded Secrets

---

### LLM / AI Security

* Prompt Injection Risk
* Insecure LLM Output Handling
* Sensitive Information Disclosure in Prompt
* Excessive Agency heurístico

---

### Secrets

* Possíveis secrets hardcoded
* Tokens
* Senhas
* JWTs
* API keys
* Bearer tokens
* Chaves privadas
* Credenciais sensíveis expostas em código

---

## Pontuação de risco

O Hermes utiliza uma pontuação simples para priorização:

| Severidade técnica | Pontuação |
| ------------------ | --------: |
| CRITICAL           |        10 |
| HIGH               |         7 |
| MEDIUM             |         4 |
| LOW                |         1 |

No dashboard, `CRITICAL` e `HIGH` são agrupados visualmente como **Grave**, para facilitar a leitura executiva.

---

## CVSS estimado

O Hermes também apresenta uma pontuação **CVSS estimada** para ajudar na priorização dos riscos encontrados.

Essa pontuação é heurística e baseada no tipo da vulnerabilidade detectada. Ela não substitui uma análise manual completa.

Exemplo:

| Vulnerabilidade   | CVSS estimado |
| ----------------- | ------------: |
| Command Injection |           9.8 |
| SQL Injection     |           9.1 |
| SSRF              |           8.1 |
| DOM XSS           |           7.1 |
| Mixed Content     |           5.3 |

> Como o Hermes é uma ferramenta SAST experimental, os scores podem variar conforme o contexto real da aplicação.

---

## Testes

Execute os testes de regressão:

```bash
python -m unittest discover -s tests
```

Os testes usam arquivos da pasta `samples/` e validam:

* categorias principais
* metadados
* Risk Score
* presença do campo `rule_id`
* geração de findings
* funcionamento básico da engine

---

## Capturas de tela

A pasta `screenshots/` está pronta para receber imagens do dashboard.

Exemplo recomendado:

```txt
screenshots/dashboard.png
```

Use essa imagem no GitHub e em publicações no LinkedIn.

---

## Amostras vulneráveis

Os arquivos dentro de `samples/` são vulneráveis de propósito e servem apenas para demonstrar as detecções do Hermes.

Não execute esses exemplos em produção.

Esses arquivos existem apenas para fins educacionais e testes controlados da ferramenta.

---

## Aviso de uso

O Hermes é uma ferramenta:

* educacional
* experimental
* defensiva
* heurística
* voltada para código próprio ou autorizado

Ele pode gerar falsos positivos e falsos negativos.

Use os resultados como apoio para revisão manual de segurança, e não como veredito definitivo.

Não utilize o Hermes para analisar código, aplicações ou ambientes sem autorização.

---

## Roadmap

Próximas evoluções planejadas:

* Melhorias na redução de falsos positivos
* Análise de diretórios maiores
* Score de segurança por projeto
* Integração com GitHub Actions
* Geração de relatório PDF
* IA explicando findings
* Análise passiva de URL autorizada
* Melhorias em Taint Analysis
* Suporte a novas linguagens

---

## Status do projeto

**Versão atual:** `v0.1`

MVP funcional com dashboard, análise local de arquivos, classificação de riscos, OWASP/CWE, CVSS estimado e exportação de relatórios.
