# Catálogo de padrões do Hermes

Este arquivo registra o padrão atual de análise do Hermes para código, frontend, URL e dependências.

## Como o Hermes classifica achados

- **Regras locais da engine**: mapeadas em `core/vulnerability_db.py` com `OWASP` e `CWE`.
- **CVE/GHSA/OSV de dependências**: não ficam hardcoded na engine. O Hermes consulta a base **OSV** por versão exata e registra aliases como `CVE-...`, `GHSA-...` e `OSV-...`.
- **Princípio de precisão**: priorizar evidência direta, fluxo comprovado de origem até sink e reduzir heurísticas amplas que geram falso positivo.

## Prioridade prática do Hermes

Hoje o Hermes está mais orientado a encontrar riscos comuns do dia a dia:

1. Injeções de comando, código e SQL
2. DOM XSS e fluxo inseguro no frontend
3. Secrets e credenciais padrão
4. Falhas de transporte, cookies, CSP e HSTS
5. SSRF, upload inseguro, exposição excessiva e mass assignment
6. Prompt injection e output handling em integrações com LLM
7. Advisories reais de dependências por versão exata

## Web, frontend e HTML/JS

| Regra | Categoria | OWASP | CWE | Fontes padrão |
| --- | --- | --- | --- | --- |
| DOM XSS | Web Security | OWASP A03 Injection | CWE-79 | HTML, JS |
| Insecure postMessage | Web Security | OWASP A05 Security Misconfiguration | CWE-20 | HTML, JS |
| CSRF Risk | Web Security | OWASP A01 Broken Access Control | CWE-352 | HTML |
| Insecure Form | Web Security | OWASP A05 Security Misconfiguration | CWE-319 | HTML |
| Mixed Content | Web Security | OWASP A05 Security Misconfiguration | CWE-319 | HTML, JS, diff |
| Insecure Target Blank | Web Security | OWASP A05 Security Misconfiguration | CWE-1022 | HTML |
| Insecure Cookie | Web Security | OWASP A02:2025 Security Misconfiguration | CWE-614 | HTML, JS, Python, URL |
| Insecure Client-Side Storage | Frontend Security | OWASP A02 Cryptographic Failures | CWE-922 | URL Audit |
| Sensitive Data in URL | Frontend Security | OWASP A02 Cryptographic Failures | CWE-598 | URL Audit |
| Insecure Sensitive Data Transport | Frontend Security | OWASP A02 Cryptographic Failures | CWE-319 | URL Audit |
| Sensitive Data to External Origin | Frontend Security | OWASP A01 Broken Access Control | CWE-200 | URL Audit |
| Third-Party Script Without Integrity | Frontend Supply Chain | OWASP A08 Software and Data Integrity Failures | CWE-353 | URL Audit |
| Exposed Source Map | Frontend Security | OWASP A05 Security Misconfiguration | CWE-200 | URL Audit |
| Missing Content Security Policy | Frontend Security | OWASP A05 Security Misconfiguration | CWE-693 | URL Audit |
| Weak Content Security Policy | Frontend Security | OWASP A05 Security Misconfiguration | CWE-693 | URL Audit |
| Missing HSTS | Frontend Security | OWASP A02 Cryptographic Failures | CWE-319 | URL Audit |
| Client-Side Open Redirect Risk | Frontend Security | OWASP A01 Broken Access Control | CWE-601 | URL Audit |
| URL Audit Unsupported Content | URL Audit | OWASP A05 Security Misconfiguration | CWE-16 | URL Audit |

## API, autenticação e backend

| Regra | Categoria | OWASP | CWE | Fontes padrão |
| --- | --- | --- | --- | --- |
| Broken Object Level Authorization | API Security | API1:2023 Broken Object Level Authorization | CWE-862 | Python |
| Broken Authentication | API Security | API2:2023 Broken Authentication | CWE-287 | Python |
| Mass Assignment | API Security | API3:2023 Broken Object Property Level Authorization | CWE-915 | Python |
| Unrestricted Resource Consumption | API Security | API4:2023 Unrestricted Resource Consumption | CWE-770 | Python |
| Permissive CORS | API Security | OWASP A05 Security Misconfiguration | CWE-942 | Python |
| Excessive Data Exposure | API Security | API3:2023 Broken Object Property Level Authorization | CWE-200 | Python |
| Default Credentials | Authentication Security | OWASP A07 Identification and Authentication Failures | CWE-798 | Credential scanner, config |

## Execução, acesso a arquivos e chamadas inseguras

| Regra | Categoria | OWASP | CWE | Fontes padrão |
| --- | --- | --- | --- | --- |
| Command Injection | Python Security | OWASP A03 Injection | CWE-78 | Python, diff |
| Code Injection | Python Security | OWASP A03 Injection | CWE-94 | Python, JS |
| SQL Injection | Web Security | OWASP A03 Injection | CWE-89 | Python |
| SSRF | Python Security | OWASP A10 Server-Side Request Forgery | CWE-918 | Python |
| Path Traversal | Python Security | OWASP A01 Broken Access Control | CWE-22 | Python |
| Insecure Deserialization | Python Security | OWASP A08 Software and Data Integrity Failures | CWE-502 | Python |
| Flask Debug Mode | Python Security | OWASP A05 Security Misconfiguration | CWE-489 | Python |
| Unrestricted File Upload | Web Security | OWASP A01:2025 Broken Access Control | CWE-434 | Python |

## LLM e IA aplicada

| Regra | Categoria | OWASP | CWE | Fontes padrão |
| --- | --- | --- | --- | --- |
| Prompt Injection Risk | LLM Security | LLM01:2025 Prompt Injection | CWE-20 | Python, JS |
| Insecure LLM Output Handling | LLM Security | LLM02:2025 Insecure Output Handling | CWE-79 | HTML, JS, Python |
| Sensitive Information Disclosure in Prompt | LLM Security | LLM06:2025 Sensitive Information Disclosure | CWE-200 | Python |
| Excessive Agency | LLM Security | LLM06/LLM08 related risk | CWE-749 | Python, JS |

## Secrets, criptografia e higiene

| Regra | Categoria | OWASP | CWE | Fontes padrão |
| --- | --- | --- | --- | --- |
| Hardcoded Secret | Secrets | OWASP A02 Cryptographic Failures | CWE-798 | HTML, JS, Python, config, diff |
| Weak Cryptography | Cryptography | OWASP A04:2025 Cryptographic Failures | CWE-327 | HTML, JS, Python |
| TLS Verification Disabled | Cryptography | OWASP A02:2025 Security Misconfiguration | CWE-295 | Python |
| Insecure Randomness | Cryptography | OWASP A04:2025 Cryptographic Failures | CWE-338 | HTML, JS, Python |
| Dependency Without Pinned Version | Dependency Hygiene | OWASP A06 Vulnerable and Outdated Components | CWE-1104 | Dependency inventory |
| Suspicious Dependency | Dependency Hygiene | OWASP A06 Vulnerable and Outdated Components | CWE-829 | Dependency inventory |

## CVE e advisories de dependência

Na parte de dependências, o Hermes segue outro modelo:

- coleta manifestos locais;
- identifica componentes com versão exata;
- consulta a base **OSV**;
- normaliza severidade;
- registra aliases públicos como `CVE`, `GHSA` e `OSV`.

Exemplo de saída esperada:

| Campo | Origem |
| --- | --- |
| `id` | advisory principal da OSV/GHSA |
| `aliases` | CVE, GHSA, OSV e equivalentes |
| `severity` | severidade normalizada |
| `summary` | resumo público do advisory |
| `url` | link público do advisory |

## Observações de calibração

- `Mixed Content` agora deve privilegiar recurso realmente carregado, não link comum em `<a href>`.
- `Insecure postMessage` deve aparecer mais no recebimento sem validação de origem, e menos em simples envio.
- `Broken Authentication` em rotas como `/login` tende a ser evitado, para reduzir falso positivo óbvio.
- `Insecure Cookie` foi ajustado para priorizar cookies realmente sensíveis.
- `Missing CSP` no URL Audit deve focar resposta HTML, não qualquer payload arbitrário.
