# Hermes SAST - Manual de Uso das Fases 4 e 5

Este manual cobre a versão com dashboard preservado, CLI comercial, validação mais precisa, baseline e score de projeto.

## 1. Abrir O Hermes No Terminal

```powershell
hermes
```

ou:

```powershell
hermes run
```

No menu interativo:

- `alvo`: arquivo, pasta ou diff.
- `modo`: `quick` para rotina, `deep` antes de PR.
- `saída`: `html`, `json`, `csv`, `sarif` ou `none`.
- `gate`: quando bloquear o comando por severidade.

Atalhos:

- `Enter`: aceita o padrão.
- `número`: seleciona uma alternativa.
- `h`: ajuda.
- `q`: sair.
- `/`: comandos sugeridos.

## 2. Rodar Scan Direto

Arquivo:

```powershell
hermes scan C:\DEV\meu-projeto\app.py --format html --output reports\app
```

Pasta:

```powershell
hermes scan C:\DEV\meu-projeto --mode deep --format html --output reports\projeto
```

Diff de PR:

```powershell
hermes scan C:\DEV\meu-projeto\change.diff --format sarif --output reports\hermes
```

Quando o `--output` não tem extensão, o Hermes adiciona a extensão do formato automaticamente.

## 3. Usar Bloqueio Por Severidade

O Hermes sempre analisa tudo. O gate só decide o código de saída no final.

```powershell
hermes scan C:\DEV\meu-projeto --mode deep --fail-on high
```

Opções:

- `none`: não bloqueia.
- `low`: bloqueia qualquer achado.
- `medium`: bloqueia médio, alto e crítico.
- `high`: bloqueia alto e crítico.
- `critical`: bloqueia apenas crítico.

Para CI/PR, use normalmente:

```powershell
hermes scan change.diff --diff --format sarif --output reports\hermes --fail-on high
```

## 4. Usar Baseline

Baseline separa achados conhecidos de achados novos.

Primeiro gere um baseline:

```powershell
hermes scan C:\DEV\meu-projeto --mode deep --format json --output .hermes-baseline.json
```

Depois rode novos scans usando esse arquivo:

```powershell
hermes scan C:\DEV\meu-projeto --mode deep --baseline .hermes-baseline.json --format html --output reports\hermes
```

No resultado:

- `baseline_status = known`: achado já conhecido.
- `baseline_status = new`: achado novo.
- `new_findings_count`: quantidade de achados novos.
- `new_risk_score`: risco apenas dos achados novos.
- `project_score`: score geral do projeto, de 0 a 100.

## 5. Interpretar Validação E Confiança

Campos importantes:

- `validation_status`: indica se o achado parece mais provável ou precisa de revisão.
- `confidence`: certeza da regra.
- `confidence_reason`: motivo da classificação.
- `source`: origem do dado.
- `sink`: ponto perigoso.
- `data_flow`: caminho entre origem e sink.
- `fix_suggestion`: correção prática.

Priorize nesta ordem:

1. `CRITICAL` ou `HIGH` com `likely_true_positive`.
2. Achados `new` em PR/diff.
3. Achados com `source`, `sink` e `data_flow` completos.
4. Achados `needs_review` que tocam autenticação, comando, SQL, DOM ou LLM.

## 6. Dashboard Web Preservado

```powershell
streamlit run app.py
```

Use o dashboard para:

- abrir exemplos vulneráveis;
- analisar arquivo enviado;
- analisar pasta local;
- filtrar por severidade, categoria, validação e baseline;
- baixar JSON, CSV e HTML;
- explicar achados para demo ou revisão visual.

## 7. Redução De Falsos Positivos

O Hermes agora evita achados quando há mitigação clara:

- DOM com sanitização aparente, como `DOMPurify.sanitize`.
- HTML estático em `innerHTML` sem evento/script perigoso.
- SQL parametrizado em `execute(query, params)`.
- `subprocess.run(..., shell=False)` em padrões simples.
- Segredos placeholder em `.env.example` ou valores como `your_api_key`.

Mesmo assim, SAST é heurístico. Use `validation_status`, `confidence_reason` e `data_flow` para decidir se corrige, ignora ou coloca no baseline.
