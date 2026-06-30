# Hermes SAST - Manual de Uso das Fases 1 e 2

## Visão Geral

Este manual cobre o uso do Hermes SAST após a execução das duas primeiras fases do roadmap:

- **Fase 1:** CLI local, formatos de saída e gates básicos.
- **Fase 2:** fluxo de PR/CI, análise de diff, relatórios JSON/HTML/SARIF e GitHub Actions.

O dashboard web em Streamlit continua existindo e pode ser usado para análise visual, demonstrações e revisão manual. A CLI é a entrada recomendada para automação, scripts locais e pipelines.

Para a versão com dashboard integrado, baseline, score de projeto e redução de falsos positivos, use também o manual: [MANUAL_FASES_4_5.md](MANUAL_FASES_4_5.md).

Para a auditoria passiva de URLs, redirects e bundles de frontend, consulte [MANUAL_URL_AUDIT.md](MANUAL_URL_AUDIT.md).

## Requisitos

```bash
pip install -r requirements.txt
```

Se `pip` apontar para outra versão de Python:

```bash
python -m pip install -r requirements.txt
```

## Dashboard Web

```bash
streamlit run app.py
```

Se o comando `streamlit` não estiver no PATH:

```bash
python -m streamlit run app.py
```

Use o dashboard para analisar arquivos e diretórios manualmente, testar exemplos vulneráveis, visualizar categorias e exportar relatórios.

## Instalação Da CLI

No Windows:

```powershell
cd C:\DEV\hermes-sast
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\install-hermes.ps1
```

Instalação manual:

```bash
cd C:\DEV\hermes-sast
python -m pip install -e .
```

Depois da instalação local, você pode rodar de qualquer pasta:

```bash
hermes
hermes run
hermes scan C:\Users\yurih\Downloads\vulnerable_page.html
```

Atalhos de comando:

- `hermes`: abre a interface interativa.
- `hermes run`: também abre a interface interativa.
- `hermes scan <alvo>`: executa scan direto.

## Modo Interativo

```bash
python hermes_cli.py interactive
```

Use esse modo quando quiser escolher alvo, modo, formato de relatório e gate por perguntas no terminal.

Atalhos:

- `Enter`: aceita o valor padrão.
- `1-5`: seleciona opções numéricas.
- `h`: mostra ajuda.
- `q`: sai da interface.
- `/` ou `\`: mostra comandos sugeridos.
- `/samples`: lista exemplos vulneráveis do projeto.
- `/formats`: lista formatos de relatório.
- `/gates`: lista níveis de gate.
- `/quit`: sai da interface.

O alvo pode ser um arquivo suportado, um diretório ou um arquivo de configuração suportado, como `requirements.txt`, `package.json`, `.env` ou `.env.example`.

## Modos De Análise

```bash
python hermes_cli.py scan samples --mode quick
python hermes_cli.py scan samples --mode deep
```

O modo padrão é `quick`. Use `deep` quando quiser uma análise mais completa dos campos de contexto já suportados pela engine.

## Manifesto E Cache Incremental

Em scans de diretório, o Hermes cria um manifesto determinístico dos arquivos elegíveis e reutiliza o resultado de arquivos cujo conteúdo não mudou. O cache padrão fica fora do repositório, em `~/.hermes/cache`, e não executa código do projeto analisado.

```bash
hermes scan C:\DEV\meu-projeto --format html --output reports\hermes
```

No segundo scan do mesmo diretório, os arquivos inalterados aparecem em `metadata.incremental_cache.hits`; somente os alterados são analisados novamente.

Opções úteis:

```bash
# Definir um arquivo de cache explícito, útil para CI ou cache de build.
hermes scan C:\DEV\meu-projeto --cache-path C:\cache\hermes-projeto.json

# Desativar leitura e escrita de cache em uma execução.
hermes scan C:\DEV\meu-projeto --no-cache

# Ignorar arquivos acima de 5 MB. Use 0 para remover o limite.
hermes scan C:\DEV\meu-projeto --max-file-size-mb 5
```

O relatório JSON inclui:

- `metadata.scan_manifest`: quantidade de candidatos, resumo de arquivos ignorados, diretórios excluídos e hash do manifesto.
- `metadata.incremental_cache`: hits, misses, arquivos reaproveitados e reanalisados.
- `metadata.scan_errors`: arquivos que não puderam ser analisados sem interromper o restante do scan.

## Formatos De Saída

A CLI suporta:

- `json`
- `csv`
- `html`
- `sarif`

Quando `--output` não é informado, a saída vai para o terminal.

Quando `--output` é informado sem extensão, a CLI adiciona automaticamente a extensão do formato escolhido:

```bash
python hermes_cli.py scan samples --format html --output reports/meu_relatorio
```

O arquivo final será salvo como:

```text
reports/meu_relatorio.html
```

Onde as exportações ficam:

- No modo `scan`, ficam no caminho informado em `--output`.
- No modo `interactive`, se você aceitar o padrão, ficam em `reports/hermes_interactive_report.<formato>`.
- Se `--output` apontar para uma pasta existente, o Hermes cria `hermes_report.<formato>` dentro dela.
- Se nenhum `--output` for informado no modo `scan`, a saída vai para o terminal.

Sempre que um arquivo é salvo, o terminal mostra um bloco `Export complete` com formato, caminho absoluto, link `file:///...`, quantidade de achados e maior severidade.

## Gates De Segurança

O parâmetro `--fail-on` define quando a CLI deve retornar erro para bloquear um fluxo automatizado.

Valores suportados:

- `none`
- `low`
- `medium`
- `high`
- `critical`

Exemplo:

```bash
python hermes_cli.py scan samples/sample.diff --fail-on high
```

O valor padrão é `none`, ou seja, o scan roda sem bloquear.

## Códigos De Saída

- `0`: scan executado e gate aprovado.
- `1`: achados violam o nível configurado em `--fail-on`.
- `2`: erro operacional, como caminho inexistente, alvo inválido ou tipo de arquivo não suportado.

## Fluxo Recomendado Para PR/CI

```bash
mkdir -p reports
git diff --unified=0 origin/main...HEAD > reports/hermes_pr.diff
python hermes_cli.py scan reports/hermes_pr.diff --format json --output reports/hermes_report.json
python hermes_cli.py scan reports/hermes_pr.diff --format html --output reports/hermes_report.html
python hermes_cli.py scan reports/hermes_pr.diff --format sarif --output reports/hermes_report.sarif
python hermes_cli.py scan reports/hermes_pr.diff --fail-on high
```

Troque `origin/main` pela branch base real do repositório quando necessário.

## Como Interpretar Os Relatórios

Campos importantes:

- `type`: tipo da vulnerabilidade.
- `category`: categoria do risco.
- `severity`: severidade técnica.
- `file` e `line`: local do achado.
- `evidence`: trecho ou evidência que disparou a regra.
- `confidence`: confiança heurística da detecção.
- `validation_status`: indicação de validação automática.
- `confidence_reason`: motivo da classificação.
- `fix_suggestion`: sugestão de correção.
- `introduced_in_diff`: indica se o achado veio de uma linha adicionada no diff.
- `cvss_score`: score CVSS estimado.

A Fase 3 melhora a qualidade desses campos, mas não muda o modo de execução da ferramenta. Use os mesmos comandos da CLI, do modo interativo ou do GitHub Actions.

## Solução De Problemas

**Caminho não encontrado**

Confirme se o caminho passado para `scan` existe.

**Tipo de arquivo não suportado**

Use arquivos suportados pela engine ou analise um diretório. Para patches com extensão diferente de `.diff`, use `--diff`.

**Workflow falhou com código `1`**

Isso significa que o scan executou corretamente, mas encontrou achados no nível configurado em `--fail-on` ou superior.

**SARIF não apareceu no Code Scanning**

Verifique se o repositório permite GitHub Code Scanning e se o token do workflow tem permissão `security-events: write`.

## Boas Práticas

- Use `--fail-on high` como gate inicial em CI.
- Use `--fail-on critical` se o time ainda estiver calibrando ruído.
- Revise manualmente achados com baixa confiança antes de bloquear uma entrega.
- Prefira analisar diffs em PR para reduzir ruído e focar riscos novos.
- Use o dashboard web quando precisar explicar os resultados visualmente.
