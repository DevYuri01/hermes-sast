# Hermes SAST - Roadmap de Execução

## Visão Geral

O Hermes SAST continuará sendo uma ferramenta defensiva de análise estática para AppSec, DevSecOps, secure code review e segurança em código gerado por IA.

A evolução do projeto deve preservar o dashboard web atual em Streamlit e adicionar uma camada de uso operacional por CLI/CI. O conceito central passa a ser uma engine compartilhada com múltiplas interfaces:

- CLI/CI para automação, PRs, pipelines e gates de segurança.
- Dashboard web para análise visual, demonstrações, estudo e revisão manual.
- Relatórios exportáveis para compartilhamento técnico e executivo.

O foco inicial é entregar valor real em 1-2 semanas por meio de CLI local, análise de diff e integração com CI, sem abandonar a experiência web existente.

## Fase 1 - CLI Local E Gates Básicos

**Objetivo:** permitir que o Hermes seja executado de forma previsível por terminal, usando a engine existente.

**Entregáveis:**

- Criar uma CLI local para scan de arquivo, diretório e diff.
- Suportar parâmetros `--format`, `--output` e `--fail-on`.
- Permitir saídas em JSON, CSV e HTML.
- Definir exit codes para uso em scripts e CI.
- Manter compatibilidade com as funções atuais da engine.

**Critérios de aceite:**

- Um usuário consegue rodar scan local sem abrir o dashboard.
- A CLI retorna código `0` quando não há bloqueio configurado ou o gate passa.
- A CLI retorna código `1` quando achados violam o nível configurado em `--fail-on`.
- A CLI retorna código `2` para erro operacional, como caminho inexistente ou formato inválido.
- O dashboard Streamlit continua funcionando como antes.

**Prioridade:** Alta

**Status:** Concluído

## Fase 2 - PR/CI

**Objetivo:** transformar o Hermes em uma ferramenta útil para revisão de PR e pipelines de segurança.

**Entregáveis:**

- Fortalecer a análise de diff para destacar achados introduzidos em alterações.
- Gerar relatórios JSON, HTML e SARIF em contexto de pipeline.
- Documentar um workflow de GitHub Actions.
- Permitir falha de CI por severidade configurável.
- Incluir metadata de arquivos alterados, maior severidade e contagem por severidade.

**Critérios de aceite:**

- Um PR pode ser analisado a partir de um arquivo `.diff`.
- Achados introduzidos no diff aparecem marcados como novos.
- O CI consegue falhar apenas quando houver severidade igual ou superior ao gate configurado.
- O SARIF gerado pode ser usado como base para integração com GitHub Code Scanning.
- Os relatórios continuam úteis para revisão humana.

**Prioridade:** Alta

**Status:** Concluído

## Fase 3 - Explicabilidade E Correção Acionável

**Objetivo:** reduzir tempo de triagem e tornar os findings mais confiáveis para AppSec e desenvolvimento.

**Entregáveis:**

- Melhorar campos de `source`, `sink`, `data_flow`, `confidence_reason` e `fix_suggestion`.
- Priorizar findings de maior valor prático:
  - command injection
  - SQL injection
  - DOM XSS
  - hardcoded secrets
  - prompt injection
  - insecure LLM output handling
- Tornar recomendações mais próximas de comentários de code review.
- Evidenciar quando um achado é provável verdadeiro positivo ou quando precisa de revisão manual.

**Critérios de aceite:**

- Findings críticos mostram origem, sink e evidência de forma clara.
- Recomendações indicam uma ação de correção objetiva.
- Achados heurísticos deixam claro o motivo da incerteza.
- Secrets continuam mascarados em evidências e relatórios.
- O resultado ajuda um desenvolvedor a entender o problema sem depender apenas da categoria da regra.

**Prioridade:** Alta

**Status:** Concluído

## Fase 4 - Web App Preservado E Integrado

**Objetivo:** manter o dashboard web como interface visual do Hermes e integrá-lo melhor aos novos campos da engine.

**Entregáveis:**

- Preservar o app Streamlit atual.
- Exibir melhor informações de diff, validação, confiança e sugestão de correção.
- Destacar findings introduzidos em PR/diff.
- Usar o dashboard como visualizador de relatórios e ferramenta de demonstração.
- Manter exports atuais e alinhar a experiência visual com os formatos da CLI.

**Critérios de aceite:**

- O dashboard continua capaz de analisar arquivos, diretórios e exemplos vulneráveis.
- Campos como data flow, validação, confiança e fix suggestion aparecem de forma clara.
- A experiência web não conflita com o fluxo CLI/CI.
- O app web continua sendo útil para ensino, demonstração e revisão manual.

**Prioridade:** Média

**Status:** Concluído

## Fase 5 - Adoção E Maturidade

**Objetivo:** evoluir o Hermes de um scanner experimental para uma ferramenta mais fácil de adotar em projetos reais.

**Entregáveis:**

- Criar baseline de achados conhecidos.
- Adicionar score de segurança por projeto.
- Mostrar tendência de risco ao longo do tempo.
- Melhorar suporte a dependências e supply chain.
- Avaliar integrações futuras, como comentários automáticos em PR e relatório PDF.

**Critérios de aceite:**

- Times conseguem separar achados novos de riscos já conhecidos.
- O Hermes consegue mostrar evolução ou regressão do risco do projeto.
- Dependências passam a ter análise mais útil que heurísticas simples.
- O roadmap continua compatibilizando uso educacional, defensivo e operacional.

**Prioridade:** Média

**Status:** Em evolução

## Ordem Recomendada De Execução

1. Implementar CLI local com gates básicos.
2. Adicionar fluxo de PR/CI com diff e GitHub Actions.
3. Melhorar explicabilidade dos findings prioritários.
4. Integrar os novos campos ao dashboard web.
5. Evoluir baseline, tendências e supply chain.

## Princípios De Arquitetura

- A engine deve continuar sendo a fonte única de análise.
- CLI, CI e dashboard devem reutilizar a mesma estrutura de findings.
- Novas features não devem quebrar o app web existente.
- O Hermes deve continuar defensivo, local e voltado a código próprio ou autorizado.
- O foco deve ser achado acionável, não volume de alertas.

## Status Geral

Fases 1, 2, 3 e 4 concluídas. Fase 5 iniciada com baseline, fingerprints, score de projeto e filtros para separar achados novos de achados conhecidos.
