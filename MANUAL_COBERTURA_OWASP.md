# Hermes SAST - Manual de Revisão da Cobertura OWASP

## Objetivo

Este manual explica como revisar a matriz de cobertura OWASP adicionada ao Hermes.

A matriz não muda o modo de uso da ferramenta. Ela apenas mostra, em dashboard, relatório HTML e JSON, quais categorias OWASP o Hermes possui mapeadas e quais delas apareceram no scan atual.

## Onde Ver

### Dashboard Web

Abra o dashboard:

```powershell
streamlit run app.py
```

Depois execute uma análise. No painel principal, revise a seção **Cobertura OWASP**.

Ela mostra:

- **Controles Mapeados:** quantas categorias OWASP possuem regra no Hermes.
- **Com Achado:** quantas categorias OWASP apareceram no scan atual.
- **Regras Hermes:** total de regras implementadas no banco do Hermes.
- **Regras Acionadas:** quantas regras geraram achados neste scan.

Abra **Matriz OWASP** para ver:

- família OWASP;
- categoria OWASP;
- status;
- quantidade de achados;
- maior severidade;
- regras Hermes associadas;
- categorias internas;
- CWEs.

### Relatório HTML

Gere um relatório:

```powershell
hermes scan samples --format html --output reports\hermes_owasp
```

Abra o link `file:///...` exibido no terminal. A seção **Cobertura OWASP** aparece antes da tabela de findings.

### JSON

Gere JSON:

```powershell
hermes scan samples --format json --output reports\hermes_owasp.json
```

Procure por:

```json
"owasp_coverage"
```

O campo fica dentro de `metadata`.

## Como Interpretar

**Coberto sem achados** significa que o Hermes tem regra para aquela categoria OWASP, mas não encontrou evidência no scan atual.

**Achado detectado** significa que pelo menos uma regra daquela categoria OWASP gerou finding.

**Controles mapeados** não significa cobertura total de toda a OWASP. Significa cobertura das categorias OWASP atualmente registradas no banco de regras do Hermes.

## Como Revisar A Qualidade

1. Rode `hermes scan samples --format html --output reports\hermes_owasp`.
2. Abra o relatório HTML.
3. Confira se **OWASP A03 Injection** aparece com achados.
4. Confira se categorias sem achado aparecem como **Coberto sem achados**.
5. No dashboard, abra **Matriz OWASP** e compare com os findings filtrados.

## Validação Técnica

Execute:

```powershell
python -m unittest discover -s tests
```

Os testes validam que:

- `metadata["owasp_coverage"]` é gerado;
- o HTML contém a seção **Cobertura OWASP**;
- a matriz resume regras implementadas e controles acionados.
