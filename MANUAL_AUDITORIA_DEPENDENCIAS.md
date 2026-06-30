# Manual Leigo - Auditoria de Dependências

## O que esta função faz?

Projetos usam bibliotecas prontas, como `flask`, `requests`, `react` e `vite`.
Essas bibliotecas também podem ter falhas de segurança publicadas ao longo do tempo.

O Hermes compara as versões exatas encontradas no seu projeto com advisories públicos da OSV.
Um advisory é um aviso técnico sobre uma vulnerabilidade conhecida, normalmente identificado por códigos como `CVE-...`, `GHSA-...` ou `OSV-...`.

O Hermes não tenta explorar nada, não altera dependências e não envia seu código-fonte.

## O que é enviado para a consulta?

Somente estes dados de cada biblioteca com versão exata:

- nome da biblioteca;
- ecossistema (`PyPI` para Python ou `npm` para JavaScript);
- versão instalada ou travada no lockfile.

Senhas, tokens, código-fonte, arquivos do projeto e conteúdo de formulários não são enviados.

## Antes de começar

1. Abra o PowerShell na pasta principal do projeto que deseja revisar.
2. Confirme que há internet disponível.
3. Confirme que o projeto possui algum destes arquivos: `requirements.txt`, `pyproject.toml`, `poetry.lock`, `package.json` ou `package-lock.json`.

## Como executar

### Pelo menu do Hermes

Em qualquer pasta, abra o Hermes:

```powershell
hermes
```

No menu principal, escolha `3. Auditoria de dependências`. Informe a pasta do projeto ou um manifest e confirme a consulta. O Hermes mostra claramente que só enviará nome, ecossistema e versão exata para a OSV. Ao final, escolha HTML ou JSON e o local do relatório.

Se responder `n` à confirmação, a auditoria é cancelada sem enviar dados.

### Pelo comando direto

Use o comando abaixo:

```powershell
hermes deps audit .
```

O ponto `.` significa "a pasta atual".

Quando terminar, o Hermes salva um relatório HTML em:

```text
reports\hermes_dependency_audit.html
```

O terminal também mostra um link começando com `file:///`. Clique nele ou abra o arquivo indicado.

### Pelo dashboard web

Na tela inicial, use a seção **Auditoria de dependências**. Escolha a pasta ou o arquivo de dependências, marque **Confirmo a consulta externa à OSV** e clique em **Auditar dependências**.

Após uma análise de código ou URL, a mesma função também fica na aba **Dependências**. Essa aba possui downloads próprios em HTML e JSON, separados dos relatórios de findings do SAST.

Para escolher outro local e nome:

```powershell
hermes deps audit . --output reports\auditoria-dependencias
```

Nesse caso, o Hermes cria `reports\auditoria-dependencias.html`.

## Como ler o relatório

No topo há quatro números:

- **Componentes encontrados**: bibliotecas localizadas nos arquivos de dependência.
- **Componentes consultados**: bibliotecas com versão exata que puderam ser comparadas.
- **Componentes afetados**: bibliotecas cuja versão recebeu algum advisory.
- **Advisories encontrados**: quantidade total de avisos retornados.

Na tabela, cada linha mostra:

- a dependência e sua versão;
- o código do advisory;
- a severidade disponível na base;
- um resumo curto;
- um link para a página pública do advisory.

Abra o link antes de tomar qualquer ação. Ele explica versões afetadas, versões corrigidas e contexto do problema.

## Quando aparece "ignorado sem versão exata"

Isso ocorre quando existe uma faixa de versão, por exemplo:

```text
requests>=2.31
react:^18.3.1
```

O Hermes não afirma que essas versões são vulneráveis, porque ele não sabe qual versão foi realmente instalada. Para obter uma resposta mais precisa:

- em Python, use uma versão fixa, por exemplo `requests==2.32.3`, ou mantenha um lockfile;
- em JavaScript, mantenha o `package-lock.json` atualizado e versionado no Git.

## O que fazer ao encontrar um advisory

1. Abra o link do advisory no relatório.
2. Verifique se a dependência é usada pelo seu projeto e se a versão afetada corresponde à instalada.
3. Leia qual versão corrige o problema.
4. Atualize em uma branch separada.
5. Rode os testes do projeto e o Hermes novamente.
6. Registre a decisão: atualizado, mitigado, não aplicável ou aguardando correção.

Não remova ou atualize uma biblioteca às cegas. Algumas atualizações exigem mudanças de código ou podem introduzir incompatibilidades.

## Uso em CI

Para salvar um JSON que outra ferramenta consegue ler:

```powershell
hermes deps audit . --format json --output reports\dependency-audit
```

Para fazer o comando falhar quando houver advisory `HIGH` ou `CRITICAL` com severidade conhecida:

```powershell
hermes deps audit . --fail-on high
```

Severidades ausentes ou desconhecidas nunca bloqueiam o pipeline automaticamente. Elas continuam no relatório para revisão humana.

## Diferença entre SBOM e auditoria

- `hermes sbom .`: cria a lista de componentes do projeto. Funciona sem internet.
- `hermes deps audit .`: consulta advisories públicos para versões exatas. Precisa de internet.

Os dois se complementam: o SBOM mostra o que existe; a auditoria mostra quais versões merecem atenção no momento da consulta.
