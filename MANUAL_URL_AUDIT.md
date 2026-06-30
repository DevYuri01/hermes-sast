# Hermes URL Audit - Fases 1 e 2

## Objetivo

O URL Audit analisa passivamente uma página pública, sua cadeia de redirects e os bundles JavaScript referenciados. Ele não envia formulários, não faz login, não executa JavaScript remoto e não armazena senhas, tokens, cookies ou corpos de requisição.

## Uso pela CLI

```powershell
hermes url https://app.exemplo.com/login --format html --output reports\url-audit
```

Por padrão, o Hermes usa somente `GET`, segue no máximo cinco redirects, analisa até trinta bundles JavaScript de primeira parte e bloqueia hosts privados, loopback e endereços reservados.

## Opções

```powershell
# Aumentar o orçamento de bundles e incluir scripts de terceiros explicitamente.
hermes url https://app.exemplo.com --max-assets 60 --include-third-party-assets

# Ajustar timeout e tamanho máximo de resposta.
hermes url https://app.exemplo.com --timeout 15 --max-response-kb 4096

# Uso restrito a um ambiente próprio ou de homologação.
hermes url http://127.0.0.1:8080 --allow-private-network
```

Use `--allow-private-network` somente em sistemas que você controla. O Hermes não deve ser usado para explorar redes ou aplicações sem autorização.

## Cobertura atual

- Cadeia de redirects HTTP e mudança de origem.
- HSTS, CSP, cookies sem `Secure` ou `HttpOnly`.
- Formulários sensíveis enviados por `GET`, HTTP ou origem externa.
- Scripts de terceiros sem Subresource Integrity.
- Bundles com source map público, storage de token/sessão, query string sensível, endpoint HTTP e redirect cliente inseguro.

As evidências preservam nomes de campos e destinos, mas mascaram valores sensíveis antes de gerar relatório, cache ou saída de terminal.
