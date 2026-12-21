# ReconBot Unified (`reconbot.py`)

Pipeline unificado de **Reconhecimento Profundo, Attack Surface Management (ASM) e Auditoria de Exposição** em Python 3 puro (biblioteca padrão), projetado para execuções autorizadas com checkpointing atômico, execução paralela controlada, validação estrutural anti-falso-positivo e cobertura completa de **OWASP Web**, **OWASP Top 10 for Agentic Applications (2026)** e **OWASP Top 10 for LLM Applications (2026)**.

---

## Principais Recursos

- **Zero dependências `pip` para iniciar** (Python 3 stdlib + instalador/atualizador embutido de ferramentas Go/binários).
- **Checkpointing atômico (`checkpoint.json`)** por etapa e ferramenta — retomada segura após `Ctrl+C`.
- **Execução paralela controlada** (`ThreadPoolExecutor`) em múltiplas etapas (subdomínios, URLs, 8 scanners de secrets, Subzy + Nuclei Focused + Nuclei CVE + Nuclei Deep).
- **Guarda anti-CDN/WAF/Proxy em 3 camadas** (CIDRs oficiais embutidos + CNAMEs + `cdncheck`) para evitar port-scan em IPs de Cloudflare, Fastly, Imperva, Akamai, Azion, Vercel, Netlify, etc.
- **Download recursivo focado no alvo (BFS até 3 níveis)** com filtro anti-bibliotecas/SDKs (`jQuery`, `Bootstrap`, `Lodash`, `gtag`, `analytics`, CDNs de terceiros) para `.js`, `.mjs`, `.map`, `.json`, `.txt`, `.md`, `.yaml`, `.xml`, `.toml`, `.env`, `.sql`, `.bak`, `.bkp`, `.backup`, `.ai`, `.log`, `.zip`, entre outros.
- **Motor Anti-Soft-404 multi-camada:** valida status, tamanho, SHA-256, `<title>`, contagem de palavras, **similaridade de tokens Jaccard (`>= 0.85`)** e assinaturas estruturais JSON/XML/SSE/texto por tipo de artefato.
- **Relatório consolidado completo (`REPORT.md` + `SUMMARY.json` + `asset-graph.json`)** com Continuous ASM (diff automático `SUMMARY.prev.json` vs `SUMMARY.json`) e detalhamento inline de todos os achados.

---

## Arquitetura do Pipeline (14 Etapas)

| Etapa | Descrição | Ferramentas / Motores |
|---|---|---|
| `01_subdomains` | Descoberta passiva de subdomínios | `subfinder`, `assetfinder`, `findomain`, `amass` |
| `02_dns` | Resolução DNS single-pass JSON (`A`, `AAAA`, `CNAME`, `NS`, `TXT`, `MX`, `SOA`, `SRV`, `CAA`) + detecção de wildcard | `dnsx`, detector nativo de wildcard |
| `03_ips` | Consolidação de IPs e filtragem CDN/Proxy | `cdncheck`, CIDRs & CNAMEs embutidos |
| `04_ports` | Descoberta de portas em IPs de origem direta (não-CDN) | `naabu` |
| `05_services` | Certificados TLS e fingerprinting de serviços | `tlsx`, `nmap` (opcional via `--enable-nmap`) |
| `06_http` | Probing HTTP vivo, headers, tech, CPE, JARM, TLS e auditoria passiva OWASP | `httpx` / `httpx-toolkit`, auditoria passiva nativa |
| `07_technologies` | Detecção de WAF e consolidação de stack | `wafw00f`, `httpx` |
| `08_urls` | Coleta histórica/ativa de URLs, deduplicação e extração de parâmetros | `katana`, `gau`, `waybackurls`, `uro`, `unfurl`, `gf` (opcional) |
| `09_js` | Coleta e **download recursivo (BFS 3 níveis)** de arquivos do alvo (anti-vendor) + extração AST | `subjs`, `httpx`, downloader recursivo nativo, `jsluice urls`, `xnLinkFinder` (opcional) |
| `10_secrets` | Auditoria de secrets em paralelo (8 motores + scanners nativos) | `gitleaks`, `detect-secrets`, `kingfisher`, `ggshield`, `trufflehog`, `secretfinder`, `mantra`, `jsluice secrets`, scanners nativos |
| `11_endpoints` | Consolidação de endpoints, API bases, parâmetros e classificadores OWASP/ASM | `arjun` (opcional), módulos nativos OWASP/Cloud/ASM |
| `12_files_dirs` | Validação ao vivo de arquivos sensíveis, AI/Agentic, diagnóstico, OIDC/JWKS, mobile + content discovery | `httpx`, motor anti-soft-404 (Jaccard + assinaturas), `ffuf` (`-ac`) |
| `13_vulnerabilities` | Takeover, Nuclei paralelo (`focused` + `cve` + `deep`) e funil de parâmetros | `subzy`, `takeover.py`, `nuclei`, `gxss`, `dalfox` |
| `14_reports` | Geração de relatórios consolidados, grafo de ativos, cadeias de risco e delta Continuous ASM | `REPORT.md`, `SUMMARY.json`, `asset-graph.json`, `risk-chains.tsv` |

---

## Cobertura de Segurança e Módulos Nativos (35+)

### OWASP Top 10 for Agentic Applications (2026) — `ASI01` a `ASI10`
- Classificação de superfície e indicadores para todas as 10 categorias (`ASI01`–`ASI10`).
- Validação ao vivo com assinatura estrutural para `.well-known/agent.json`, `.well-known/agent-card.json`, `.well-known/ai-plugin.json`, `mcp`, `mcp/sse`, `v1/models`, `v1/assistants`, `v1/files`, `api/tags`, `api/ps`, `collections` (Qdrant), `api/v1/collections` (ChromaDB) e `v1/schema` (Weaviate).
- Detecção em JS de chaves de provedores de IA (`OpenAI`, `Anthropic`, `Google AI`, `HuggingFace`, `Groq`, `Perplexity`, `xAI`, `Replicate`, `LangSmith`), referências a `code_interpreter`/`sandbox_exec` (`ASI05`), flags de bypass de HITL (`ASI09`) e modos autônomos (`ASI10`).

### OWASP Top 10 for LLM Applications (2026) — `LLM01` a `LLM10`
- Mapeamento completo de superfície `LLM01`–`LLM10` (`owasp-llm-ai-surface.txt` e `owasp-llm-ai-findings.tsv`).
- Detecção estática em JS de system prompts hardcoded (`LLM08`) e sinks inseguros em bundles relacionados a IA (`LLM10`).

### Cloud, PaaS, BaaS e Bancos de Dados Online
- **Secrets e Connection Strings (`cloud-baas-db-secrets.tsv`):** Supabase (`sbp_`, `sb_secret_`, `sb_publishable_`, JWTs), Vercel (`vercel_blob_rw_`, `VERCEL_TOKEN`), Netlify (`nfp_`), Render (`rnd_`), Fly.io, Cloudflare, URIs `postgres://`/`mysql://`/`mongodb+srv://`/`redis://`/`libsql://`, PlanetScale, Neon, Xata, Upstash, Hasura, AWS, Clerk, Stripe, Resend, SendGrid, PostHog, Sentry, GitHub, Slack, Telegram.
- **Endpoints e Buckets (`cloud-baas-db-endpoints.tsv`):** Supabase, Firebase, Neon, PlanetScale, Upstash, Convex, Turso, Appwrite, PocketBase, Hasura, CockroachDB, Xata, Algolia, Vercel, Netlify, Cloudflare Workers/Pages/R2, Render, Railway, Fly.io, Heroku, Deno Deploy, Replit, AWS S3/API Gateway, GCS, Azure Blob, Auth0 e Clerk.
- **Validação de falsos positivos em secrets:** filtro de entropia de Shannon + blacklist de placeholders + contexto da variável (`NEXT_PUBLIC_*` vs privado) + decodificação passiva Base64URL de JWTs (`role=service_role` vs `role=anon`, `iss`, `exp`).

### Módulos Avançados de AppSec e ASM
- **APIs e Schemas:** parser automático de OpenAPI/Swagger (`openapi-extracted-endpoints.txt`), security lint de OpenAPI (`openapi-security-lint.tsv`), detecção de **Shadow APIs** (JS vs OpenAPI — `shadow-apis.tsv`), reconstrução de contratos `axios`/`fetch` em JS (`api-contracts-from-js.json`), validação de introspecção GraphQL (`graphql-confirmed.tsv`).
- **Frontend e JS:** extração de rotas de frameworks Next.js/Nuxt/Vite (`framework-routes.txt`), análise de Source Maps (`sourcemap-sources.txt`), proximidade Source→Sink (`js-taint-candidates.tsv`), auditoria de criptografia client-side (`js-crypto-audit.tsv`), superfície RBAC/roles/feature flags (`rbac-surface.tsv`), protocolos real-time WS/Socket.IO/gRPC/SSE (`realtime-protocols-surface.tsv`), fronteiras de confiança `postMessage`/OAuth (`trust-boundaries-surface.tsv`), flags de debug/mock em produção (`debug-and-mock-surface.tsv`), estado hidratado `__ENV__`/`__NEXT_DATA__` (`hydrated-state-leaks.tsv`), vazamentos de infraestrutura interna `.internal`/RFC1918 (`internal-infra-leaks.tsv`), WebAssembly & Service Workers (`wasm-and-sw-surface.tsv`), modelos ML client-side ONNX/GGUF/TFJS (`client-ml-models.tsv`), superfície Web3/RPC/Wallets (`web3-surface.tsv`).
- **Infraestrutura, Borda e Negócio:** verificação de reflexão CORS (`cors-confirmed.tsv`), listagem pública de buckets S3/GCS/Azure/R2 (`public-buckets-confirmed.tsv`), CNAMEs órfãos/Dangling DNS (`dangling-cnames.tsv`), extração passiva de TLS SANs (`tls-san-hosts.txt`), auditoria de postura TLS/ciphers/wildcard (`tls-crypto-posture.tsv`), postura DNS SPF/DMARC/CAA + SaaS (`dns-posture-and-saas.tsv`), mineração e auditoria de CSP (`csp-discovered-domains.tsv`, `csp-weaknesses.tsv`), painéis e docs expostos (`exposed-panels-docs.tsv`), metadados OIDC/JWKS (`oidc-jwks-metadata.tsv`), mobile deep links iOS/Android (`mobile-deeplinks.tsv`), parser de `.env` confirmado (`env-extracted-vars.tsv`), rotas de `robots.txt`/`sitemap.xml` (`robots-sitemap-routes.txt`), topologia de proxies/gateways (`proxy-topology.tsv`), drift de ambientes `prod` vs `dev`/`staging` (`env-drift.tsv`), fronteiras multi-tenant (`tenant-boundaries.tsv`), pagamentos/billing/webhooks (`payment-and-webhook-surface.tsv`), scripts de terceiros (`third-party-scripts.tsv`), deduplicação semântica de URLs (`urls-dedup-semantic.txt`).
- **Correlação e Inteligência:** grafo de ativos (`asset-graph.json`), cadeias de risco compostas (`risk-chains.tsv`), ranking ponderado `Exposure × Sensitivity × Confidence` (Top 20) e Continuous ASM (`SUMMARY.prev.json` vs `SUMMARY.json`).

---

## Uso Rápido

```bash
# Instalação / atualização das ferramentas externas
python3 reconbot.py --install-only

# Execução padrão (standard) pulando preflight de instalação
python3 reconbot.py exemplo.com --skip-install

# Execução profunda (inclui Nuclei -as e timeouts maiores)
python3 reconbot.py exemplo.com --profile deep --skip-install

# Execução rápida
python3 reconbot.py exemplo.com --profile fast --skip-install

# Com headers customizados e arquivo de exclusões de escopo
python3 reconbot.py exemplo.com -H "Authorization: Bearer TOKEN" --exclude exclude.txt --skip-install

# Retomar apenas uma etapa específica ou ver status do checkpoint
python3 reconbot.py exemplo.com --only-stage 14_reports --force --skip-install
python3 reconbot.py exemplo.com --status
```

---

## Principais Arquivos de Saída

Todos os resultados ficam na pasta do alvo (`recon_results/<alvo>/`):

- `REPORT.md` — Relatório consolidado completo (resumo executivo, tabelas OWASP Web/Agentic/LLM, Cloud/BaaS/DB, Top 20 priorizados, cadeias de risco, delta entre execuções e **todos os achados inline** em blocos `<details>`).
- `SUMMARY.json` / `SUMMARY.prev.json` — Métricas estruturadas e snapshot anterior para Continuous ASM.
- `asset-graph.json` — Grafo de relacionamento entre hosts, IPs, CNAMEs, tecnologias e clusters de IP compartilhado.
- `SECRETS_SUMMARY.md` e `secrets-consolidated.tsv` — Consolidação deduplicada de todos os scanners de secrets.
- `js_files/` — Arquivos do alvo baixados recursivamente (`manifest.tsv` mapeia cada hash local para sua URL original).

---

## Aviso Legal

Esta ferramenta destina-se **exclusivamente a testes de segurança autorizados**, auditorias defensivas e gerenciamento de superfície de ataque em ativos sob sua responsabilidade ou com autorização explícita por escrito.
