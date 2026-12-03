# Telas

[← Voltar ao README.md](../../README.md)

Capturas com dados fictícios (domínio `exemplo.com.br`). Os módulos ficam na sidebar, em três grupos.

### Monitoramento

**Busca global**: a caixa no topo da barra lateral procura IP, ASN, caminho, host, regra, Ray ID, user-agent e país em todos os domínios (Enter). O resultado mostra em quais domínios o termo apareceu, os eventos mais recentes e os incidentes relacionados; clicar abre o domínio já filtrado. Com o resultado na tela, "Perguntar à IA sobre este resultado" aceita uma pergunta em linguagem natural (ex.: "isso parece um ataque de força bruta?") e responde com base só no que apareceu na busca — usa o mesmo provedor e a mesma trava de gasto configurados em [Detecção e resposta](deteccao-resposta.md#resumo-por-ia-provedor-trava-e-contador-de-gasto).

![Busca global](../img/busca-global.png)

![Busca global: destino](../img/busca-global-destino.png)

**Novidades em protótipo** (detalhes e planos em [docs/roadmap-evolucao.md](docs/roadmap-evolucao.md)):

- **Bloqueio em lote** dos IPs de um incidente, com prévia, validade e auditoria.
- **Reputação** dos IPs (Tor, nuvem, VPN) na tabela do incidente e na investigação.
- **Linha de base**: aviso quando o volume das últimas 3 horas passa muito do normal das mesmas horas nos 14 dias anteriores.
- **Alerta de SLA**: incidente grave sem responsável além da meta.
- **Comparativo com o período anterior** no resumo executivo e atraso da coleta por domínio em Saúde da ingestão.
- **Testes**: `npm test`.

![Bloqueio em lote](../img/bloqueio-em-lote.png)

![Linha de base](../img/linha-de-base.png)

![Resumo executivo com comparativo](../img/resumo-comparativo.png)



**Filtros nas tabelas**: as tabelas ganham chips no estilo do Sentinel ("Campo: Qualquer ✕"), com seleção múltipla de valores, busca na lista e "Adicionar filtro". Em Eventos WAF o filtro é aplicado no servidor (ação, serviço, país, host e método); nas demais tabelas, nas colunas com poucos valores repetidos.


**Visão geral**: Eventos por período, ação, serviço, top IPs, regras, países, ASNs e fluxo origem → alvo → desfecho. Clicar em um item filtra os eventos.

![Visão geral](../img/visao-geral.png)

**Incidentes**: Fila de incidentes correlacionados por IP, com severidade, status e classificação.

![Incidentes](../img/incidentes.png)

**Incidentes: Kanban**: Quadro Novo / Em andamento / Resolvido; arraste o cartão para mudar o status.

![Incidentes: Kanban](../img/kanban.png)

**Detalhe do incidente**: História do ataque, MITRE ATT&CK, alertas, ativos, evidências e semelhantes.

![Detalhe do incidente](../img/incidente-detalhe.png)

**Eventos WAF**: Busca, filtros, detalhe de cada evento e exportação em CSV.

![Eventos WAF](../img/eventos.png)

**Linha do tempo**: Cronologia dos eventos com histograma, filtrável por IP, ASN e ação.

![Linha do tempo](../img/timeline.png)

**Mapa-múndi**: Origem do tráfego e das ameaças por país, com métrica selecionável.

![Mapa-múndi](../img/mapa.png)

**Grafo de ataque**: ASN → IP → evento (ação e regra) → host e caminho, em largura total. Começa recolhido (só as origens): clique em um nó para expandir seus filhos; "Expandir tudo" e "Recolher tudo" ficam na barra.

![Grafo de ataque](../img/grafo.png)

**Relatórios**: Relatórios semanal e mensal em PDF, com geração manual, histórico e envio por e-mail.

![Relatórios](../img/relatorios.png)

**SOC e detecção**: Regras de detecção, alertas e o que cada uma encontrou nos eventos coletados.

![SOC e detecção](../img/soc.png)

### Investigação

**Ações e regras**: O que cada serviço e regra do WAF fez, com ações, passagens e hits.

![Ações e regras](../img/acoes.png)

**Hunting**: Técnicas MITRE, rajadas, tentativas de login, caminhos sensíveis e ferramentas de scan.

![Hunting](../img/hunting.png)

**Explorador de eventos**: Consultas no estilo KQL, resumo por campo, histograma, consultas salvas e exportação em CSV.

![Explorador de eventos](../img/explorador.png)

**Investigação de IP**: Perfil do IP em todos os domínios, com ASN, regras, caminhos, técnicas e atalho para bloquear.

![Investigação de IP](../img/investigacao-ip.png)

**Recursos avançados**: Attack Score, bots, JA3/JA4 e credenciais vazadas, ativados conforme o plano da zona.

![Recursos avançados](../img/avancados.png)

### Proteção e infraestrutura

**Origem e desempenho**: Tráfego ao vivo (GraphQL): status por hora, cache, TLS, erros 52x e caminhos lentos.

![Origem e desempenho](../img/origem.png)

**Login e NOC**: Credential stuffing, força bruta, pico de tráfego e 5xx. O botão "Criar regra" já abre o criador de regra WAF preenchido.

![Login e NOC](../img/noc.png)

**Configuração de regras**: Custom rules, managed e rate limiting, com criação de regra por campos.

![Configuração de regras](../img/regras.png)

**DNS**: Registros, com destaque para proxied e DNS only.

![DNS](../img/dns.png)

**Configurações da zona**: SSL/TLS, TLS mínimo, HSTS, security level e demais ajustes.

![Configurações da zona](../img/configuracoes-zona.png)

**Postura: checklist**: Nota e checklist de TLS, WAF, DNS, SPF/DMARC e origem.

![Postura: checklist](../img/postura-checklist.png)

**Postura: exposição**: IP de origem exposto, CNAME órfão e Certificate Transparency.

![Postura: exposição](../img/postura-exposicao.png)

**Postura: mudanças**: Mudanças de configuração, com quem alterou (painel ou externo).

![Postura: mudanças](../img/postura-mudancas.png)

**Saúde da ingestão**: Coleta por zona, cotas do D1 e modo de ingestão. Quando o token perde acesso aos recursos de uma zona (DNS, regras, configurações voltam 401/403, mesmo que `/zones` ainda a liste), a linha dela aparece com situação "erro" e um botão "Remover zona": apaga do D1 tudo que é dessa zona (eventos, DNS, regras, incidentes, relatórios e arquivos) e bloqueia o id para a sincronização não trazê-la de volta sozinha. Dá para permitir a zona de novo depois, na lista "Zonas removidas manualmente" logo abaixo da tabela.

![Saúde da ingestão](../img/saude.png)

### Configurações do painel

**Hunting e incidentes**: Limiares do motor de hunting e da correlação.

![Hunting e incidentes](../img/painel-hunting.png)

**Dados**: Retenção, backfill e limites de uso.

![Dados](../img/painel-dados.png)

**Acesso**: Zonas liberadas, papéis e lista de IPs permitidos.

![Acesso](../img/painel-acesso.png)

**Alertas**: E-mail, Teams e Slack, com tipos de evento e severidade mínima.

![Alertas](../img/alertas.png)

**Edição na Cloudflare**: Estado do token de leitura e de escrita e como ligar a edição.

![Edição na Cloudflare](../img/painel-edicao.png)

**Auditoria**: Toda alteração feita pelo painel, com quem fez e o resultado.

![Auditoria](../img/painel-auditoria.png)

**Aparência dos relatórios**: Logo, cores e fonte usados no PDF.

![Aparência dos relatórios](../img/painel-aparencia.png)

**Atividade dos usuários**: Quem acessou, o que fez e quando, com filtros e exportação em CSV.

![Atividade dos usuários](../img/painel-atividade.png)

**Audit Cloudflare**: Log de auditoria da conta Cloudflare (precisa de Account Settings: Read).

![Audit Cloudflare](../img/audit-cloudflare.png)

**API (uso por código)**: Documentação dos endpoints com exemplos.

![API (uso por código)](../img/api-docs.png)

**Tema claro**: O painel segue o tema claro ou escuro.

![Tema claro](../img/tema-claro.png)

![Tema escuro](../img/tema-escuro.png)

## Intel e Radar (enriquecimento de IP e ASN)

Na aba Investigação, o card "Intel e Radar da Cloudflare" consulta sob demanda (botão Enriquecer) o tipo de risco, país, organização e usuários estimados do IP e do ASN. Usa a API Intel (por conta) e a API Radar. Cada fonte falha sozinha, sem derrubar a outra, e o resultado fica 24 h em cache no D1.

- Token: leitura em Intel e Radar (Análise e registros).
- Rotas: `GET /api/intel/ip/:ip` e `GET /api/intel/asn/:asn` (`?refresh=1` força nova consulta). Exigem perfil de analista.

