# Recursos da API Cloudflare para o painel

Fonte: Sheet "Recursos da API Cloudflare para o painel" (https://claude.ai/artifact/36iUPeGBh1Ptickg7HCcRq), revisão 3, copiada em 2026-11-29.

| Recurso (permissão do token) | Encaixa no painel? | Prioridade | O que o painel ganharia | Onde entraria | Observação | Status |
| --- | --- | --- | --- | --- | --- | --- |
| Intel | Sim | Alta | Consulta de IP e ASN (país, tipo, reputação, histórico de domínio, WHOIS). Enriquece o IP investigado e os nós do grafo de ataque. | Investigação, linha do tempo e grafo | Botão "Enriquecer" no IP/ASN, com cache no D1 para poupar chamadas. Alguns endpoints podem depender de plano; só se confirma na primeira chamada real. | Proposto |
| Radar | Sim | Alta | Contexto global: tendências de ataques, ranking e reputação de ASN, URL scanner. Mostra se o ASN atacante é ruído global ou direcionado. | Investigação e mapa | Alguns endpoints podem depender de plano ou permissão adicional. Se recusado, o painel mostra aviso e segue sem ele. | Proposto |
| Logs de auditoria | Sim | Já feito | Auditoria da conta Cloudflare com alertas. | Aba Audit Cloudflare | Já implementado; com a permissão no token deve passar a funcionar com dados reais. | Implementado |
| Observability | Sim | Média | Logs e erros do próprio Worker do painel: falhas de cron e consumo sem abrir o dashboard da Cloudflare. | Saúde do painel | Opcional; depende de o usuário querer incluir. | Proposto |
| Account Analytics | Pouco | Baixa | Números de analytics no nível da conta. | - | O painel já tem os números por zona via GraphQL. | Baixo uso |
| Logs (Logpush) | Pouco | Baixa | Listar jobs do Logpush. | - | Leitura de logs brutos depende de plano pago. | Baixo uso |
| Painéis personalizados | Pouco | Baixa | Leitura de dashboards personalizados da Cloudflare. | - | Sem uso prático identificado para o painel. | Baixo uso |
