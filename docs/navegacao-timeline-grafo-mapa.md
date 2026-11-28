# Navegação, linha do tempo, grafo e mapa-múndi

Especificação do que foi implementado: layout, decisões e esquema de dados.

## 1. Sidebar fixa

```
┌────────────────┬──────────────────────────────────────────────┐
│ gr-Cyber       │  dominio.com.br   [Pro] [active]   [24 h ▾] [Sincronizar] [Sair]
│ Domínios       │ ─────────────────────────────────────────────│
│  ● dominio.com │                                              │
│ Monitoramento  │                 área do módulo               │
│  Visão geral   │            (largura total no Grafo)          │
│  Incidentes    │                                              │
│  Eventos WAF   │                                              │
│  Linha do tempo│                                              │
│  Mapa-múndi    │                                              │
│  Grafo de ataque                                              │
│ Investigação   │                                              │
│  Ações e regras│                                              │
│  Hunting       │                                              │
│  Investigação de IP                                           │
│  Recursos avançados                                           │
│ Proteção e infra                                              │
│  Origem e desempenho · Login e NOC · Configuração de regras   │
│  DNS · Configurações · Postura · Saúde da ingestão            │
│ Painel         │                                              │
│  Configurações · API                                          │
└────────────────┴──────────────────────────────────────────────┘
```

As abas do topo foram removidas: todos os módulos da zona ficam na sidebar, em três grupos. A sidebar recolhe em ícones e vira menu no celular.

## 2. Linha do tempo

- **Posição:** aba dedicada "Linha do tempo" (Monitoramento) **e** uma gaveta "Linha do tempo cronológica deste IP" no fim da Investigação de IP (modo compacto, já filtrado pelo IP).
- **Filtros:** IP, ASN e ação. Clicar em um IP ou ASN da lista aplica o filtro.
- **Conteúdo:** histograma empilhado por ação (intervalo de 5 min, 1 h ou 1 dia conforme o período) e lista cronológica agrupada por dia, com detalhes (regra, ASN, User-Agent, MITRE, o que casou).

`GET /api/zones/:id/timeline?hours=&ip=&asn=&action=&limit=`

```jsonc
{
  "hours": 24, "bucketSeconds": 3600,
  "filters": { "ip": null, "asn": "15169", "action": null },
  "totals": { "events": 0, "ips": 0, "asns": 0, "mitigated": 0, "first": "ISO", "last": "ISO" },
  "truncated": false,
  "series": [{ "t": "ISO (início do intervalo)", "action": "block", "n": 12 }],
  "events": [{ "datetime": "ISO", "ip": "", "asn": "", "asn_desc": "", "country": "", "host": "", "method": "", "path": "",
               "action": "", "source": "", "rule_id": "", "description": "", "edge_status": 403, "origin_status": null,
               "user_agent": "", "hunt_flags": 0, "mitre": "", "hunt_match": "" }]
}
```

## 3. Grafo de ataque (página em tela cheia)

```
 Origem (ASN)        Atacante (IP)         Evento (ação · regra)       Alvo (host e caminho)
 ┌────────────┐      ┌──────────────┐      ┌───────────────────┐      ┌────────────────────┐
 │AS AS49505  │─────▶│IP 45.155.x.x │─────▶│EV block · r-sens  │─────▶│/ /.env             │
 └────────────┘      └──────────────┘      └───────────────────┘      │  www.dominio.com   │
 ┌────────────┐      ┌──────────────┐      ┌───────────────────┐      ├────────────────────┤
 │AS AS34665  │─────▶│IP 5.188.10.1 │─────▶│EV managed_chall…  │─────▶│/ /phpmyadmin/      │
 └────────────┘      └──────────────┘      └───────────────────┘      └────────────────────┘
```

- **Nós:** `asn`, `ip`, `event` (ação + regra) e `path` (host + caminho). **Arestas:** ASN→IP, IP→evento, evento→caminho; espessura proporcional ao volume.
- **Leitura:** um caminho ligado a muitos IPs é superfície explorada em comum; um IP ligado a muitos caminhos é varredura; uma regra que concentra vários IPs mostra o que a detecta.
- **Interação:** destaque de toda a cadeia ao passar o mouse, clique para detalhes, zoom pela roda do mouse, arrastar o fundo, "Ajustar", "Tela cheia" e foco por IP ou ASN.

`GET /api/zones/:id/graph?hours=&ip=&asn=&ips=15&min=1`

```jsonc
{
  "hours": 24, "truncated": false, "totals": { "ips": 10, "events": 233 },
  "nodes": [{ "id": "asn:49505|ip:1.2.3.4|ev:block|r-sens|path:host/x", "kind": "asn|ip|event|path",
              "label": "", "sub": "", "n": 0, "blocked": 0, "suspicious": 0, "country": "" }],
  "links": [{ "source": "id", "target": "id", "n": 0 }]
}
```

Os IPs do grafo são os `ips` mais ativos do período (3 a 40), e o grafo agrupa no máximo 1200 combinações, para caber na cota de leitura do D1.

## 4. Mapa-múndi

- **Métricas selecionáveis:** requisições (eventos), bloqueios (heatmap), desafios, sinais de ataque (hunting) e IPs distintos.
- **Painéis:** KPIs (países de origem, eventos, bloqueios, país líder), ranking de países pela métrica escolhida e concentração por ASN.
- **Por país (clique):** IPs mais ativos (abrem a investigação), ASNs, caminhos mais acessados e atalho para os eventos do país.
- **Dados em tempo quase real:** a coleta roda a cada 10 minutos. Não há feed ao vivo.

`GET /api/zones/:id/geo?hours=` e `GET /api/zones/:id/geo?hours=&country=BR`

```jsonc
{
  "hours": 24,
  "countries": [{ "cc": "BR", "n": 0, "blocked": 0, "challenged": 0, "mitigated": 0, "suspicious": 0, "ips": 0, "asns": 0 }],
  "asns": [{ "asn": "", "desc": "", "cc": "", "n": 0, "blocked": 0, "ips": 0 }],
  "detail": null   // com ?country=: { country, ips: [...], paths: [...], asns: [...] } e as listas acima vazias
}
```

## 5. Origem dos dados

Tudo vem da tabela `security_events` (D1): `datetime`, `client_ip`, `client_asn`, `client_asn_desc`, `country`, `host`, `path`, `action`, `source`, `rule_id`, `description`, `edge_status`, `hunt_flags`, `mitre`. Não há tabela nova. A geometria do mapa vem do pacote `world-atlas` (empacotado no painel, sem chamadas externas).
