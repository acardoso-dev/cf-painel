// Relógio da sessão do painel: teto de 8h desde o login e contagem de ociosidade (30min sem uso).
// Lê o estado compartilhado de lib.ts (atualizado a cada chamada de API) e só recalcula os textos a
// cada segundo — nada de requisição própria.
import { useEffect, useState } from "react";
import { Badge, Tooltip } from "@cloudflare/kumo";
import { ClockCountdownIcon, HourglassIcon } from "@phosphor-icons/react";
import { tr } from "./i18n";
import { getSession, subscribeSession, type SessionInfo } from "./lib";

function fmt(ms: number) {
  const s = Math.max(0, Math.round(ms / 1000));
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), ss = s % 60;
  return h > 0 ? `${h}:${String(m).padStart(2, "0")}:${String(ss).padStart(2, "0")}` : `${m}:${String(ss).padStart(2, "0")}`;
}

/** success (verde) > 10 min, warning (amarelo) entre 10 e 2 min, destructive (vermelho) abaixo de 2 min. */
function tone(msLeft: number): "success" | "warning" | "destructive" {
  if (msLeft <= 2 * 60_000) return "destructive";
  if (msLeft <= 10 * 60_000) return "warning";
  return "success";
}

export default function SessionClock() {
  const [s, setS] = useState<SessionInfo | null>(getSession());
  const [, tick] = useState(0);

  useEffect(() => subscribeSession(() => setS(getSession())), []);
  useEffect(() => {
    const id = setInterval(() => tick((n) => n + 1), 1000); // só redesenha; os timestamps vêm do servidor
    return () => clearInterval(id);
  }, []);

  if (!s) return null;
  const now = Date.now();
  const sessionLeft = s.sessionExpiresAt - now;
  const idleLeft = s.idleExpiresAt - now;

  return (
    <div className="flex items-center gap-1.5" aria-label={tr("Sessão do painel")}>
      <Tooltip content={tr("Sessão expira {0}h após o login, mesmo em uso: faltam {1}.", [String(s.limits.sessionHours), fmt(sessionLeft)])}>
        <Badge variant={tone(sessionLeft)} appearance="dot" className="font-mono tabular-nums">
          <ClockCountdownIcon size={13} className="mr-0.5" />{fmt(sessionLeft)}
        </Badge>
      </Tooltip>
      <Tooltip content={tr("Encerra por inatividade se passar {0} min sem nenhuma ação.", [s.limits.idleMinutes])}>
        <Badge variant={tone(idleLeft)} appearance="dot" className="font-mono tabular-nums">
          <HourglassIcon size={13} className="mr-0.5" />{fmt(idleLeft)}
        </Badge>
      </Tooltip>
    </div>
  );
}

export { fmt as fmtClock };
