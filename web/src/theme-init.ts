// Aplica o tema antes do React montar (evita "piscar" claro/escuro).
let mode = "dark";
try {
  const saved = localStorage.getItem("panel-theme");
  if (saved === "light" || saved === "dark") mode = saved;
  else if (window.matchMedia("(prefers-color-scheme: light)").matches) mode = "light";
} catch {
  /* storage indisponível */
}
document.documentElement.dataset.mode = mode;
