(() => {
  "use strict";

  const TOKEN_KEY = "pentx.observatory.token";
  const REFRESH_MS = 5000;
  const NONE = "non renseigné";

  let token = "";
  let current = null;
  let lastLoadedAt = null;
  let refreshTimer = null;
  let inFlight = false;

  const byId = (id) => document.getElementById(id);

  function safeSessionGet() {
    try {
      return window.sessionStorage.getItem(TOKEN_KEY) || "";
    } catch (_error) {
      return "";
    }
  }

  function safeSessionSet(value) {
    try {
      window.sessionStorage.setItem(TOKEN_KEY, value);
    } catch (_error) {
      /* sessionStorage can be unavailable; keep token in memory only */
    }
  }

  function safeSessionClear() {
    try {
      window.sessionStorage.removeItem(TOKEN_KEY);
    } catch (_error) {
      /* nothing else to clear */
    }
  }

  function node(tag, options, children) {
    const element = document.createElement(tag);
    const opts = options || {};
    if (opts.className) {
      element.className = opts.className;
    }
    if (opts.text !== undefined && opts.text !== null) {
      element.textContent = String(opts.text);
    }
    if (opts.attrs) {
      Object.entries(opts.attrs).forEach(([name, value]) => {
        element.setAttribute(name, String(value));
      });
    }
    if (children) {
      const list = Array.isArray(children) ? children : [children];
      list.forEach((child) => {
        if (child === null || child === undefined) {
          return;
        }
        if (typeof child === "string" || typeof child === "number") {
          element.appendChild(document.createTextNode(String(child)));
        } else {
          element.appendChild(child);
        }
      });
    }
    return element;
  }

  function clear(target) {
    target.replaceChildren();
  }

  function present(value) {
    return value !== null && value !== undefined && value !== "";
  }

  function text(value) {
    return present(value) ? String(value) : NONE;
  }

  function flag(value) {
    if (value === true) {
      return "oui";
    }
    if (value === false) {
      return "non";
    }
    return NONE;
  }

  function number(value) {
    if (value === null || value === undefined) {
      return NONE;
    }
    if (typeof value === "number") {
      return Number.isInteger(value) ? String(value) : String(Number(value.toFixed(4)));
    }
    return String(value);
  }

  function ratio(value) {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      return NONE;
    }
    return `${(value * 100).toFixed(1)} %`;
  }

  function empty(message) {
    return node("p", { className: "muted", text: message });
  }

  const TONE_MARKERS = {
    active: { icon: "●", className: "tone-active" },
    contextual: { icon: "◆", className: "tone-contextual" },
    risk: { icon: "▲", className: "tone-risk" },
    neutral: { icon: "○", className: "tone-neutral" },
  };

  function toneInfo(tone) {
    if (tone === "active" || tone === "contextual" || tone === "risk") {
      return TONE_MARKERS[tone];
    }
    return TONE_MARKERS.neutral;
  }

  function badge(label, tone) {
    const marker = toneInfo(tone);
    return node("span", { className: `badge ${marker.className}` }, [
      node("span", {
        className: "badge-icon",
        text: marker.icon,
        attrs: { "aria-hidden": "true" },
      }),
      node("span", { text: text(label) }),
    ]);
  }

  function badgeRow(items) {
    return node(
      "div",
      { className: "badge-list" },
      items.filter(Boolean)
    );
  }

  function kv(rows) {
    const list = node("dl", { className: "kv" });
    rows.forEach(([label, value]) => {
      list.appendChild(node("dt", { text: label }));
      if (value instanceof Node) {
        list.appendChild(node("dd", {}, value));
      } else {
        list.appendChild(node("dd", { text: text(value) }));
      }
    });
    return list;
  }

  function noteBox(title, value) {
    return node("div", { className: "note-box" }, [
      node("h3", { text: title }),
      node("p", { text: text(value) }),
    ]);
  }

  function showError(message) {
    const banner = byId("error-banner");
    banner.textContent = message;
    banner.hidden = false;
  }

  function hideError() {
    const banner = byId("error-banner");
    banner.textContent = "";
    banner.hidden = true;
  }

  function showStale(show) {
    byId("stale-banner").hidden = !show;
  }

  function updateStamp() {
    const target = byId("last-updated");
    if (!lastLoadedAt) {
      target.textContent = "Aucun snapshot chargé.";
      return;
    }
    const generated = current && current.generated_at ? ` — snapshot généré : ${current.generated_at}` : "";
    target.textContent = `Dernier chargement réussi : ${lastLoadedAt.toLocaleTimeString("fr-FR")}${generated}`;
  }

  function updateAuthUi() {
    const authenticated = Boolean(token);
    byId("auth-state").textContent = authenticated
      ? "Jeton présent pour cet onglet (stocké en session uniquement)."
      : "Jeton requis pour consulter les données.";
    byId("token-form").hidden = authenticated;
    byId("logout-btn").hidden = !authenticated;
    byId("refresh-btn").hidden = !authenticated;
    if (!authenticated) {
      byId("token-input").value = "";
    }
  }

  function setSnapshot(data) {
    current = data;
    lastLoadedAt = new Date();
    hideError();
    showStale(false);
    renderAll(data);
    updateStamp();
  }

  function authHeaders() {
    return { Authorization: `Bearer ${token}` };
  }

  function requestSnapshot() {
    return fetch("/api/snapshot", {
      method: "GET",
      headers: authHeaders(),
      credentials: "omit",
      cache: "no-store",
    });
  }

  async function refresh() {
    if (!token || inFlight) {
      return;
    }
    inFlight = true;
    try {
      const response = await requestSnapshot();
      if (response.status === 401) {
        clearToken(true);
        showError("Jeton refusé. Saisissez le jeton opérateur courant pour continuer.");
        return;
      }
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      const data = await response.json();
      setSnapshot(data);
    } catch (error) {
      if (current) {
        showStale(true);
      } else {
        showError(`Impossible de charger le snapshot (${text(error.message)}).`);
      }
    } finally {
      inFlight = false;
    }
  }

  function startPolling() {
    if (refreshTimer !== null) {
      window.clearInterval(refreshTimer);
    }
    refreshTimer = window.setInterval(refresh, REFRESH_MS);
  }

  function stopPolling() {
    if (refreshTimer !== null) {
      window.clearInterval(refreshTimer);
      refreshTimer = null;
    }
  }

  function clearToken(showNotice) {
    token = "";
    safeSessionClear();
    current = null;
    lastLoadedAt = null;
    stopPolling();
    updateAuthUi();
    showStale(false);
    clear(byId("mission-content"));
    byId("mission-content").appendChild(
      empty(showNotice ? "Session effacée. Saisissez le jeton pour vous reconnecter." : "Connectez-vous avec le jeton opérateur pour afficher le snapshot.")
    );
    ["mode-content", "plan-content", "queue-content", "branches-content", "budget-content", "detection-content", "breaker-content", "graph-content", "findings-content", "heuristics-content", "reports-content", "recent-content", "integrity-content"].forEach((id) => {
      clear(byId(id));
    });
    updateStamp();
  }

  function renderMission(data) {
    const target = byId("mission-content");
    clear(target);
    const mission = data.mission || {};
    target.appendChild(kv([
      ["Identifiant", mission.mission_id],
      ["Cible", mission.target],
      ["Objectif", mission.goal],
      ["Statut", mission.status],
      ["Itération", mission.iteration],
      ["Mandat", mission.mandate_id ? `${mission.mandate_id} (${text(mission.mandate_status)})` : null],
      ["Expiration du mandat", mission.mandate_expires_at],
      ["Safe mode", flag(mission.safe_mode)],
      ["No exploit", flag(mission.no_exploit)],
      ["Arrêt", mission.stop_reason],
      ["Erreur", mission.error],
      ["Acteur", data.actor],
      ["Agent", data.agent],
    ]));
    target.appendChild(badgeRow([
      badge(`Mode ${text((data.mode || {}).label)}`, (data.mode || {}).recorded ? "active" : "contextual"),
      badge(`Intégrité ${text((data.integrity || {}).status)}`, integrityTone((data.integrity || {}).status)),
    ]));
  }

  function renderMode(data) {
    const target = byId("mode-content");
    clear(target);
    const mode = data.mode || {};
    const recordedBadge = mode.recorded
      ? badge("Mode enregistré", "active")
      : badge("Mode non enregistré — valeur par défaut", "contextual");
    target.appendChild(badgeRow([badge(mode.label, mode.recorded ? "active" : "contextual"), recordedBadge]));
    target.appendChild(kv([
      ["Valeur", mode.value],
      ["Source", mode.source],
      ["Enregistré", flag(mode.recorded)],
      ["Note", mode.note],
    ]));
    target.appendChild(node("p", {
      className: "help",
      text: "Le mode est affiché pour information. Aucun contrôle de bascule n’est disponible dans cette console.",
    }));
  }

  function renderBranches(data) {
    const target = byId("branches-content");
    clear(target);
    const branches = data.branches || [];
    if (!branches.length) {
      target.appendChild(empty("Aucune branche renseignée."));
      return;
    }
    const stack = node("div", { className: "stack" });
    branches.forEach((branch) => {
      const head = node("div", { className: "row-head" }, [
        node("span", { className: "row-title", text: text(branch.branch_id) }),
        badge(text(branch.state), branch.tone),
        branch.suspended ? badge("Suspendue", "contextual") : null,
      ]);
      stack.appendChild(node("div", { className: "row-card" }, [head]));
    });
    target.appendChild(stack);
  }

  function renderPlan(data) {
    const target = byId("plan-content");
    clear(target);
    const plan = data.plan || {};
    if (!plan.recorded) {
      target.appendChild(empty("Aucune action courante enregistrée pour cette mission."));
      return;
    }
    const tier = Number(plan.tier);
    const tierTone = Number.isFinite(tier) && tier >= 3 ? "risk" : "contextual";
    const tierLabel = Number.isFinite(tier) && tier >= 3
      ? `Tier ${plan.tier} — éphémère`
      : `Tier ${text(plan.tier)}`;
    target.appendChild(badgeRow([
      badge(text(plan.status), statusTone(plan.status)),
      badge(tierLabel, tierTone),
      badge(`Source ${text(plan.source)}`, "neutral"),
      plan.degraded ? badge("Plan dégradé", "contextual") : null,
      plan.graph_degraded ? badge("Graphe dégradé", "contextual") : null,
    ]));
    target.appendChild(kv([
      ["Action", plan.action_id],
      ["Cible", plan.target],
      ["Statut", plan.status],
      ["Tier", plan.tier],
      ["Coût attendu", number(plan.expected_cost)],
      ["Valeur attendue", number(plan.expected_value)],
      ["Confiance minimale", number(plan.min_confidence)],
      ["Dégradé", flag(plan.degraded)],
      ["Raison du repli", plan.fallback_reason],
      ["Approbation en attente", plan.pending_approval_id],
      ["Action en attente", plan.pending_action],
    ]));
    if (plan.rationale) {
      target.appendChild(noteBox("Justification", plan.rationale));
    }
    const alternatives = plan.alternatives || [];
    if (alternatives.length) {
      const list = node("ul", { className: "plain-list" });
      alternatives.forEach((choice) => {
        list.appendChild(node("li", {
          text: `${text(choice.action_id)} — rejetée : ${text(choice.reason_rejected)} (coût ${number(choice.expected_cost)}, tier ${text(choice.tier)})`,
        }));
      });
      target.appendChild(node("div", { className: "note-box" }, [
        node("h3", { text: "Alternatives rejetées" }),
        list,
      ]));
    }
  }

  function statusTone(status) {
    const value = String(status || "").toLowerCase();
    if (value.includes("fail") || value.includes("reject") || value.includes("error")) {
      return "risk";
    }
    if (value.includes("pending") || value.includes("wait") || value.includes("suspend")) {
      return "contextual";
    }
    if (value.includes("run") || value.includes("active") || value.includes("approv") || value.includes("confirm")) {
      return "active";
    }
    return "neutral";
  }

  function renderQueue(data) {
    const target = byId("queue-content");
    clear(target);
    const queue = data.queue || [];
    if (!queue.length) {
      target.appendChild(empty("Aucun élément en attente."));
      return;
    }
    const stack = node("div", { className: "stack" });
    queue.forEach((entry) => {
      const kindTone = entry.kind === "suspension" ? "risk" : "contextual";
      const head = node("div", { className: "row-head" }, [
        badge(text(entry.kind), kindTone),
        node("span", { className: "row-title", text: text(entry.queue_id) }),
        badge(text(entry.status), statusTone(entry.status)),
      ]);
      const rows = [
        ["Action", entry.action],
        ["Cible", entry.target],
        ["Tier", entry.tier],
        ["Raison", entry.reason],
        ["Code raison", entry.reason_code],
        ["Action requise", entry.action_required],
        ["Expire", entry.expires_at],
      ];
      if (entry.branch_id) {
        rows.unshift(["Branche", entry.branch_id]);
      }
      stack.appendChild(node("div", { className: "row-card" }, [head, kv(rows)]));
    });
    target.appendChild(stack);
  }

  function renderBudget(data) {
    const target = byId("budget-content");
    clear(target);
    const budget = data.budget || {};
    if (!budget.recorded) {
      target.appendChild(empty("Budget non renseigné."));
      return;
    }
    target.appendChild(kv([
      ["Requêtes restantes", `${text(budget.requests_remaining)} / ${text(budget.requests_limit)}`],
      ["Requêtes engagées", budget.requests_committed],
      ["Requêtes réservées", budget.requests_reserved],
      ["Requêtes réglées", budget.requests_settled],
      ["Concurrence disponible", `${text(budget.concurrency_available)} / ${text(budget.concurrency_limit)}`],
      ["Réservé destructif restant", `${number(budget.destructive_remaining)} / ${number(budget.destructive_limit)}`],
      ["Ratio de budget", ratio(budget.budget_ratio)],
      ["Epoch", budget.epoch],
      ["Version de politique", budget.policy_version],
      ["Source", budget.source],
    ]));
  }

  function renderDetection(data) {
    const target = byId("detection-content");
    clear(target);
    const detection = data.detection || {};
    if (!detection.recorded) {
      target.appendChild(empty("Détection non renseignée."));
      return;
    }
    target.appendChild(kv([
      ["Score", number(detection.score)],
      ["Plafond", number(detection.ceiling)],
      ["Version de politique", detection.policy_version],
      ["Source", detection.source],
    ]));
  }

  function breakerTone(entry) {
    const value = String(entry.state || "").toLowerCase();
    if (value.includes("open") || value.includes("trip") || value.includes("suspend")) {
      return "risk";
    }
    if (value.includes("half") || value.includes("probe") || value.includes("warn")) {
      return "contextual";
    }
    return "active";
  }

  function renderBreaker(data) {
    const target = byId("breaker-content");
    clear(target);
    const breaker = data.circuit_breaker || {};
    if (!breaker.recorded) {
      target.appendChild(empty("Circuit breaker non renseigné."));
      return;
    }
    target.appendChild(badgeRow([
      badge(text(breaker.state), breakerTone(breaker)),
      breaker.suspended ? badge("Suspension active", "risk") : null,
      breaker.probe_in_flight ? badge("Sonde en cours", "contextual") : null,
    ]));
    target.appendChild(kv([
      ["État", breaker.state],
      ["Code raison", breaker.reason_code],
      ["Raison", breaker.reason],
      ["Action requise", breaker.action_required],
      ["Portée", breaker.scope],
      ["Sonde en cours", flag(breaker.probe_in_flight)],
      ["Cooldown restant", present(breaker.cooldown_remaining_seconds) ? `${breaker.cooldown_remaining_seconds} s` : null],
    ]));
  }

  function renderGraph(data) {
    const target = byId("graph-content");
    clear(target);
    const graph = data.graph || {};
    if (!graph.recorded) {
      target.appendChild(empty("Graphe non renseigné."));
      return;
    }
    target.appendChild(badgeRow([
      badge(`Statut ${text(graph.status)}`, statusTone(graph.status)),
      graph.degraded ? badge("Graphe dégradé", "contextual") : badge("Graphe nominal", "active"),
    ]));
    target.appendChild(kv([
      ["Statut", graph.status],
      ["Version", graph.graph_version],
      ["Nœuds", graph.nodes],
      ["Arêtes", graph.edges],
      ["Dégradé", flag(graph.degraded)],
      ["Avertissements", graph.warnings_count],
      ["Incertitudes", graph.uncertainties_count],
      ["Corrélations manquantes", graph.missing_correlations_count],
    ]));
  }

  function renderFindings(data) {
    const target = byId("findings-content");
    clear(target);
    const findings = data.findings || {};
    target.appendChild(badgeRow([
      badge(`${text(findings.total)} findings`, "neutral"),
      badge(`${text(findings.confirmed)} confirmés`, "active"),
    ]));
    const byStatus = findings.by_status || {};
    const statusKeys = Object.keys(byStatus).sort();
    if (statusKeys.length) {
      target.appendChild(kv(statusKeys.map((key) => [key, byStatus[key]])));
    }
    const items = findings.items || [];
    if (!items.length) {
      target.appendChild(empty("Aucun finding à afficher."));
      return;
    }
    const table = node("table");
    table.appendChild(node("caption", { text: "Findings sanitizés — aucune preuve brute n’est affichée." }));
    table.appendChild(node("thead", {}, node("tr", {}, [
      node("th", { text: "Nom" }),
      node("th", { text: "Sévérité" }),
      node("th", { text: "Statut" }),
      node("th", { text: "Preuve rejouable" }),
      node("th", { text: "Artefact" }),
    ])));
    const tbody = node("tbody");
    items.forEach((item) => {
      const evidence = item.evidence || {};
      tbody.appendChild(node("tr", {}, [
        node("td", { text: text(item.name) }),
        node("td", { text: text(item.severity) }),
        node("td", {}, badge(text(item.status), item.status === "Confirmed" ? "active" : "contextual")),
        node("td", { text: flag(evidence.replayable) }),
        node("td", { text: text(item.status_note) }),
      ]));
    });
    table.appendChild(tbody);
    target.appendChild(node("div", { className: "table-wrap" }, table));
  }

  function renderHeuristics(data) {
    const target = byId("heuristics-content");
    clear(target);
    const heuristics = data.heuristics || {};
    target.appendChild(badgeRow([
      heuristics.available ? badge("Heuristiques disponibles", "contextual") : badge("Heuristiques indisponibles", "neutral"),
      badge("Non confirmées", "contextual"),
    ]));
    target.appendChild(kv([
      ["Disponibles", flag(heuristics.available)],
      ["Total", heuristics.total],
    ]));
    target.appendChild(node("p", {
      className: "help",
      text: "Les heuristiques ne sont jamais considérées comme confirmées et n’entrent pas dans les totaux de findings confirmés.",
    }));
    const items = heuristics.items || [];
    if (!items.length) {
      target.appendChild(empty("Aucune heuristique disponible."));
      return;
    }
    const stack = node("div", { className: "stack" });
    items.forEach((item) => {
      stack.appendChild(node("div", { className: "row-card" }, [
        node("div", { className: "row-head" }, [
          node("span", { className: "row-title", text: text(item.label) }),
          badge("Heuristique", "contextual"),
          badge(text(item.status), "contextual"),
          badge(`${text(item.count)} résultat(s)`, "neutral"),
        ]),
        kv([
          ["Type", item.kind],
          ["Fichier source", item.file],
          ["Nombre", item.count],
        ]),
      ]));
    });
    target.appendChild(stack);
  }

  async function openReport(entry, button) {
    button.disabled = true;
    try {
      const response = await fetch(`/reports/${encodeURIComponent(entry.name)}`, {
        method: "GET",
        headers: authHeaders(),
        credentials: "omit",
        cache: "no-store",
      });
      if (response.status === 401) {
        clearToken(true);
        showError("Jeton refusé. Saisissez le jeton opérateur courant pour continuer.");
        return;
      }
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      const blob = await response.blob();
      const objectUrl = URL.createObjectURL(blob);
      const link = node("a", {
        attrs: {
          href: objectUrl,
          rel: "noopener",
        },
      });
      if (entry.format === "html") {
        link.target = "_blank";
      } else {
        link.download = entry.name;
      }
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 60000);
      hideError();
    } catch (error) {
      if (current) {
        showError(`Impossible d’ouvrir le rapport « ${text(entry.label)} » (${text(error.message)}).`);
      }
    } finally {
      button.disabled = false;
    }
  }

  function renderReports(data) {
    const target = byId("reports-content");
    clear(target);
    const reports = data.reports || [];
    if (!reports.length) {
      target.appendChild(empty("Aucun rapport disponible pour le moment."));
      return;
    }
    const list = node("div", { className: "report-list" });
    reports.forEach((report) => {
      const button = node("button", {
        className: "btn-secondary",
        text: "Ouvrir",
        attrs: { type: "button" },
      });
      button.addEventListener("click", () => openReport(report, button));
      list.appendChild(node("div", { className: "report-row" }, [
        node("div", {}, [
          node("div", { className: "row-title", text: text(report.label) }),
          node("div", { className: "help", text: `${text(report.name)} — ${text(report.format)}` }),
        ]),
        button,
      ]));
    });
    target.appendChild(list);
  }

  function renderRecentActions(data) {
    const target = byId("recent-content");
    clear(target);
    const actions = data.recent_actions || [];
    if (!actions.length) {
      target.appendChild(empty("Aucune action récente."));
      return;
    }
    const table = node("table");
    table.appendChild(node("caption", { text: "Actions récentes enregistrées" }));
    table.appendChild(node("thead", {}, node("tr", {}, [
      node("th", { text: "Action" }),
      node("th", { text: "Statut" }),
      node("th", { text: "Résultat" }),
      node("th", { text: "Durée (ms)" }),
      node("th", { text: "Raison / erreur" }),
    ])));
    const tbody = node("tbody");
    actions.forEach((action) => {
      const detail = [action.reason, action.error].filter(present).join(" — ");
      tbody.appendChild(node("tr", {}, [
        node("td", { text: text(action.action_id) }),
        node("td", {}, badge(text(action.status), statusTone(action.status))),
        node("td", { text: text(action.outcome) }),
        node("td", { text: number(action.duration_ms) }),
        node("td", { text: text(detail) }),
      ]));
    });
    table.appendChild(tbody);
    target.appendChild(node("div", { className: "table-wrap" }, table));
  }

  function integrityTone(status) {
    const value = String(status || "").toLowerCase();
    if (value === "error") {
      return "risk";
    }
    if (value === "warning") {
      return "contextual";
    }
    return "active";
  }

  function renderIntegrity(data) {
    const target = byId("integrity-content");
    clear(target);
    const integrity = data.integrity || {};
    target.appendChild(badgeRow([
      badge(`Intégrité ${text(integrity.status)}`, integrityTone(integrity.status)),
      badge("Lecture seule", "active"),
    ]));
    const issues = integrity.issues || [];
    if (!issues.length) {
      target.appendChild(empty("Aucune anomalie d’intégrité signalée."));
      return;
    }
    const list = node("ul", { className: "plain-list" });
    issues.forEach((issue) => {
      const listItem = node("li");
      listItem.appendChild(badge(text(issue.severity), issue.severity === "error" ? "risk" : "contextual"));
      listItem.appendChild(document.createTextNode(` ${text(issue.source)} : ${text(issue.message)}`));
      list.appendChild(listItem);
    });
    target.appendChild(list);
  }

  function renderAll(data) {
    renderMission(data);
    renderMode(data);
    renderPlan(data);
    renderQueue(data);
    renderBranches(data);
    renderBudget(data);
    renderDetection(data);
    renderBreaker(data);
    renderGraph(data);
    renderFindings(data);
    renderHeuristics(data);
    renderReports(data);
    renderRecentActions(data);
    renderIntegrity(data);
  }

  function connect(newToken) {
    const trimmed = String(newToken || "").trim();
    if (!trimmed) {
      showError("Saisissez un jeton opérateur.");
      return;
    }
    token = trimmed;
    safeSessionSet(token);
    updateAuthUi();
    hideError();
    startPolling();
    refresh();
  }

  function bindEvents() {
    byId("token-form").addEventListener("submit", (event) => {
      event.preventDefault();
      connect(byId("token-input").value);
    });
    byId("logout-btn").addEventListener("click", () => {
      clearToken(false);
      hideError();
    });
    byId("refresh-btn").addEventListener("click", () => {
      refresh();
    });
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && token) {
        refresh();
      }
    });
  }

  function boot() {
    bindEvents();
    token = safeSessionGet();
    updateAuthUi();
    if (token) {
      startPolling();
      refresh();
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
