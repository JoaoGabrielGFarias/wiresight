(() => {
  const MAX_UI_PACKETS = 600;

  const COLOR_CLASS_MAP = {
    "#38bdf8": "dot-sky",
    "#ef4444": "dot-red",
    "#dc2626": "dot-crimson",
    "#9333ea": "dot-purple",
    "#22c55e": "dot-green",
    "#16a34a": "dot-green",
    "#f97316": "dot-orange",
    "#ea580c": "dot-orange",
    "#0ea5e9": "dot-cyan",
    "#06b6d4": "dot-cyan",
    "#2563eb": "dot-blue",
    "#3b82f6": "dot-blue",
    "#0284c7": "dot-blue",
    "#1d4ed8": "dot-blue",
    "#0080ff": "dot-blue",
    "#6366f1": "dot-indigo",
    "#5865f2": "dot-indigo",
    "#a855f7": "dot-violet",
    "#8b5cf6": "dot-violet",
    "#ec4899": "dot-pink",
    "#e11d48": "dot-rose",
    "#f43f5e": "dot-rose",
    "#10b981": "dot-emerald",
    "#14b8a6": "dot-teal",
    "#d97706": "dot-amber",
    "#f59e0b": "dot-amber",
    "#eab308": "dot-yellow",
    "#a1a1aa": "dot-zinc",
    "#94a3b8": "dot-slate",
    "#64748b": "dot-slate",
  };

  const state = {
    packets: [],
    summary: {
      total_packets: 0,
      total_bytes: 0,
      rate_in_bps: 0,
      rate_out_bps: 0,
      apps_count: 0,
      sites_count: 0,
      apps: [],
      sites: [],
      flows: [],
      timeline: [],
    },
    status: {
      running: false,
      demo_active: false,
      interface: "any",
      display_filter: "",
      last_error: "",
      source_mode: "idle",
      capabilities: null,
      runtime: null,
    },
    filters: {
      search: "",
      app: "",
      site: "",
      proto: "",
    },
    selectedPacketId: null,
    activeTab: "overview",
  };

  const els = {
    statusPill: document.getElementById("status-pill"),
    runtimeBadge: document.getElementById("runtime-badge"),
    capTshark: document.getElementById("cap-tshark"),
    attributionBadge: document.getElementById("attribution-badge"),
    ifaceSelect: document.getElementById("iface-select"),
    displayFilter: document.getElementById("display-filter"),
    btnStart: document.getElementById("btn-start"),
    btnStop: document.getElementById("btn-stop"),
    btnDemo: document.getElementById("btn-demo"),
    btnPcap: document.getElementById("btn-pcap"),
    pcapInput: document.getElementById("pcap-input"),
    btnClear: document.getElementById("btn-clear"),
    errorBanner: document.getElementById("error-banner"),
    kpiPackets: document.getElementById("kpi-packets"),
    kpiBuffered: document.getElementById("kpi-buffered"),
    kpiBytes: document.getElementById("kpi-bytes"),
    kpiRate: document.getElementById("kpi-rate"),
    kpiApps: document.getElementById("kpi-apps"),
    kpiSites: document.getElementById("kpi-sites"),
    chart: document.getElementById("traffic-chart"),
    activeFilters: document.getElementById("active-filters"),
    appsCountBadge: document.getElementById("apps-count-badge"),
    sitesCountBadge: document.getElementById("sites-count-badge"),
    appsList: document.getElementById("apps-list"),
    sitesList: document.getElementById("sites-list"),
    packetSearch: document.getElementById("packet-search"),
    autoScroll: document.getElementById("auto-scroll"),
    packetsScroll: document.getElementById("packets-scroll"),
    packetsTbody: document.getElementById("packets-tbody"),
    flowsTbody: document.getElementById("flows-tbody"),
    inspector: document.getElementById("inspector-drawer"),
    inspTitle: document.getElementById("insp-title"),
    inspSubtitle: document.getElementById("insp-subtitle"),
    inspBody: document.getElementById("insp-body"),
    inspClose: document.getElementById("insp-close"),
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function normAppName(name) {
    const clean = name !== undefined && name !== null ? String(name).trim() : "";
    return clean || "Desconhecido";
  }

  function dotClassForColor(color) {
    return COLOR_CLASS_MAP[String(color || "").toLowerCase()] || "dot-slate";
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function protoRowClass(proto) {
    const p = String(proto || "").toUpperCase();
    if (p.includes("TLS") || p.includes("SSL")) return "proto-tls";
    if (p.includes("QUIC")) return "proto-quic";
    if (p.includes("DNS") || p.includes("MDNS")) return "proto-dns";
    if (p.includes("HTTP")) return "proto-http";
    if (p.includes("UDP")) return "proto-udp";
    if (p.includes("TCP")) return "proto-tcp";
    return "";
  }

  function createDirBadge(dir) {
    if (dir === "in") {
      const span = el("span", "dir-in", "↓ IN");
      span.title = "Entrada (Download)";
      return span;
    }
    if (dir === "out") {
      const span = el("span", "dir-out", "↑ OUT");
      span.title = "Saída (Upload)";
      return span;
    }
    if (dir === "local") {
      const span = el("span", "dir-local", "↔ LOC");
      span.title = "Rede Local";
      return span;
    }
    return el("span", "dir-local", "•");
  }

  function createConfidenceBadge(confidence) {
    const c = String(confidence || "desconhecida").toLowerCase();
    if (c === "exato") {
      const badge = el("span", "conf-badge conf-exato", "exato");
      badge.title = "Atribuição exata por protocolo + IP local + porta";
      return badge;
    }
    if (c === "porta") {
      const badge = el("span", "conf-badge conf-uncertain", "porta ?");
      badge.title = "Atribuição incerta: fallback apenas pela porta local";
      return badge;
    }
    if (c === "historico") {
      const badge = el("span", "conf-badge conf-uncertain", "histórico ?");
      badge.title = "Atribuição incerta: cache recente de socket encerrado (10s)";
      return badge;
    }
    const badge = el("span", "conf-badge conf-desconhecida", "?");
    badge.title = "Processo local não identificado";
    return badge;
  }

  function createSniInfoBadge() {
    const info = el("span", "sni-info", "SNI ≠ DNS observado");
    info.title =
      "Informativo: o SNI difere dos nomes DNS observados para este IP. Isso é comum e legítimo em CDNs e IPs compartilhados (Cloudflare, Google, Akamai).";
    return info;
  }

  function formatSniCheckLabel(sniCheck) {
    if (sniCheck === "confere") return "Confere com o DNS observado";
    if (sniCheck === "divergente") {
      return "SNI ≠ DNS observado (informativo — comum em CDNs e IPs compartilhados)";
    }
    if (sniCheck === "sem_dns") {
      return "Sem DNS observado (cache do sistema, DoH ou conexão prévia)";
    }
    return "";
  }

  function createAppCellContent(appName, appPid, appConfidence) {
    const wrap = el("span", "app-cell");
    wrap.appendChild(el("span", "", appName || "Desconhecido"));
    if (appPid) {
      wrap.appendChild(el("span", "host-dim", `(${appPid})`));
    }
    if (appName && appName !== "Desconhecido") {
      wrap.appendChild(createConfidenceBadge(appConfidence));
    }
    return wrap;
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${tabName}`);
    });
  }

  function renderStatus() {
    const st = state.status;
    els.btnStart.disabled = Boolean(st.running);
    els.btnStop.disabled = !st.running;

    els.statusPill.className = "status-pill";
    if (st.running && st.source_mode === "demo") {
      els.statusPill.classList.add("status-demo");
      els.statusPill.textContent = "Demo Ativo (Fictício)";
    } else if (st.running) {
      els.statusPill.classList.add("status-live");
      els.statusPill.textContent = `Capturando (${st.interface || "any"})`;
    } else if (st.source_mode === "pcap") {
      els.statusPill.classList.add("status-pcap");
      els.statusPill.textContent = "PCAP Analisado";
    } else {
      els.statusPill.classList.add("status-idle");
      els.statusPill.textContent = "Parado";
    }

    if (st.last_error) {
      els.errorBanner.textContent = st.last_error;
      els.errorBanner.classList.remove("hidden");
    } else {
      els.errorBanner.classList.add("hidden");
    }

    const caps = st.capabilities;
    const rt = st.runtime || caps?.runtime;
    if (rt && els.runtimeBadge) {
      const uidLabel = rt.uid !== undefined && rt.uid !== null && rt.uid >= 0 ? `UID ${rt.uid}` : "UID ?";
      els.runtimeBadge.textContent = `${rt.in_container ? "Container" : "Nativo"} · ${uidLabel}`;
      els.runtimeBadge.className = rt.in_container ? "cap-badge cap-container" : "cap-badge cap-native";
      els.runtimeBadge.title = rt.in_container
        ? `Executando dentro de container com ${uidLabel}`
        : `Executando nativamente no host com ${uidLabel}`;
    }

    if (els.attributionBadge) {
      if (rt) {
        const uidFallback =
          rt.uid !== undefined && rt.uid !== null && rt.uid >= 0
            ? `Atribuição: processos do UID ${rt.uid}`
            : "Atribuição: /proc";
        els.attributionBadge.textContent = rt.attribution_label || rt.attribution_warning || uidFallback;
        els.attributionBadge.title = rt.attribution_tooltip || "";
        if (rt.attribution_severity === "ok") {
          els.attributionBadge.className = "cap-badge cap-ok";
        } else if (rt.attribution_severity === "warn") {
          els.attributionBadge.className = "cap-badge cap-warn";
        } else {
          els.attributionBadge.className = "cap-badge cap-neutral";
        }
      } else if (caps?.proc) {
        els.attributionBadge.textContent = "Atribuição: /proc";
        els.attributionBadge.className = "cap-badge cap-neutral";
      }
    }

    if (caps) {
      if (caps.tshark?.available) {
        els.capTshark.textContent = "TShark: OK";
        els.capTshark.className = "cap-badge cap-ok";
        els.capTshark.title = caps.tshark.version || "TShark disponível";
      } else {
        els.capTshark.textContent = "TShark: Ausente (Use Demo/Docker)";
        els.capTshark.className = "cap-badge cap-warn";
        els.capTshark.title = caps.tshark?.error || "tshark não encontrado";
      }
    }
  }

  function renderKpisAndChart() {
    const sum = state.summary;
    els.kpiPackets.textContent = Number(sum.total_packets || 0).toLocaleString("pt-BR");
    els.kpiBuffered.textContent = `${state.packets.length} exibidos`;
    els.kpiBytes.textContent = formatBytes(sum.total_bytes || 0);
    els.kpiRate.textContent = `↓ ${formatBytes(sum.rate_in_bps || 0)}/s · ↑ ${formatBytes(sum.rate_out_bps || 0)}/s`;
    els.kpiApps.textContent = String(sum.apps_count || 0);
    els.kpiSites.textContent = String(sum.sites_count || 0);
    drawChart(sum.timeline || []);
  }

  function drawChart(timeline) {
    const canvas = els.chart;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    ctx.strokeStyle = "rgba(148, 163, 184, 0.14)";
    ctx.lineWidth = 1;
    for (let y = 20; y < h; y += 30) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    if (!timeline.length) return;
    const pts = timeline.slice(-60);
    const maxVal = Math.max(
      1024,
      ...pts.map((p) => Math.max(p.bytes_in || 0, p.bytes_out || 0))
    );

    const plotSeries = (key, stroke, fill) => {
      const step = pts.length > 1 ? w / (pts.length - 1) : w;
      ctx.beginPath();
      pts.forEach((p, idx) => {
        const x = idx * step;
        const y = h - 6 - ((p[key] || 0) / maxVal) * (h - 14);
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = stroke;
      ctx.lineWidth = 2;
      ctx.stroke();

      ctx.lineTo((pts.length - 1) * step, h);
      ctx.lineTo(0, h);
      ctx.closePath();
      ctx.fillStyle = fill;
      ctx.fill();
    };

    plotSeries("bytes_in", "#38bdf8", "rgba(56, 189, 248, 0.18)");
    plotSeries("bytes_out", "#a855f7", "rgba(168, 85, 247, 0.15)");
  }

  function filteredSites() {
    const allSites = state.summary.sites || [];
    const aLow = state.filters.app.trim().toLowerCase();
    if (!aLow) return allSites;

    const result = [];
    allSites.forEach((s) => {
      const byApp = s.by_app || null;
      if (byApp) {
        let matched = null;
        for (const [appKey, stats] of Object.entries(byApp)) {
          if (normAppName(appKey).toLowerCase() === aLow) {
            matched = stats;
            break;
          }
        }
        if (matched) {
          result.push({
            ...s,
            packets: matched.packets,
            bytes_in: matched.bytes_in,
            bytes_out: matched.bytes_out,
            total_bytes: matched.total_bytes,
          });
        }
        return;
      }
      const fallbackTop = (s.top_apps || []).find(
        (ap) => normAppName(ap.name).toLowerCase() === aLow
      );
      if (fallbackTop) {
        result.push({ ...s, total_bytes: fallbackTop.bytes });
      }
    });
    result.sort((a, b) => (b.total_bytes || 0) - (a.total_bytes || 0));
    return result;
  }

  function renderAppsAndSites() {
    const apps = state.summary.apps || [];
    const allSites = state.summary.sites || [];
    const sites = filteredSites();
    const activeAppLow = state.filters.app.trim().toLowerCase();
    const activeSiteLow = state.filters.site.trim().toLowerCase();

    els.appsCountBadge.textContent = `${apps.length} apps`;
    els.sitesCountBadge.textContent = activeAppLow
      ? `${sites.length} / ${allSites.length} sites`
      : `${allSites.length} sites`;

    if (!apps.length) {
      const empty = el("div", "empty-state", "Nenhum tráfego capturado ainda. Clique em Iniciar ou Modo Demo.");
      els.appsList.replaceChildren(empty);
    } else {
      const maxBytes = Math.max(1, ...apps.map((a) => a.total_bytes || 0));
      const nodes = apps.map((a) => {
        const appName = normAppName(a.name);
        const isSelected = Boolean(activeAppLow && appName.toLowerCase() === activeAppLow);
        const row = el("div", isSelected ? "entity-row selected" : "entity-row");
        row.dataset.filterApp = appName;
        if (isSelected) row.setAttribute("aria-pressed", "true");

        const top = el("div", "entity-top");
        const nameWrap = el("div", "entity-name");
        nameWrap.appendChild(el("span", "dot dot-sky"));
        nameWrap.appendChild(el("span", "", appName));
        if (a.pid) {
          nameWrap.appendChild(el("span", "mini-tag mono", `PID ${a.pid}`));
        }
        if (appName !== "Desconhecido" && a.confidence) {
          nameWrap.appendChild(createConfidenceBadge(a.confidence));
        }

        top.appendChild(nameWrap);
        top.appendChild(el("div", "entity-bytes", formatBytes(a.total_bytes)));

        const meta = el("div", "entity-meta");
        meta.appendChild(el("span", "", `${a.packets} pct`));
        meta.appendChild(el("span", "", `↓ ${formatBytes(a.bytes_in)}`));
        meta.appendChild(el("span", "", `↑ ${formatBytes(a.bytes_out)}`));
        (a.top_sites || []).forEach((s) => {
          meta.appendChild(el("span", "mini-tag", s.name));
        });

        const pct = Math.max(3, Math.round(((a.total_bytes || 0) / maxBytes) * 100));
        const prog = el("progress", "bar-progress");
        prog.max = 100;
        prog.value = pct;

        row.appendChild(top);
        row.appendChild(meta);
        row.appendChild(prog);
        return row;
      });
      els.appsList.replaceChildren(...nodes);
    }

    if (!sites.length) {
      const msg = activeAppLow
        ? `Nenhum site registrado para o app "${state.filters.app}".`
        : "Os sites e serviços acessados aparecerão aqui com identificação por SNI, DNS e HTTP.";
      const empty = el("div", "empty-state", msg);
      els.sitesList.replaceChildren(empty);
    } else {
      const maxSiteBytes = Math.max(1, ...sites.map((s) => s.total_bytes || 0));
      const nodes = sites.map((s) => {
        const isSiteSel = Boolean(activeSiteLow && String(s.name || "").toLowerCase() === activeSiteLow);
        const row = el("div", isSiteSel ? "entity-row selected" : "entity-row");
        row.dataset.filterSite = s.name || "";

        const top = el("div", "entity-top");
        const nameWrap = el("div", "entity-name");
        nameWrap.appendChild(el("span", `dot ${dotClassForColor(s.color)}`));
        nameWrap.appendChild(el("span", "", s.name));
        nameWrap.appendChild(el("span", "mini-tag", s.category));
        (s.sources || []).slice(0, 3).forEach((src) => {
          nameWrap.appendChild(el("span", "src-badge", src));
        });
        if (s.sni_check === "divergente") {
          nameWrap.appendChild(createSniInfoBadge());
        }

        top.appendChild(nameWrap);
        top.appendChild(el("div", "entity-bytes", formatBytes(s.total_bytes)));

        const meta = el("div", "entity-meta");
        meta.appendChild(el("span", "", `${s.packets} pct`));
        meta.appendChild(el("span", "", `↓ ${formatBytes(s.bytes_in)}`));
        meta.appendChild(el("span", "", `↑ ${formatBytes(s.bytes_out)}`));
        (s.hostnames || []).slice(0, 2).forEach((h) => {
          meta.appendChild(el("span", "mini-tag mono", h));
        });
        (s.top_apps || []).slice(0, 2).forEach((ap) => {
          meta.appendChild(el("span", "mini-tag", ap.name));
        });

        const pct = Math.max(3, Math.round(((s.total_bytes || 0) / maxSiteBytes) * 100));
        const prog = el("progress", "bar-progress");
        prog.max = 100;
        prog.value = pct;

        row.appendChild(top);
        row.appendChild(meta);
        row.appendChild(prog);
        return row;
      });
      els.sitesList.replaceChildren(...nodes);
    }
  }

  function filteredPackets() {
    const { search, app, site, proto } = state.filters;
    const sLow = search.trim().toLowerCase();
    const aLow = app.trim().toLowerCase();
    const siteLow = site.trim().toLowerCase();
    const pLow = proto.trim().toLowerCase();

    if (!sLow && !aLow && !siteLow && !pLow) return state.packets;

    return state.packets.filter((p) => {
      if (aLow && normAppName(p.app_name).toLowerCase() !== aLow) return false;
      if (
        siteLow &&
        !String(p.site_name || "").toLowerCase().includes(siteLow) &&
        !String(p.site_hostname || "").toLowerCase().includes(siteLow)
      ) {
        return false;
      }
      if (pLow && !String(p.protocol || "").toLowerCase().includes(pLow)) return false;
      if (sLow) {
        const hay = [
          p.app_name,
          p.site_name,
          p.site_hostname,
          p.src_ip,
          p.dst_ip,
          p.protocol,
          p.info,
          p.tls_sni,
          p.http_host,
          p.dns_query,
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(sLow)) return false;
      }
      return true;
    });
  }

  function renderActiveFilterTags() {
    const tags = [];
    if (state.filters.app) tags.push({ key: "app", label: `App: ${state.filters.app}` });
    if (state.filters.site) tags.push({ key: "site", label: `Site: ${state.filters.site}` });
    if (state.filters.proto) tags.push({ key: "proto", label: `Proto: ${state.filters.proto}` });
    if (state.filters.search) tags.push({ key: "search", label: `Busca: ${state.filters.search}` });

    const nodes = tags.map((t) => {
      const btn = el("button", "filter-tag", `${t.label} ✕`);
      btn.type = "button";
      btn.dataset.clearFilter = t.key;
      return btn;
    });
    els.activeFilters.replaceChildren(...nodes);
  }

  function renderPackets() {
    const list = filteredPackets();
    if (!list.length) {
      const tr = el("tr");
      const td = el("td", "empty-state", "Nenhum pacote corresponde aos filtros atuais.");
      td.colSpan = 10;
      tr.appendChild(td);
      els.packetsTbody.replaceChildren(tr);
      return;
    }

    const rows = list.map((p) => {
      const tr = el("tr");
      const rowCls = [protoRowClass(p.protocol), p.id === state.selectedPacketId ? "selected" : ""]
        .filter(Boolean)
        .join(" ");
      if (rowCls) tr.className = rowCls;
      tr.dataset.packetId = String(p.id);

      const srcEndpoint = p.src_port ? `${p.src_ip}:${p.src_port}` : p.src_ip;
      const dstEndpoint = p.dst_port ? `${p.dst_ip}:${p.dst_port}` : p.dst_ip;

      tr.appendChild(el("td", "mono", p.frame_number || p.id));
      tr.appendChild(el("td", "mono", p.time_str));

      const tdDir = el("td");
      tdDir.appendChild(createDirBadge(p.direction));
      tr.appendChild(tdDir);

      const tdApp = el("td");
      tdApp.appendChild(createAppCellContent(p.app_name, p.app_pid, p.app_confidence));
      tr.appendChild(tdApp);

      const tdSite = el("td");
      const siteCell = el("span", "site-cell");
      siteCell.appendChild(el("span", `dot ${dotClassForColor(p.site_color)}`));
      siteCell.appendChild(el("strong", "", p.site_name));
      if (p.site_hostname && p.site_hostname !== p.site_name) {
        siteCell.appendChild(el("span", "host-dim mono", p.site_hostname));
      }
      if (p.site_source) {
        siteCell.appendChild(el("span", "src-badge", p.site_source));
      }
      if (p.sni_check === "divergente") {
        siteCell.appendChild(createSniInfoBadge());
      }
      tdSite.appendChild(siteCell);
      tr.appendChild(tdSite);

      tr.appendChild(el("td", "mono", srcEndpoint));
      tr.appendChild(el("td", "mono", dstEndpoint));

      const tdProto = el("td");
      tdProto.appendChild(el("span", "proto-pill", p.protocol));
      tr.appendChild(tdProto);

      tr.appendChild(el("td", "mono", p.length));

      const tdInfo = el("td", "", p.info);
      tdInfo.title = String(p.info || "");
      tr.appendChild(tdInfo);

      return tr;
    });

    els.packetsTbody.replaceChildren(...rows);
    if (els.autoScroll.checked && state.activeTab === "packets") {
      els.packetsScroll.scrollTop = els.packetsScroll.scrollHeight;
    }
  }

  function filteredFlows() {
    const allFlows = state.summary.flows || [];
    const { search, app, site, proto } = state.filters;
    const sLow = search.trim().toLowerCase();
    const aLow = app.trim().toLowerCase();
    const siteLow = site.trim().toLowerCase();
    const pLow = proto.trim().toLowerCase();

    if (!sLow && !aLow && !siteLow && !pLow) return allFlows;

    return allFlows.filter((f) => {
      if (aLow && normAppName(f.app_name).toLowerCase() !== aLow) return false;
      if (
        siteLow &&
        !String(f.site_name || "").toLowerCase().includes(siteLow) &&
        !String(f.site_hostname || "").toLowerCase().includes(siteLow)
      ) {
        return false;
      }
      if (pLow && !String(f.protocol || "").toLowerCase().includes(pLow)) return false;
      if (sLow) {
        const hay = [
          normAppName(f.app_name),
          f.site_name,
          f.site_hostname,
          f.local_ip,
          f.remote_ip,
          f.protocol,
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(sLow)) return false;
      }
      return true;
    });
  }

  function renderFlows() {
    const flows = filteredFlows();
    if (!flows.length) {
      const tr = el("tr");
      const msg = (state.summary.flows || []).length
        ? "Nenhuma conexão corresponde aos filtros atuais."
        : "Nenhuma conexão registrada ainda.";
      const td = el("td", "empty-state", msg);
      td.colSpan = 9;
      tr.appendChild(td);
      els.flowsTbody.replaceChildren(tr);
      return;
    }

    const rows = flows.map((f) => {
      const tr = el("tr");
      tr.dataset.flowSite = f.site_name || "";
      tr.dataset.flowApp = f.app_name || "";

      const tdApp = el("td");
      tdApp.appendChild(createAppCellContent(f.app_name, f.app_pid, f.app_confidence));
      tr.appendChild(tdApp);

      const tdSite = el("td");
      const siteCell = el("span", "site-cell");
      siteCell.appendChild(el("span", `dot ${dotClassForColor(f.site_color)}`));
      siteCell.appendChild(el("strong", "", f.site_name));
      if (f.sni_check === "divergente") {
        siteCell.appendChild(createSniInfoBadge());
      }
      tdSite.appendChild(siteCell);
      tr.appendChild(tdSite);

      tr.appendChild(el("td", "mono", f.site_hostname || "-"));

      const tdSrc = el("td");
      tdSrc.appendChild(el("span", "src-badge", f.site_source || "-"));
      tr.appendChild(tdSrc);

      const localEp = f.local_port ? `${f.local_ip}:${f.local_port}` : f.local_ip;
      const remoteEp = f.remote_port ? `${f.remote_ip}:${f.remote_port}` : f.remote_ip;
      tr.appendChild(el("td", "mono", `${localEp} ↔ ${remoteEp}`));

      const tdProto = el("td");
      tdProto.appendChild(el("span", "proto-pill", f.protocol));
      tr.appendChild(tdProto);

      tr.appendChild(el("td", "mono", f.packets));
      tr.appendChild(el("td", "mono", formatBytes(f.bytes_in)));
      tr.appendChild(el("td", "mono", formatBytes(f.bytes_out)));
      return tr;
    });

    els.flowsTbody.replaceChildren(...rows);
  }

  function createInspectorCard(title, pairs) {
    const card = el("div", "insp-card");
    card.appendChild(el("h3", "", title));
    const kv = el("div", "insp-kv");
    pairs.forEach(([label, val]) => {
      if (val === "" || val === null || val === undefined) return;
      kv.appendChild(el("span", "", label));
      kv.appendChild(el("span", "mono", val));
    });
    card.appendChild(kv);
    return card;
  }

  function openInspector(pkt) {
    if (!pkt) return;
    state.selectedPacketId = pkt.id;
    els.inspTitle.textContent = `Pacote #${pkt.frame_number || pkt.id} (${pkt.protocol})`;
    els.inspSubtitle.textContent = `${pkt.time_str} · ${pkt.length} bytes · Direção: ${pkt.direction}`;

    const appCard = createInspectorCard("App Local (Origem no Sistema)", [
      ["Aplicativo", pkt.app_name],
      ["PID", pkt.app_pid],
      ["Binário", pkt.app_binary],
      ["Confiança", pkt.app_confidence],
    ]);

    const siteCard = createInspectorCard("Site / Serviço Remoto", [
      ["Serviço", pkt.site_name],
      ["Categoria", pkt.site_category],
      ["Domínio / Host", pkt.site_hostname],
      ["Identificado por", pkt.site_source],
      ["Verificação SNI", formatSniCheckLabel(pkt.sni_check)],
      ["TLS SNI", pkt.tls_sni],
      ["HTTP Host", pkt.http_host],
      ["HTTP Request", pkt.http_method ? `${pkt.http_method} ${pkt.http_uri}` : ""],
      ["User-Agent", pkt.http_user_agent],
      ["DNS Query", pkt.dns_query],
      ["DNS Respostas", (pkt.dns_answers || []).join(", ")],
    ]);

    const netCard = createInspectorCard("Rede & Transporte (Wireshark)", [
      ["Origem", pkt.src_port ? `${pkt.src_ip}:${pkt.src_port}` : pkt.src_ip],
      ["Destino", pkt.dst_port ? `${pkt.dst_ip}:${pkt.dst_port}` : pkt.dst_ip],
      ["MAC Origem", pkt.eth_src],
      ["MAC Destino", pkt.eth_dst],
      ["Camadas", pkt.protocols_stack],
      ["Fluxo", pkt.flow_key],
      ["Info", pkt.info],
    ]);

    els.inspBody.replaceChildren(appCard, siteCard, netCard);
    els.inspector.classList.remove("hidden");
    renderPackets();
  }

  function renderAll() {
    renderStatus();
    renderKpisAndChart();
    renderActiveFilterTags();
    renderAppsAndSites();
    renderPackets();
    renderFlows();
  }

  async function loadInterfaces() {
    try {
      const res = await fetch("/api/interfaces");
      const data = await res.json();
      const list = data.interfaces || [{ name: "any", label: "any" }];
      const opts = list.map((i) => {
        const opt = el("option", "", i.label || i.name);
        opt.value = i.name || "any";
        return opt;
      });
      els.ifaceSelect.replaceChildren(...opts);
    } catch {
      const fallback = el("option", "", "any");
      fallback.value = "any";
      els.ifaceSelect.replaceChildren(fallback);
    }
  }

  async function postJson(url, payload) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    });
    return res.json();
  }

  async function uploadPcapFile(file) {
    if (!file) return;
    const filter = encodeURIComponent(els.displayFilter.value.trim());
    const name = encodeURIComponent(file.name || "capture.pcapng");
    const res = await fetch(`/api/pcap?filename=${name}&display_filter=${filter}`, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: file,
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      state.status.last_error = data.error || "Falha ao analisar arquivo PCAP";
      renderStatus();
      return;
    }
    if (data.snapshot) {
      state.status = { ...state.status, ...data.snapshot.status };
      state.summary = data.snapshot.summary;
      state.packets = data.snapshot.packets || [];
      renderAll();
    }
  }

  function connectSse() {
    const es = new EventSource("/api/stream");
    es.addEventListener("init", (ev) => {
      const snap = JSON.parse(ev.data);
      state.status = snap.status || state.status;
      state.summary = snap.summary || state.summary;
      state.packets = snap.packets || [];
      renderAll();
    });
    es.addEventListener("packets", (ev) => {
      const batch = JSON.parse(ev.data);
      if (Array.isArray(batch) && batch.length) {
        state.packets.push(...batch);
        if (state.packets.length > MAX_UI_PACKETS) {
          state.packets = state.packets.slice(-MAX_UI_PACKETS);
        }
        renderPackets();
        els.kpiBuffered.textContent = `${state.packets.length} exibidos`;
      }
    });
    es.addEventListener("summary", (ev) => {
      state.summary = JSON.parse(ev.data);
      renderKpisAndChart();
      renderAppsAndSites();
      if (state.activeTab === "flows") renderFlows();
    });
    es.addEventListener("status", (ev) => {
      const next = JSON.parse(ev.data);
      state.status = { ...state.status, ...next };
      renderStatus();
    });
  }

  // Event bindings
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchTab(btn.dataset.tab);
      if (btn.dataset.tab === "flows") renderFlows();
      if (btn.dataset.tab === "packets") renderPackets();
    });
  });

  els.btnStart.addEventListener("click", async () => {
    const data = await postJson("/api/capture/start", {
      interface: els.ifaceSelect.value || "any",
      display_filter: els.displayFilter.value.trim(),
      demo: false,
    });
    if (data.status) state.status = { ...state.status, ...data.status };
    if (!data.ok && data.error) state.status.last_error = data.error;
    renderStatus();
  });

  els.btnStop.addEventListener("click", async () => {
    const data = await postJson("/api/capture/stop", {});
    if (data.status) state.status = { ...state.status, ...data.status };
    renderStatus();
  });

  els.btnDemo.addEventListener("click", async () => {
    const data = await postJson("/api/capture/start", { demo: true });
    if (data.status) state.status = { ...state.status, ...data.status };
    renderStatus();
  });

  els.btnClear.addEventListener("click", async () => {
    await postJson("/api/clear", {});
    state.packets = [];
    state.selectedPacketId = null;
    els.inspector.classList.add("hidden");
    renderAll();
  });

  els.btnPcap.addEventListener("click", () => els.pcapInput.click());
  els.pcapInput.addEventListener("change", (ev) => {
    const file = ev.target.files && ev.target.files[0];
    uploadPcapFile(file);
    ev.target.value = "";
  });

  // Drag & Drop PCAP anywhere
  document.body.addEventListener("dragover", (ev) => ev.preventDefault());
  document.body.addEventListener("drop", (ev) => {
    ev.preventDefault();
    const file = ev.dataTransfer?.files?.[0];
    if (file && /\.(pcap|pcapng|cap)$/i.test(file.name)) {
      uploadPcapFile(file);
    }
  });

  els.packetSearch.addEventListener("input", (ev) => {
    state.filters.search = ev.target.value;
    renderActiveFilterTags();
    renderPackets();
    renderFlows();
  });

  document.querySelectorAll(".chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      document.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
      chip.classList.add("active");
      state.filters.proto = chip.dataset.quick || "";
      renderActiveFilterTags();
      renderPackets();
      renderFlows();
    });
  });

  els.activeFilters.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-clear-filter]");
    if (!btn) return;
    const key = btn.dataset.clearFilter;
    state.filters[key] = "";
    if (key === "search") els.packetSearch.value = "";
    if (key === "proto") {
      document.querySelectorAll(".chip").forEach((c) => {
        c.classList.toggle("active", (c.dataset.quick || "") === "");
      });
    }
    renderActiveFilterTags();
    renderAppsAndSites();
    renderPackets();
    renderFlows();
  });

  els.appsList.addEventListener("click", (ev) => {
    const row = ev.target.closest("[data-filter-app]");
    if (!row) return;
    const clicked = normAppName(row.dataset.filterApp);
    state.filters.app = state.filters.app.toLowerCase() === clicked.toLowerCase() ? "" : clicked;
    state.filters.site = "";
    renderActiveFilterTags();
    renderAppsAndSites();
    renderPackets();
    renderFlows();
  });

  els.sitesList.addEventListener("click", (ev) => {
    const row = ev.target.closest("[data-filter-site]");
    if (!row) return;
    const clicked = row.dataset.filterSite || "";
    state.filters.site = state.filters.site.toLowerCase() === clicked.toLowerCase() ? "" : clicked;
    renderActiveFilterTags();
    renderAppsAndSites();
    renderPackets();
    renderFlows();
  });

  els.packetsTbody.addEventListener("click", (ev) => {
    const row = ev.target.closest("tr[data-packet-id]");
    if (!row) return;
    const id = Number(row.dataset.packetId);
    const pkt = state.packets.find((p) => p.id === id);
    openInspector(pkt);
  });

  els.flowsTbody.addEventListener("click", (ev) => {
    const row = ev.target.closest("tr[data-flow-site]");
    if (!row) return;
    state.filters.site = row.dataset.flowSite || "";
    state.filters.app = normAppName(row.dataset.flowApp);
    renderActiveFilterTags();
    renderAppsAndSites();
    switchTab("packets");
    renderPackets();
    renderFlows();
  });

  els.inspClose.addEventListener("click", () => {
    state.selectedPacketId = null;
    els.inspector.classList.add("hidden");
    renderPackets();
  });

  loadInterfaces();
  connectSse();
})();
