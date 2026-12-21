"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  let lang = "tr";
  try { lang = localStorage.getItem("gecit-lang") || (navigator.language || "tr").slice(0, 2); } catch (e) {}
  if (!I18N[lang]) lang = "en";
  const t = (k, n) => (I18N[lang][k] || I18N.tr[k] || k).replace("{n}", n || "");

  let mode = null, view = null, last = null, busy = false, lost = 0, timer = null;

  async function api(path, body) {
    const opt = { headers: { "X-Gecit": "1" }, credentials: "same-origin" };
    if (body !== undefined) {
      opt.method = "POST";
      opt.headers["Content-Type"] = "application/json";
      opt.body = JSON.stringify(body);
    }
    const r = await fetch("/api/" + path, opt);
    if (r.status === 401) { location.reload(); throw new Error("unauthorized"); }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || r.statusText);
    return j;
  }

  function toast(msg) {
    const el = $("toast");
    el.textContent = msg; el.hidden = false;
    clearTimeout(toast.t); toast.t = setTimeout(() => { el.hidden = true; }, 3200);
  }
  function fail(e) { toast(t("err_generic") + e.message); }

  function confirmBox(text, yes) {
    return new Promise((res) => {
      const d = $("confirm");
      $("confirm-text").textContent = text;
      $("confirm-yes").textContent = yes;
      d.returnValue = "";
      d.onclose = () => res(d.returnValue === "yes");
      d.showModal();
    });
  }

  function bytes(n) {
    if (!n) return "0 B";
    const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(n < 10 ? 2 : 1) : n) + " " + u[i];
  }
  function dur(s) {
    s = Math.max(0, Math.floor(s));
    const h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60), x = s % 60;
    const d = Math.floor(h / 24);
    if (d) return d + (lang === "tr" ? " g " : "d ") + (h % 24) + (lang === "tr" ? " sa" : "h");
    return (h ? h + ":" : "") + String(m).padStart(h ? 2 : 1, "0") + ":" + String(x).padStart(2, "0");
  }
  function ago(iso) {
    const s = (Date.now() - Date.parse(iso)) / 1000;
    if (!isFinite(s) || s > 1e8) return "—";
    return dur(s);
  }
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  function applyI18n() {
    document.documentElement.lang = lang;
    $("lang").textContent = lang === "tr" ? "EN" : "TR";
    document.querySelectorAll("[data-i18n]").forEach((e) => { e.textContent = t(e.dataset.i18n); });
    document.querySelectorAll("[data-i18n-ph]").forEach((e) => { e.placeholder = t(e.dataset.i18nPh); });
    buildTabs();
    if (last) render(last);
  }

  const TABS = {
    client: [["home", "connection"], ["devices", "devices"], ["profiles", "profiles"], ["logs", "logs"]],
    server: [["overview", "overview"], ["mesh", "mesh"], ["logs", "logs"]]
  };
  function buildTabs() {
    const nav = $("tabs"); nav.textContent = "";
    TABS[mode].forEach(([v, k]) => {
      const b = el("button", "", t(k));
      b.type = "button"; b.setAttribute("role", "tab");
      b.setAttribute("aria-selected", String(v === view));
      b.onclick = () => show(v);
      nav.appendChild(b);
    });
  }
  function show(v) {
    view = v;
    document.querySelectorAll("#" + mode + " .view").forEach((s) => { s.hidden = s.dataset.view !== v; });
    buildTabs();
    if (v === "logs") loadLogs();
    try { location.hash = v; } catch (e) {}
  }

  async function loadLogs() {
    try {
      const j = await api("logs");
      const pre = $(mode === "client" ? "logs" : "srv-logs");
      const atBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40;
      pre.textContent = j.lines.join("\n");
      if (atBottom) pre.scrollTop = pre.scrollHeight;
    } catch (e) {}
  }

  // ---------------- istemci ----------------
  function renderClient(d) {
    const st = d.status, gate = $("gate");
    gate.dataset.state = st.state;
    const label = { connected: t("disconnect"), connecting: t("connecting"), error: t("connect"), disconnected: t("connect") }[st.state];
    $("gate-label").textContent = label;
    gate.setAttribute("aria-label", label);
    gate.disabled = !d.profiles.length;
    const line = { connected: t("st_connected"), connecting: t("st_connecting"), error: t("st_error"), disconnected: t("st_disconnected") }[st.state];
    $("state-line").textContent = d.profiles.length ? line : t("no_profiles");
    const showErr = st.error && (st.state === "error" || st.state === "connecting");
    $("err").hidden = !showErr;
    if (showErr) $("err").textContent = (st.state === "connecting" ? t("st_retry") : "") + st.error;

    const sel = $("profile-select");
    const want = st.state !== "disconnected" && st.profile ? st.profile : (sel.value || d.settings.last_profile);
    const names = d.profiles.map((p) => p.name).join("|");
    if (sel.dataset.names !== names) {
      sel.textContent = "";
      d.profiles.forEach((p) => { const o = el("option", "", p.name); o.value = p.name; sel.appendChild(o); });
      sel.dataset.names = names;
    }
    if (want && d.profiles.some((p) => p.name === want)) sel.value = want;
    sel.disabled = st.state !== "disconnected" && st.state !== "error";

    const on = st.state === "connected";
    $("s-ip").textContent = on ? st.ip : "—";
    $("s-dur").textContent = on ? dur((Date.now() - Date.parse(st.since)) / 1000) : "—";
    $("s-rx").textContent = on ? bytes(st.rx) : "—";
    $("s-tx").textContent = on ? bytes(st.tx) : "—";
    $("mode-note").textContent = on ? (st.full_tunnel ? t("note_full") : t("note_split")) + (st.mesh ? t("note_mesh") : "") : "";

    // cihazlar
    const peers = $("peers"); peers.textContent = "";
    const prof = d.profiles.find((p) => p.name === sel.value);
    if (!st.mesh) {
      $("mesh-self").textContent = prof && !prof.mesh ? t("mesh_off_profile") : t("offline_mesh");
    } else {
      $("mesh-self").textContent = st.mesh.public ? t("public_ep") + st.mesh.public : "";
      if (!st.mesh.peers.length) peers.appendChild(el("li", "empty", t("no_peers")));
      st.mesh.peers.forEach((p) => {
        const li = el("li");
        li.appendChild(el("span", "name", p.name));
        li.appendChild(el("span", "badge " + (p.direct ? "direct" : "relay"), p.direct ? t("direct") : t("relay")));
        const meta = p.ip + (p.direct ? "  ·  " + p.endpoint + "  ·  ↓ " + bytes(p.rx) + "  ↑ " + bytes(p.tx) : "");
        li.appendChild(el("span", "meta", meta));
        peers.appendChild(li);
      });
    }

    // profiller
    const list = $("profiles");
    const sig = JSON.stringify(d.profiles) + lang + st.profile + st.state;
    if (list.dataset.sig !== sig) {
      list.dataset.sig = sig; list.textContent = "";
      d.profiles.forEach((p) => {
        const li = el("li");
        li.appendChild(el("span", "name", p.name));
        const acts = el("div", "actions");
        const delb = el("button", "btn small warn", t("del")); delb.type = "button";
        delb.disabled = st.profile === p.name && st.state !== "disconnected" && st.state !== "error";
        delb.onclick = async () => {
          if (!(await confirmBox(t("del_profile_q"), t("del")))) return;
          api("profile/delete", { name: p.name }).then(refresh, fail);
        };
        acts.appendChild(delb); li.appendChild(acts);
        li.appendChild(el("span", "meta", p.server));
        const opts = el("div", "opts");
        [["full_tunnel", "full_tunnel"], ["mesh", "mesh_opt"], ["set_dns", "dns_opt"], ["block_ipv6", "ipv6_opt"]].forEach(([k, lk]) => {
          const lab = el("label", "chk"), cb = el("input");
          cb.type = "checkbox"; cb.checked = !!p[k];
          cb.onchange = () => api("profile/update", { name: p.name, [k]: cb.checked })
            .then(() => { toast(t("saved") + ". " + (st.profile === p.name && st.state === "connected" ? t("reconnect_hint") : "")); refresh(); }, fail);
          lab.appendChild(cb); lab.appendChild(el("span", "", t(lk)));
          opts.appendChild(lab);
        });
        li.appendChild(opts);
        list.appendChild(li);
      });
      if (!d.profiles.length) list.appendChild(el("li", "empty", t("no_profiles")));
    }
    $("autoconnect").checked = !!d.settings.auto_connect;
  }

  function initClient() {
    $("quit").hidden = false;
    $("quit").onclick = async () => {
      if (!(await confirmBox(t("quit_q"), t("quit")))) return;
      try { await api("quit", {}); } catch (e) {}
      clearInterval(timer);
      document.querySelector("main#client").textContent = "";
      document.querySelector("main#client").appendChild(el("p", "lede", t("closed")));
    };
    $("gate").onclick = () => {
      if (busy || !last) return;
      busy = true;
      const s = last.status.state;
      const p = (s === "connected" || s === "connecting") ? api("disconnect", {}) : api("connect", { profile: $("profile-select").value });
      p.then(refresh, fail).finally(() => { busy = false; });
    };
    $("import-form").onsubmit = (e) => {
      e.preventDefault();
      api("import", { uri: $("import-uri").value }).then((j) => {
        $("import-uri").value = ""; toast(t("imported") + j.name);
        $("profile-select").value = j.name; refresh();
      }, fail);
    };
    $("autoconnect").onchange = (e) => api("settings", { auto_connect: e.target.checked }).catch(fail);
  }

  // ---------------- sunucu ----------------
  function renderServer(d) {
    const stats = $("srv-stats"); stats.textContent = "";
    [[t("s_online"), d.sessions.length], [t("s_users"), d.users.length], [t("s_mesh"), d.mesh_enabled ? d.mesh.length : "—"], [t("s_uptime"), dur(d.uptime)]]
      .forEach(([k, v]) => { const w = el("div"); w.appendChild(el("dt", "", k)); w.appendChild(el("dd", "", String(v))); stats.appendChild(w); });

    const traffic = {};
    d.sessions.forEach((s) => { traffic[s.user] = s; });
    const tb = $("users"); tb.textContent = "";
    if (!d.users.length) {
      const tr = el("tr"), td = el("td", "empty", t("no_users")); td.colSpan = 5; tr.appendChild(td); tb.appendChild(tr);
    }
    d.users.forEach((u) => {
      const tr = el("tr", u.disabled ? "disabled" : "");
      tr.appendChild(el("td", "", u.name));
      tr.appendChild(el("td", "", u.ip));
      const st = el("td"), b = u.disabled ? ["off", t("disabled")] : u.online ? ["on", t("online")] : ["off", t("offline")];
      st.appendChild(el("span", "badge " + b[0], b[1]));
      if (u.mesh) { st.appendChild(document.createTextNode(" ")); st.appendChild(el("span", "badge direct", "Mesh")); }
      tr.appendChild(st);
      const s = traffic[u.name];
      tr.appendChild(el("td", "", s ? "↓ " + bytes(s.tx) + "  ↑ " + bytes(s.rx) : "—"));
      const act = el("td");
      const mk = (label, cls, fn) => { const x = el("button", "btn small " + cls, label); x.type = "button"; x.onclick = fn; act.appendChild(x); };
      mk(u.disabled ? t("enable") : t("disable"), "ghost", () => api("users/disable", { name: u.name, disabled: !u.disabled }).then(refresh, fail));
      mk(t("reset"), "ghost", async () => {
        if (!(await confirmBox(t("reset_q", u.name), t("reset")))) return;
        api("users/reset", { name: u.name }).then((j) => { share(u.name, j.uri); refresh(); }, fail);
      });
      mk(t("remove"), "ghost warn", async () => {
        if (!(await confirmBox(t("del_user_q", u.name), t("remove")))) return;
        api("users/delete", { name: u.name }).then(refresh, fail);
      });
      tr.appendChild(act);
      tb.appendChild(tr);
    });

    const nodes = $("nodes"); nodes.textContent = "";
    if (!d.mesh_enabled) nodes.appendChild(el("li", "empty", t("mesh_disabled")));
    else if (!d.mesh.length) nodes.appendChild(el("li", "empty", t("no_nodes")));
    d.mesh.forEach((n) => {
      const li = el("li");
      li.appendChild(el("span", "name", n.name));
      li.appendChild(el("span", "badge on", n.ip));
      li.appendChild(el("span", "meta", (n.endpoints || []).join(", ") + "  ·  " + t("last_seen") + ago(n.seen)));
      nodes.appendChild(li);
    });
  }

  function share(name, uri) {
    $("share-text").textContent = t("share_for", name);
    $("share-uri").value = uri;
    $("share").hidden = false;
    $("share-uri").select();
  }

  function initServer() {
    $("add-user").onsubmit = (e) => {
      e.preventDefault();
      const name = $("new-user").value.trim();
      api("users/add", { name }).then((j) => { $("new-user").value = ""; share(name, j.uri); refresh(); }, fail);
    };
    $("copy-uri").onclick = () => {
      const v = $("share-uri").value;
      (navigator.clipboard ? navigator.clipboard.writeText(v) : Promise.reject()).then(
        () => toast(t("copied")),
        () => { $("share-uri").select(); document.execCommand("copy"); toast(t("copied")); });
    };
    $("close-share").onclick = () => { $("share").hidden = true; $("share-uri").value = ""; };
  }

  function render(d) { mode === "client" ? renderClient(d) : renderServer(d); }

  async function refresh() {
    try {
      const d = await api(mode === "client" ? "status" : "server");
      last = d; lost = 0; render(d);
    } catch (e) {
      if (++lost === 3) toast(t("lost"));
    }
    if (view === "logs") loadLogs();
  }

  async function boot() {
    $("lang").onclick = () => {
      lang = lang === "tr" ? "en" : "tr";
      try { localStorage.setItem("gecit-lang", lang); } catch (e) {}
      applyI18n();
    };
    const info = await api("info");
    mode = info.mode;
    $(mode).hidden = false;
    const tabs = TABS[mode].map((x) => x[0]);
    const h = (location.hash || "").slice(1);
    view = tabs.includes(h) ? h : tabs[0];
    mode === "client" ? initClient() : initServer();
    applyI18n();
    show(view);
    await refresh();
    timer = setInterval(refresh, 1500);
  }
  boot().catch((e) => toast(e.message));
})();
