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
    server: [["overview", "overview"], ["access", "access"], ["mesh", "mesh"], ["logs", "logs"]]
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

  // ---------------- canlı hız grafiği ----------------
  const hist = { down: [], up: [], t: 0, rx: 0, tx: 0 };
  function rate(st) {
    const now = performance.now();
    if (st.state !== "connected") { hist.down = []; hist.up = []; hist.t = 0; return [0, 0]; }
    let d = 0, u = 0;
    if (hist.t && st.rx >= hist.rx && st.tx >= hist.tx) {
      const dt = (now - hist.t) / 1000;
      d = (st.rx - hist.rx) * 8 / dt; u = (st.tx - hist.tx) * 8 / dt;
      hist.down.push(d); hist.up.push(u);
      if (hist.down.length > 80) { hist.down.shift(); hist.up.shift(); }
    }
    hist.t = now; hist.rx = st.rx; hist.tx = st.tx;
    return [d, u];
  }
  function bits(n) {
    const u = ["bit/s", "Kbit/s", "Mbit/s", "Gbit/s"]; let i = 0;
    while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
    return [n < 10 && i ? n.toFixed(1) : Math.round(n).toString(), u[i]];
  }
  function drawChart() {
    const c = $("chart"), dpr = window.devicePixelRatio || 1;
    const w = c.clientWidth, h = c.clientHeight;
    if (!w) return;
    if (c.width !== w * dpr) { c.width = w * dpr; c.height = h * dpr; }
    const g = c.getContext("2d");
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    g.clearRect(0, 0, w, h);
    const css = getComputedStyle(document.documentElement);
    const line = css.getPropertyValue("--line").trim();
    g.strokeStyle = line; g.lineWidth = 1;
    for (let y = 0.5; y < h; y += h / 3) { g.beginPath(); g.moveTo(0, Math.round(y) + 0.5); g.lineTo(w, Math.round(y) + 0.5); g.stroke(); }
    const max = Math.max(1e5, ...hist.down, ...hist.up) * 1.15;
    const n = 80, step = w / (n - 1);
    [["down", "--tile", true], ["up", "--cobalt", false]].forEach(([k, v, fill]) => {
      const s = hist[k]; if (s.length < 2) return;
      const col = css.getPropertyValue(v).trim();
      g.beginPath();
      s.forEach((val, i) => { const x = (n - s.length + i) * step, y = h - 2 - (val / max) * (h - 6); i ? g.lineTo(x, y) : g.moveTo(x, y); });
      g.strokeStyle = col; g.lineWidth = 2; g.lineJoin = "round"; g.stroke();
      if (fill) {
        g.lineTo(w, h); g.lineTo((n - s.length) * step, h); g.closePath();
        const gr = g.createLinearGradient(0, 0, 0, h);
        gr.addColorStop(0, col + "55"); gr.addColorStop(1, col + "00");
        g.fillStyle = gr; g.fill();
      }
    });
  }

  // ---------------- bildirimler ----------------
  let prevState = null;
  function notifyOn() { try { return localStorage.getItem("gecit-notify") !== "0"; } catch (e) { return true; } }
  function maybeNotify(st) {
    if (prevState && prevState !== st.state && notifyOn() && "Notification" in window && Notification.permission === "granted") {
      if (prevState === "connected" && st.state === "connecting") new Notification("Geçit", { body: t("n_lost"), icon: "/icon.svg" });
      if (prevState === "connecting" && st.state === "connected" && hist.wasLost) new Notification("Geçit", { body: t("n_back"), icon: "/icon.svg" });
    }
    if (st.state === "connecting" && prevState === "connected") hist.wasLost = true;
    if (st.state === "disconnected") hist.wasLost = false;
    prevState = st.state;
  }

  function copyText(v, msg) {
    (navigator.clipboard ? navigator.clipboard.writeText(v) : Promise.reject()).then(() => toast(msg), () => toast(v));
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
    maybeNotify(st);
    const [dr, ur] = rate(st);
    const [dv, du] = bits(dr), [uv, uu] = bits(ur);
    $("r-down").textContent = on ? dv : "0"; $("r-down-u").textContent = du;
    $("r-up").textContent = on ? uv : "0"; $("r-up-u").textContent = uu;
    drawChart();
    const q = $("quality");
    q.hidden = !(on && st.rtt_ms);
    if (on && st.rtt_ms) {
      const avg = st.rtt_avg_ms || st.rtt_ms;
      q.dataset.q = avg < 60 ? "great" : avg < 150 ? "good" : "poor";
      $("quality-text").textContent = t("q_" + q.dataset.q) + " · " + (st.rtt_ms < 1 ? "<1" : Math.round(st.rtt_ms)) + " " + t("ms");
    }
    $("s-name").textContent = on && st.dns_name ? st.dns_name : "";
    const tb = $("transport");
    tb.hidden = !on;
    tb.className = "badge " + (st.udp ? "direct" : "relay");
    tb.textContent = st.udp ? t("via_udp") : t("via_tls");
    $("s-ip").textContent = on ? st.ip : "—";
    $("s-dur").textContent = on ? dur((Date.now() - Date.parse(st.since)) / 1000) : "—";
    $("s-rx").textContent = on ? bytes(st.rx) : "—";
    $("s-tx").textContent = on ? bytes(st.tx) : "—";
    $("mode-note").textContent = on ? (st.full_tunnel ? t("note_full") : t("note_split")) + (st.mesh ? t("note_mesh") : "") : "";

    // cihazlar
    const peers = $("peers"); peers.textContent = "";
    const prof = d.profiles.find((p) => p.name === sel.value);
    const domain = st.dns_name ? st.dns_name.slice(st.dns_name.indexOf(".") + 1) : "";
    const exitLine = $("exit-line");
    exitLine.hidden = !(on && st.mesh && st.full_tunnel);
    if (on && st.mesh) {
      exitLine.textContent = st.mesh.exit ? t(st.mesh.exit_active ? "exit_via" : "exit_wait", st.mesh.exit) : t("exit_server");
    }
    if (!st.mesh) {
      $("mesh-self").textContent = prof && !prof.mesh ? t("mesh_off_profile") : t("offline_mesh");
    } else {
      $("mesh-self").textContent = (st.dns_name ? t("this_device") + st.dns_name : "") + (st.mesh.public ? "  ·  " + t("public_ep") + st.mesh.public : "") +
        (st.mesh.port_map ? "  ·  " + t("port_map") + st.mesh.port_map : "");
      if (!st.mesh.peers.length) peers.appendChild(el("li", "empty", t("no_peers")));
      st.mesh.peers.forEach((p) => {
        const li = el("li", st.mesh.exit === p.name ? "is-exit" : "");
        const top = el("div", "top");
        top.appendChild(el("span", "name", p.name));
        const badges = el("span");
        if (p.can_exit) { badges.appendChild(el("span", "badge on", t("exit_badge"))); badges.appendChild(document.createTextNode(" ")); }
        badges.appendChild(p.relay
          ? el("span", "badge direct", t("via_relay") + " " + p.relay)
          : el("span", "badge " + (p.direct ? "direct" : "relay"), p.direct ? t("direct") : t("relay")));
        top.appendChild(badges);
        li.appendChild(top);
        const addr = el("div", "addr");
        const full = domain ? p.name.toLowerCase() + "." + domain : p.ip;
        addr.appendChild(el("span", "", full));
        if (domain) addr.appendChild(el("span", "", "· " + p.ip));
        const cp = el("button", "copy", "⧉"); cp.type = "button"; cp.title = t("copy");
        cp.onclick = () => copyText(full, t("copied_addr"));
        addr.appendChild(cp);
        li.appendChild(addr);
        const meta = [];
        if ((p.direct || p.relay) && p.rtt_ms) meta.push((p.rtt_ms < 1 ? "<1" : Math.round(p.rtt_ms)) + " " + t("ms") + " " + t("rtt"));
        if (p.direct || p.relay) meta.push("↓ " + bytes(p.rx) + "  ↑ " + bytes(p.tx));
        if (meta.length) li.appendChild(el("div", "meta", meta.join("  ·  ")));
        if (p.routes && p.routes.length) li.appendChild(el("div", "meta", t("shared_lan") + p.routes.join(", ")));
        if (p.can_exit) {
          const using = st.mesh.exit === p.name;
          const b = el("button", "btn small " + (using ? "" : "primary"), using ? t("stop_exit") : t("use_exit"));
          b.type = "button";
          b.onclick = () => {
            if (!st.full_tunnel && !using) { toast(t("exit_needs_full")); return; }
            api("exit", { name: using ? "" : p.name }).then(refresh, fail);
          };
          li.appendChild(b);
        }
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
        [["full_tunnel", "full_tunnel"], ["mesh", "mesh_opt"], ["udp", "udp_opt"], ["set_dns", "dns_opt"], ["block_ipv6", "ipv6_opt"], ["offer_exit", "offer_exit_opt"]].forEach(([k, lk]) => {
          const lab = el("label", "chk"), cb = el("input");
          cb.type = "checkbox"; cb.checked = !!p[k];
          cb.onchange = () => api("profile/update", { name: p.name, [k]: cb.checked })
            .then(() => { toast(t("saved") + ". " + (st.profile === p.name && st.state === "connected" ? t("reconnect_hint") : "")); refresh(); }, fail);
          lab.appendChild(cb); lab.appendChild(el("span", "", t(lk)));
          opts.appendChild(lab);
        });
        li.appendChild(opts);
        // Yerel ağ paylaşımı (alt ağ yönlendirici)
        const lr = el("div", "lan-row");
        const lab = el("span", "", t("share_lan_opt"));
        const inp = el("input"); inp.placeholder = t("share_lan_ph"); inp.value = (p.share_lan || []).join(", ");
        const sv = el("button", "btn small", t("save_lan")); sv.type = "button";
        sv.onclick = () => api("profile/update", { name: p.name, share_lan: inp.value }).then(() => { toast(t("saved") + ". " + t("reconnect_hint")); refresh(); }, fail);
        lr.append(lab, inp, sv);
        li.appendChild(lr);
        list.appendChild(li);
      });
      if (!d.profiles.length) list.appendChild(el("li", "empty", t("no_profiles")));
    }
    $("autoconnect").checked = !!d.settings.auto_connect;
    $("autostart").checked = !!d.settings.autostart;
    $("notify").checked = notifyOn();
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
      if (notifyOn() && "Notification" in window && Notification.permission === "default") Notification.requestPermission();
      const p = (s === "connected" || s === "connecting") ? api("disconnect", {}) : api("connect", { profile: $("profile-select").value });
      p.then(refresh, fail).finally(() => { busy = false; });
    };
    // Hesapla giriş: e-posta + parola (aynı hesap = aynı ağ)
    let signup = false;
    const acctMode = (v) => {
      signup = v;
      $("acct-tab-login").classList.toggle("on", !v);
      $("acct-tab-signup").classList.toggle("on", v);
      $("acct-pass-label").textContent = t(v ? "password_new" : "password");
      $("acct-pass").autocomplete = v ? "new-password" : "current-password";
      $("acct-btn").textContent = t(v ? "tab_signup" : "tab_login");
    };
    $("acct-tab-login").onclick = () => acctMode(false);
    $("acct-tab-signup").onclick = () => acctMode(true);
    try {
      const sv = localStorage.getItem("gecit-login-server"); if (sv) $("acct-server").value = sv;
      const em = localStorage.getItem("gecit-login-email"); if (em) $("acct-email").value = em;
    } catch (x) {}
    // Merkezi sunucu uygulamaya gömülüyse adres sorulmaz
    api("status").then((j) => {
      if (!j.default_server) return;
      for (const id of ["acct-server", "acct-server-label", "acct-server-hint"]) { const el = $(id); if (el) el.hidden = true; }
      $("acct-server").required = false;
    }, () => {});
    $("acct-form").onsubmit = (e) => {
      e.preventDefault();
      const b = $("acct-btn"); b.disabled = true; b.textContent = t("working");
      api("login/app", { server: $("acct-server").value, email: $("acct-email").value, password: $("acct-pass").value, signup: signup ? "1" : "0" })
        .then((j) => {
          try { localStorage.setItem("gecit-login-server", $("acct-server").value); localStorage.setItem("gecit-login-email", $("acct-email").value); } catch (x) {}
          $("acct-pass").value = "";
          toast(t("login_done") + j.profile); refresh(); show("home");
        }, fail)
        .finally(() => { b.disabled = false; acctMode(signup); });
    };
    let loginTimer = null;
    const loginReset = () => { clearInterval(loginTimer); loginTimer = null; $("login-wait").hidden = true; $("login-btn").disabled = false; };
    const loginPoll = () => api("login/status").then((j) => {
      if (j.state === "done") { loginReset(); toast(t("login_done") + j.profile); $("profile-select").value = j.profile; refresh(); show("home"); }
      else if (j.state === "error") { loginReset(); fail(new Error(j.error)); }
      else if (j.state === "idle") loginReset();
    }, () => {});
    $("login-form").onsubmit = (e) => {
      e.preventDefault();
      $("login-btn").disabled = true;
      api("login/start", { server: $("login-server").value }).then((j) => {
        if (j.state === "error") { loginReset(); fail(new Error(j.error)); return; }
        $("login-msg").textContent = t("login_wait");
        $("login-code").textContent = j.code || "";
        $("login-link").href = j.url || "#";
        $("login-wait").hidden = false;
        try { localStorage.setItem("gecit-login-server", $("login-server").value); } catch (x) {}
        clearInterval(loginTimer); loginTimer = setInterval(loginPoll, 1500);
      }, (err) => { loginReset(); fail(err); });
    };
    $("login-cancel").onclick = () => { api("login/cancel", {}).finally(loginReset); };
    try { const ls = localStorage.getItem("gecit-login-server"); if (ls) $("login-server").value = ls; } catch (x) {}
    $("import-form").onsubmit = (e) => {
      e.preventDefault();
      api("import", { uri: $("import-uri").value }).then((j) => {
        $("import-uri").value = ""; toast(t("imported") + j.name);
        $("profile-select").value = j.name; refresh();
      }, fail);
    };
    $("autoconnect").onchange = (e) => api("settings", { auto_connect: e.target.checked }).catch(fail);
    $("autostart").onchange = (e) => api("settings", { autostart: e.target.checked }).then(refresh, (err) => { e.target.checked = !e.target.checked; fail(err); });
    $("notify").onchange = (e) => {
      try { localStorage.setItem("gecit-notify", e.target.checked ? "1" : "0"); } catch (x) {}
      if (e.target.checked && "Notification" in window) Notification.requestPermission();
    };
    window.addEventListener("resize", drawChart);
  }

  // ---------------- sunucu ----------------
  function renderServer(d) {
    if (!aclLoaded) { aclLoaded = true; aclFill(d.acl); }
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
      if (traffic[u.name] && traffic[u.name].udp) { st.appendChild(document.createTextNode(" ")); st.appendChild(el("span", "badge on", "UDP")); }
      tr.appendChild(st);
      const s = traffic[u.name];
      tr.appendChild(el("td", "", s ? "↓ " + bytes(s.tx) + "  ↑ " + bytes(s.rx) : "—"));
      const act = el("td");
      const mk = (label, cls, fn) => { const x = el("button", "btn small " + cls, label); x.type = "button"; x.onclick = fn; act.appendChild(x); };
      mk(u.disabled ? t("enable") : t("disable"), "ghost", () => api("users/disable", { name: u.name, disabled: !u.disabled }).then(refresh, fail));
      mk(t("reset"), "ghost", async () => {
        if (!(await confirmBox(t("reset_q", u.name), t("reset")))) return;
        api("users/reset", { name: u.name }).then((j) => { share(u.name, j.uri, j.qr); refresh(); }, fail);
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
      li.appendChild(el("span", "badge on", n.ip + (n.exit ? " · " + t("exit_badge") : "")));
      li.appendChild(el("span", "meta", (n.endpoints || []).join(", ") + "  ·  " + t("last_seen") + ago(n.seen)));
      nodes.appendChild(li);
    });
  }

  // ---------------- erişim kuralları ----------------
  let aclLoaded = false;
  function aclRow(from, to) {
    const row = el("div", "acl-row");
    const f = el("input"); f.value = from || ""; f.placeholder = "group:aile, telefon"; f.className = "acl-from";
    const tt = el("input"); tt.value = to || ""; tt.placeholder = "nas:22, internet"; tt.className = "acl-to";
    const rm = el("button", "btn small ghost warn", t("acl_remove")); rm.type = "button"; rm.onclick = () => row.remove();
    row.append(f, tt, rm);
    $("acl-rules").appendChild(row);
  }
  function aclFill(acl) {
    $("acl-on").checked = !!acl;
    $("acl-editor").hidden = !acl;
    $("acl-rules").textContent = "";
    $("acl-groups").value = acl && acl.groups ? Object.entries(acl.groups).map(([g, m]) => g + ": " + m.join(", ")).join("\n") : "";
    ((acl && acl.rules) || []).forEach((r) => aclRow(r.from.join(", "), r.to.join(", ")));
    if (acl && !(acl.rules || []).length) aclRow("*", "*:*, internet");
  }
  function aclCollect() {
    const split = (s) => s.split(",").map((x) => x.trim()).filter(Boolean);
    const groups = {};
    $("acl-groups").value.split("\n").forEach((line) => {
      const i = line.indexOf(":"); if (i < 1) return;
      groups[line.slice(0, i).trim()] = split(line.slice(i + 1));
    });
    const rules = [...document.querySelectorAll(".acl-row")].map((r) => ({ from: split(r.querySelector(".acl-from").value), to: split(r.querySelector(".acl-to").value) }))
      .filter((r) => r.from.length && r.to.length);
    return Object.keys(groups).length ? { groups, rules } : { rules };
  }
  function initACL() {
    $("acl-on").onchange = async (e) => {
      if (e.target.checked) { aclFill({ rules: [{ from: ["*"], to: ["*:*", "internet"] }] }); return; }
      if (!(await confirmBox(t("acl_off_q"), t("acl_save")))) { e.target.checked = true; return; }
      api("acl", { acl: null }).then(() => { aclFill(null); toast(t("acl_off_saved")); }, fail);
    };
    $("acl-add").onclick = () => aclRow("", "");
    document.querySelectorAll("[data-tpl]").forEach((b) => b.onclick = () => {
      if (b.dataset.tpl === "home") aclFill({ rules: [{ from: ["*"], to: ["*:*", "internet"] }] });
      // Kurallar yalnızca izin verir: misafirin "*" kuralına girmemesi için mevcut
      // cihazlar "aile" grubuna, yeniler "misafir" grubuna eklenir.
      else aclFill({ groups: { aile: ((last && last.users) || []).map((u) => u.name), misafir: [] },
        rules: [{ from: ["group:aile"], to: ["*:*", "internet"] }, { from: ["group:misafir"], to: ["internet"] }] });
    });
    $("acl-save").onclick = () => {
      $("acl-err").hidden = true;
      api("acl", { acl: aclCollect() }).then(() => toast(t("acl_saved")), (e) => { $("acl-err").textContent = e.message; $("acl-err").hidden = false; });
    };
  }

  function share(name, uri, qr) {
    $("share-qr").hidden = !qr;
    if (qr) $("share-qr").src = qr;
    $("share-text").textContent = t("share_for", name);
    $("share-uri").value = uri;
    $("share").hidden = false;
    $("share-uri").select();
  }

  function initServer() {
    initACL();
    $("add-user").onsubmit = (e) => {
      e.preventDefault();
      const name = $("new-user").value.trim();
      api("users/add", { name }).then((j) => { $("new-user").value = ""; share(name, j.uri, j.qr); refresh(); }, fail);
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
