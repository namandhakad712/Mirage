"use strict";

// The Mirage operator console — the human surface over the dashboard API.
// Zero dependencies: plain DOM APIs only. Rendering rule: dynamic content
// enters the DOM exclusively through el()'s textContent — never innerHTML —
// so nothing a scanner planted in a path, user agent or note can inject
// markup here. The token lives in localStorage and rides the
// X-Mirage-Dashboard-Token header on every call (never a URL parameter).

(function () {
  var TOKEN_KEY = "mirage-console-token";
  var THEME_KEY = "mirage-console-theme";
  var POLL_MS = 2500;

  // The spec's ladder, lowest rung first. The console renders this order
  // whatever occurred — the rung order is the spec's, not the data's.
  var LADDER = ["observe", "tag", "decoy_route", "throttle", "ban"];

  var state = {
    token: localStorage.getItem(TOKEN_KEY) || "",
    theme: localStorage.getItem(THEME_KEY) ||
      (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"),
    paused: false,
    pollTimer: 0,
    tickTimer: 0,
    uptimeBase: 0,
    uptimeStamp: 0,
    armed: null,
    armedTimer: 0
  };

  function $(id) { return document.getElementById(id); }

  // el() is the only way dynamic content enters the DOM.
  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null && text !== "") node.textContent = String(text);
    return node;
  }

  function two(n) { return (n < 10 ? "0" : "") + n; }

  function fmtUptime(ms) {
    if (!(ms >= 0)) ms = 0;
    var s = Math.floor(ms / 1000);
    var h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
    return (h > 0 ? h + "h " : "") + two(m) + "m " + two(s % 60) + "s";
  }

  function fmtClock(ms) {
    if (!ms) return "—";
    var d = new Date(ms);
    return two(d.getHours()) + ":" + two(d.getMinutes()) + ":" + two(d.getSeconds());
  }

  function fmtAgo(ms, now) {
    if (!ms) return "—";
    var s = Math.max(0, Math.floor((now - ms) / 1000));
    if (s < 60) return s + "s ago";
    if (s < 3600) return Math.floor(s / 60) + "m ago";
    if (s < 86400) return Math.floor(s / 3600) + "h ago";
    return Math.floor(s / 86400) + "d ago";
  }

  // api() is the single fetch path: the token header on every call, one
  // 403 reaction (the lock screen), one error surface.
  function api(path, opts) {
    opts = opts || {};
    var headers = { "X-Mirage-Dashboard-Token": state.token };
    if (opts.body) headers["Content-Type"] = "application/json";
    return fetch(path, {
      method: opts.method || "GET",
      headers: headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined
    }).then(function (res) {
      if (res.status === 403) {
        lock();
        throw new Error("unauthorized");
      }
      if (!res.ok) throw new Error("http " + res.status + " on " + path);
      return res.json();
    });
  }

  // ---- authentication ------------------------------------------------

  function showLogin(err) {
    $("veil").hidden = false;
    $("login-err").hidden = !err;
  }

  function lock() {
    localStorage.removeItem(TOKEN_KEY);
    state.token = "";
    showLogin(true);
  }

  function tryToken(token) {
    state.token = token;
    return api("/api/status").then(function (st) {
      localStorage.setItem(TOKEN_KEY, token);
      $("veil").hidden = true;
      boot(st);
    }, function () { /* the 403 path already locked the screen */ });
  }

  // ---- boot + polling ------------------------------------------------

  function boot(firstStatus) {
    if (state.pollTimer) clearInterval(state.pollTimer);
    if (state.tickTimer) clearInterval(state.tickTimer);
    $("main").hidden = false;
    renderStatus(firstStatus);
    refresh();
    state.pollTimer = setInterval(function () {
      // Paused by hand, or hidden in a background tab: no idle polling.
      if (state.paused || document.hidden) return;
      refresh();
    }, POLL_MS);
    state.tickTimer = setInterval(renderUptimeTick, 1000);
  }

  function refresh() {
    Promise.all([
      api("/api/status"),
      api("/api/overview"),
      api("/api/events?limit=50"),
      api("/api/sessions?limit=50"),
      api("/api/bans?limit=50")
    ]).then(function (r) {
      renderStatus(r[0]);
      renderOverview(r[1]);
      renderEvents(r[2]);
      renderSessions(r[3]);
      renderBans(r[4]);
    }, function () { /* the lock screen owns 403s; other errors retry next cycle */ });
  }

  // ---- status line ---------------------------------------------------

  function renderStatus(st) {
    var badge = $("mode-badge");
    badge.textContent = st.mode;
    badge.className = "badge mode-" + st.mode;
    $("spec-line").textContent = "spec " + st.spec_version + " · protocol " + st.protocol_version;
    $("sessions").textContent = st.sessions;
    $("queue").textContent = st.queue.len;
    $("dropped").textContent = st.queue.dropped ? " · " + st.queue.dropped + " dropped" : "";
    state.uptimeBase = st.uptime_ms;
    state.uptimeStamp = Date.now();
    renderUptimeTick();

    var box = $("connectors");
    box.textContent = "";
    if (!st.connectors || !st.connectors.length) {
      box.appendChild(el("span", "dot ok"));
      box.appendChild(el("span", null, "none configured"));
    } else {
      st.connectors.forEach(function (c) {
        // checked_at_ms == 0 means the connector has never been probed —
        // inert outside protect, not failing. A red dot there would say
        // "broken" about something that was simply never called.
        var neverProbed = !c.checked_at_ms;
        box.appendChild(el("span", "dot " + (neverProbed ? "unknown" : (c.healthy ? "ok" : "bad"))));
        box.appendChild(el("span", "cname", c.name + (neverProbed ? " (not probed — inert in this mode)" : "")));
      });
    }
    if (st.store && st.store.corrupt_rows_skipped !== null && st.store.corrupt_rows_skipped !== undefined) {
      var n = st.store.corrupt_rows_skipped;
      $("dropped").textContent += n ? " · " + n + " corrupt rows skipped" : "";
    }
  }

  function renderUptimeTick() {
    if (!state.uptimeStamp) return;
    $("uptime").textContent = fmtUptime(state.uptimeBase + (Date.now() - state.uptimeStamp));
  }

  // ---- overview ------------------------------------------------------

  function renderOverview(ov) {
    $("st-events").textContent = ov.events;
    $("st-decoys").textContent = ov.decoy_routes;
    $("st-honey").textContent = ov.honeytoken_uses;
    var honeyStat = $("st-honey-stat");
    if (ov.honeytoken_uses > 0) honeyStat.classList.add("alerting");
    else honeyStat.classList.remove("alerting");
    $("window-note").textContent = ov.events
      ? "window " + fmtClock(ov.window.from_ms) + " – " + fmtClock(ov.window.to_ms)
      : "no events yet";

    var max = 1;
    LADDER.forEach(function (r) { if ((ov.verdicts[r] || 0) > max) max = ov.verdicts[r] || 0; });

    var ladder = $("ladder");
    ladder.textContent = "";
    LADDER.forEach(function (rung) {
      var n = ov.verdicts[rung] || 0;
      var row = el("div", "rung");
      row.appendChild(el("span", "rung-name", rung));
      var bar = el("span", "rung-bar");
      var fill = el("span", "rung-fill v-" + rung);
      fill.style.width = Math.round((n / max) * 100) + "%";
      bar.appendChild(fill);
      row.appendChild(bar);
      row.appendChild(el("span", "rung-count", n));
      ladder.appendChild(row);
    });

    var chips = $("signals");
    chips.textContent = "";
    if (!ov.signals.length) {
      chips.appendChild(el("span", "sub", "no signals in the window"));
    } else {
      ov.signals.forEach(function (s) {
        var chip = el("span", "chip sig" + (s.code === "honeytoken_use" ? " hot" : ""));
        chip.appendChild(el("span", null, s.code));
        chip.appendChild(el("span", "x", "×" + s.count));
        chips.appendChild(chip);
      });
    }

    renderClients(ov.clients);
  }

  // renderClients fills the top-clients leaderboard from the overview:
  // request volume, peak request score, and the newest verdict drawn.
  function renderClients(clients) {
    var body = $("clients-body");
    body.textContent = "";
    if (!clients.length) {
      var tr = el("tr");
      var td = el("td", "empty", "no clients in the window yet");
      td.colSpan = 5;
      tr.appendChild(td);
      body.appendChild(tr);
      return;
    }
    clients.forEach(function (c) {
      var tr = el("tr");
      tr.appendChild(el("td", "mono ip", c.ip));
      tr.appendChild(el("td", "mono", c.requests));
      tr.appendChild(el("td", "mono", c.max_score));
      var v = el("td");
      chip(v, c.last_verdict || "observe");
      tr.appendChild(v);
      tr.appendChild(el("td", "mono reason", c.last_reason_code || "—"));
      body.appendChild(tr);
    });
  }

  // ---- live feed -----------------------------------------------------

  function chip(parent, verdict) {
    parent.appendChild(el("span", "chip v-" + verdict, verdict));
  }

  function renderEvents(events) {
    var body = $("feed-body");
    body.textContent = "";
    $("feed-note").textContent = events.length ? "newest first · 50 max" : "";
    if (!events.length) {
      var tr = el("tr");
      var td = el("td", "empty", "no events yet — traffic has not reached a decision");
      td.colSpan = 8;
      tr.appendChild(td);
      body.appendChild(tr);
      return;
    }
    events.forEach(function (ev) {
      var d = ev.decision || {};
      var tr = el("tr", d.verdict === "ban" ? "row-ban" : "");
      tr.appendChild(el("td", "mono", fmtClock(ev.ts_ms)));
      var vtd = el("td"); chip(vtd, d.verdict || "observe"); tr.appendChild(vtd);
      tr.appendChild(el("td", "mono", d.action || "—"));
      tr.appendChild(el("td", "mono", d.request_score !== undefined ? d.request_score : "—"));
      tr.appendChild(el("td", "mono reason", d.reason_code || "—"));
      tr.appendChild(el("td", "mono ip", ev.client_ip));
      tr.appendChild(el("td", "req", (ev.method || "") + " " + (ev.path || "")));
      var sigs = (d.signals || []).join(", ");
      tr.appendChild(el("td", "mono sig" + ((d.signals || []).indexOf("honeytoken_use") >= 0 ? " hot" : ""), sigs || "—"));
      body.appendChild(tr);
    });
  }

  // ---- sessions ------------------------------------------------------

  function renderSessions(sums) {
    var body = $("sessions-body");
    body.textContent = "";
    var now = Date.now();
    if (!sums.length) {
      var tr = el("tr");
      var td = el("td", "empty", "no sessions yet");
      td.colSpan = 6;
      tr.appendChild(td);
      body.appendChild(tr);
      return;
    }
    sums.forEach(function (s) {
      var tr = el("tr");
      var key = el("td", "mono", s.session_key.slice(0, 8) + "…");
      key.title = s.session_key;
      tr.appendChild(key);
      tr.appendChild(el("td", "mono", s.request_count));
      tr.appendChild(el("td", "mono", s.score));
      var v = el("td"); chip(v, s.last_verdict || "observe"); tr.appendChild(v);
      tr.appendChild(el("td", "mono", s.last_reason_code || "—"));
      tr.appendChild(el("td", "mono", fmtAgo(s.last_ts_ms, now)));
      body.appendChild(tr);
    });
  }

  // ---- bans + one-click reversal -------------------------------------

  function renderBans(records) {
    var body = $("bans-body");
    body.textContent = "";
    var now = Date.now();
    var live = records.filter(function (r) { return r.active; });
    $("bans-empty").hidden = live.length > 0;
    live.forEach(function (r) {
      var tr = el("tr");
      tr.appendChild(el("td", "mono ip", r.ip));
      tr.appendChild(el("td", "mono", r.reason));
      tr.appendChild(el("td", "mono", fmtClock(r.created_at_ms)));
      tr.appendChild(el("td", "mono", fmtAgo(r.expires_at_ms, now)));
      var act = el("td");
      var btn = el("button", "danger", "revoke");
      btn.type = "button";
      btn.addEventListener("click", function () { armRevoke(btn, r); });
      act.appendChild(btn);
      tr.appendChild(act);
      body.appendChild(tr);
    });
  }

  // armRevoke is the two-click reversal: the first click arms ("sure?"),
  // the second fires; three quiet seconds disarm it again. Reversal is
  // always safe to click again — the endpoint is idempotent — but the
  // operator still deserves one deliberate pause.
  function armRevoke(btn, record) {
    if (state.armed && state.armed.ip === record.ip && state.armed.reason === record.reason) {
      disarm();
      btn.textContent = "revoking…";
      api("/api/bans/revoke", { method: "POST", body: { ip: record.ip, reason: record.reason } })
        .then(renderBans, function () { refresh(); });
      return;
    }
    disarm();
    state.armed = { ip: record.ip, reason: record.reason };
    btn.textContent = "sure?";
    btn.classList.add("armed");
    state.armedTimer = setTimeout(disarm, 3000);
  }

  function disarm() {
    if (state.armedTimer) clearTimeout(state.armedTimer);
    state.armedTimer = 0;
    state.armed = null;
    var b = $("bans-body").querySelector("button.armed");
    if (b) { b.textContent = "revoke"; b.classList.remove("armed"); }
  }

  // ---- theme + controls ----------------------------------------------

  function applyTheme() {
    document.documentElement.classList.toggle("dark", state.theme === "dark");
  }

  function init() {
    applyTheme();
    $("login").addEventListener("submit", function (e) {
      e.preventDefault();
      tryToken($("token").value.trim());
    });
    $("theme").addEventListener("click", function () {
      state.theme = state.theme === "dark" ? "light" : "dark";
      localStorage.setItem(THEME_KEY, state.theme);
      applyTheme();
    });
    $("pause").addEventListener("click", function () {
      state.paused = !state.paused;
      $("pause").textContent = state.paused ? "resume" : "pause";
    });
    $("logout").addEventListener("click", lock);
    if (state.token) {
      $("veil").hidden = true;
      tryToken(state.token).catch(function () { /* locked already */ });
    } else {
      showLogin(false);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
