// No third-party code. Loaded with CSP script-src 'self'.
(function () {
  "use strict";
  const csrf = document.body.dataset.csrf;

  // Confirm before opening anything on the live internet.
  document.addEventListener("click", function (ev) {
    const a = ev.target.closest("a[data-live]");
    if (!a) return;
    const host = (function () { try { return new URL(a.href).host; } catch (e) { return a.href; } })();
    if (!confirm("This opens " + host + " in your browser. That site will see your IP address (use your VPN). Continue?")) {
      ev.preventDefault();
    }
  });

  // Confirm destructive forms (Finish: save report & wipe).
  document.querySelectorAll("form[data-confirm]").forEach(function (f) {
    f.addEventListener("submit", function (ev) {
      if (!confirm(f.dataset.confirm)) ev.preventDefault();
    });
  });

  // Egress IP check.
  document.querySelectorAll("[data-egress]").forEach(function (el) {
    el.addEventListener("click", async function (ev) {
      ev.preventDefault();
      const out = document.getElementById("egress");
      out.textContent = "checking...";
      try {
        const r = await fetch("/api/egress");
        const j = await r.json();
        out.textContent = j.error ? j.error : ("Sources will see: " + j.ip + (j.via_proxy ? " (via proxy)" : " (direct)"));
      } catch (e) { out.textContent = "check failed"; }
    });
  });

  // Live run status.
  const run = document.getElementById("run");
  if (run) {
    const id = run.dataset.runId;
    const rows = document.getElementById("run-rows");
    const tick = async function () {
      let j;
      try { j = await (await fetch("/api/run/" + id + "/status")).json(); } catch (e) { return setTimeout(tick, 3000); }
      document.getElementById("run-state").textContent = j.state;
      document.getElementById("run-arts").textContent = j.artifacts;
      document.getElementById("run-finds").textContent = j.findings;
      rows.replaceChildren();
      Object.entries(j.collectors || {}).forEach(function ([name, c]) {
        const tr = document.createElement("tr");
        [c.title || name, c.state, c.artifacts ?? "", c.findings ?? "", (c.last_hash || "").slice(0, 16), c.error || ""].forEach(function (v) {
          const td = document.createElement("td"); td.textContent = String(v); tr.appendChild(td);
        });
        rows.appendChild(tr);
      });
      if (j.tsa) {
        document.getElementById("run-tsa").textContent = "Trusted timestamps: " + (j.tsa.length ? "" : "none (no TSA configured)") + j.tsa.map(function (t) {
          return t.error ? (t.tsa_url || "") + " failed (" + t.error + ")" : t.tsa_url + " at " + t.gen_time;
        }).join("; ");
      }
      if (["finished", "blocked", "error"].includes(j.state)) {
        document.getElementById("run-done").classList.remove("hidden");
        document.querySelector("#run h1").textContent = j.state === "finished" ? "Check finished" : "Check stopped: " + (j.error || j.state);
        return;
      }
      setTimeout(tick, 1500);
    };
    tick();
  }

  // Google sign-in status.
  const gs = document.getElementById("google-status");
  if (gs) {
    const poll = async function () {
      const j = await (await fetch(gs.dataset.poll)).json();
      if (j.state === "running") { gs.textContent = "Waiting for Google sign-in..."; setTimeout(poll, 2000); }
      else if (j.state === "done") { gs.textContent = "Signed in. Reloading..."; location.reload(); }
      else if (j.state === "error") { gs.textContent = j.error; }
    };
    poll();
  }

  // Pwned Passwords: SHA-1 in the browser, only the 5-char prefix leaves.
  const go = document.getElementById("pw-go");
  if (go) {
    go.addEventListener("click", async function () {
      const input = document.getElementById("pw");
      const out = document.getElementById("pw-result");
      const pw = input.value;
      input.value = "";
      if (!pw) return;
      const digest = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(pw));
      const hex = Array.from(new Uint8Array(digest)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("").toUpperCase();
      const prefix = hex.slice(0, 5), suffix = hex.slice(5);
      const runId = go.dataset.runId;
      out.textContent = "Checking...";
      const r = await fetch("/api/pwned-range", { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF": csrf }, body: JSON.stringify({ run_id: runId, prefix: prefix }) });
      if (!r.ok) { out.textContent = "Lookup failed (" + r.status + ")"; return; }
      const text = await r.text();
      let count = 0;
      text.split("\n").forEach(function (line) {
        const [s, c] = line.trim().split(":");
        if (s === suffix) count = parseInt(c, 10) || 0;
      });
      await fetch("/api/pwned-result", { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF": csrf }, body: JSON.stringify({ run_id: runId, prefix: prefix, count: count }) });
      out.textContent = count ? ("Found " + count.toLocaleString() + " times in breaches. Stop using this password everywhere.") : "Not found in Pwned Passwords.";
    });
  }
})();
