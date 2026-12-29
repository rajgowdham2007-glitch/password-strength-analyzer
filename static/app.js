/* CipherGauge — Interactive Frontend Logic */

(() => {
  "use strict";

  const state = {
    view: "analyzer",
    password: "",
    analyzedPassword: "",
    visible: true,
    analysis: null,
    samples: [],
    hashAlgorithms: [],
    labModel: "effective", // "effective" | "raw"
    simExponent: 11,
    genMode: "password", // "password" | "passphrase"
    genSeparator: "-",
    genResult: null,
    history: [],
    debounceTimer: null,
    toastTimer: null,
    requestSeq: 0,
  };

  const LEVEL_COLORS = [
    "#c92a2a",
    "#c2410c",
    "#a16207",
    "#0f766e",
    "#15803d",
  ];

  // ---------- DOM Helpers ----------
  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.add("is-visible");
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => el.classList.remove("is-visible"), 1900);
  }

  async function copyText(text, label = "Copied to clipboard") {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showToast(label);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      showToast(label);
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  // Client-side duration formatter matching backend logic for instant slider updates
  function formatDurationFromLog10(log10Sec) {
    if (log10Sec < -3) return "Instant (< 1 ms)";
    if (log10Sec < 0) return `${Math.round(Math.pow(10, log10Sec) * 1000)} ms`;
    if (log10Sec < 12) {
      const s = Math.pow(10, log10Sec);
      if (s < 60) return s < 10 ? `${s.toFixed(1)} sec` : `${Math.round(s)} sec`;
      const m = s / 60;
      if (m < 60) return m < 10 ? `${m.toFixed(1)} min` : `${Math.round(m)} min`;
      const h = m / 60;
      if (h < 24) return h < 10 ? `${h.toFixed(1)} hrs` : `${Math.round(h)} hrs`;
      const d = h / 24;
      if (d < 365.25) return d < 10 ? `${d.toFixed(1)} days` : `${Math.round(d)} days`;
      const y = d / 365.25;
      if (y < 1000) return y < 10 ? `${y.toFixed(1)} years` : `${Math.round(y).toLocaleString()} years`;
      if (y < 1e6) return `${(y / 1e3).toFixed(1)}K years`;
      if (y < 1e9) return `${(y / 1e6).toFixed(1)}M years`;
      return `${(y / 1e9).toFixed(1)}B years`;
    }
    const log10Years = log10Sec - Math.log10(365.25 * 86400);
    if (log10Years < 9) {
      const y = Math.pow(10, log10Years);
      return y < 1e6 ? `${Math.round(y).toLocaleString()} years` : `${(y / 1e6).toFixed(1)}M years`;
    }
    if (log10Years < 12) return `${(Math.pow(10, log10Years) / 1e9).toFixed(1)}B years`;
    const exp = Math.floor(log10Years);
    const mantissa = Math.pow(10, log10Years - exp);
    if (exp > 15) return `~10^${exp} years`;
    return `${mantissa.toFixed(1)} × 10^${exp} years`;
  }

  function formatRate(exp) {
    const val = Math.pow(10, exp);
    let human;
    if (val < 1e3) human = `${Math.round(val)}`;
    else if (val < 1e6) human = `${(val / 1e3).toFixed(val >= 1e4 ? 0 : 1)}K`;
    else if (val < 1e9) human = `${(val / 1e6).toFixed(val >= 1e7 ? 0 : 1)}M`;
    else if (val < 1e12) human = `${(val / 1e9).toFixed(val >= 1e10 ? 0 : 1)}B`;
    else human = `${(val / 1e12).toFixed(val >= 1e13 ? 0 : 1)}T`;
    return `${human} guesses / sec (10^${Number(exp).toFixed(exp % 1 === 0 ? 0 : 1)})`;
  }

  function timeToneClass(log10Sec) {
    if (log10Sec < 1) return "is-instant";
    if (log10Sec < 5.5) return "is-weak";
    if (log10Sec >= 7.5) return "is-strong";
    return "";
  }

  function barColorForLog10(log10Sec) {
    if (log10Sec < 1) return LEVEL_COLORS[0];
    if (log10Sec < 4.5) return LEVEL_COLORS[1];
    if (log10Sec < 7.5) return LEVEL_COLORS[2];
    if (log10Sec < 10.5) return LEVEL_COLORS[3];
    return LEVEL_COLORS[4];
  }

  // ---------- View Navigation ----------
  function switchView(viewName) {
    state.view = viewName;
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      const active = btn.dataset.view === viewName;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll(".view").forEach((section) => {
      section.classList.toggle("is-active", section.id === `view-${viewName}`);
    });
    if (viewName === "lab") {
      renderLab();
    } else if (viewName === "generator" && !state.genResult) {
      generateCurrent();
    }
    window.location.hash = viewName;
  }

  // ---------- Meter Helper ----------
  function updateMeter(meterEl, level, isEmpty = false) {
    const segs = meterEl.querySelectorAll(".meter-seg");
    const filledCount = isEmpty ? 0 : level + 1;
    segs.forEach((seg, idx) => {
      const filled = idx < filledCount;
      seg.classList.toggle("is-filled", filled);
      seg.style.backgroundColor = filled ? LEVEL_COLORS[level] : "";
    });
  }

  // ---------- Analyzer API & Rendering ----------
  async function analyze(password) {
    const seq = ++state.requestSeq;
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password }),
      });
      if (!res.ok) throw new Error("Analysis request failed");
      const data = await res.json();
      if (seq !== state.requestSeq) return; // ignore stale response
      state.analysis = data;
      state.analyzedPassword = password;
      renderAnalyzer();
      if (state.view === "lab") {
        renderLab();
      }
    } catch (err) {
      console.error(err);
      if (seq === state.requestSeq) {
        showToast("Could not reach analyzer API");
      }
    }
  }

  function renderAnalyzer() {
    const data = state.analysis;
    const pwd = state.password;

    $("char-counter").textContent = data
      ? `${data.length} chars · ${data.unique_chars} unique`
      : "0 chars · 0 unique";

    // Highlight active sample chip
    document.querySelectorAll(".sample-chip").forEach((chip) => {
      chip.classList.toggle("is-active", chip.dataset.password === pwd && pwd !== "");
    });

    const surface = $("strength-surface");
    const meter = $("strength-meter");

    if (!data || data.empty) {
      surface.dataset.level = "none";
      $("strength-label").textContent = "Enter a password";
      $("strength-verdict").textContent =
        "Type a candidate password or choose a demo preset to inspect its entropy, weaknesses, and crack times.";
      $("passphrase-tag").classList.add("hidden");
      $("score-number").textContent = "—";
      meter.setAttribute("aria-valuenow", "0");
      updateMeter(meter, 0, true);

      $("metric-eff-entropy").textContent = "—";
      $("metric-raw-entropy").textContent = "—";
      $("metric-keyspace").textContent = "—";
      $("metric-pool-sub").textContent = "Effective combinations";
      $("metric-crack-time").textContent = "—";
      $("metric-analogy").textContent = "At 100B guesses / sec";

      $("finding-count").textContent = "0 issues";
      $("xray-stage").innerHTML =
        '<span class="xray-empty">Pattern highlights will appear here once you enter a password.</span>';
      $("findings-list").innerHTML = "";
      $("policy-checklist").innerHTML = "";
      $("feedback-list").innerHTML = "<li>Enter a password to get tailored security advice.</li>";
      $("scenario-preview").innerHTML =
        '<div class="xray-empty" style="padding: 12px 0;">Enter a password to compare online and offline cracking speeds.</div>';
      document.querySelectorAll(".charset-chip").forEach((c) => c.classList.remove("is-present"));
      return;
    }

    surface.dataset.level = String(data.level);
    $("strength-label").textContent = data.label;
    $("strength-verdict").textContent = data.verdict;
    $("passphrase-tag").classList.toggle("hidden", !data.is_passphrase);
    $("score-number").textContent = String(data.score);
    meter.setAttribute("aria-valuenow", String(data.score));
    updateMeter(meter, data.level, false);

    $("metric-eff-entropy").textContent = `${data.entropy.effective_bits.toFixed(1)} bits`;
    $("metric-raw-entropy").textContent = `${data.entropy.raw_bits.toFixed(1)} bits`;
    const penaltyTotal = (data.entropy.pattern_penalty_bits + data.entropy.repeat_penalty_bits).toFixed(1);
    $("metric-eff-sub").textContent =
      data.entropy.gap_bits > 0.2
        ? `−${data.entropy.gap_bits.toFixed(1)} bits vs raw pool`
        : "No pattern penalty";
    $("metric-raw-sub").textContent = `${data.length} × log₂(${data.charset.pool_size}) = ${data.entropy.char_entropy_bits} b/ch`;
    $("metric-keyspace").textContent = data.keyspace.effective_display;
    $("metric-pool-sub").textContent = `Pool R = ${data.charset.pool_size} symbols`;
    $("metric-crack-time").textContent = data.default_crack_time;
    $("metric-analogy").textContent = data.scale_analogy;

    // X-Ray visualizer
    renderXRay(pwd, data.patterns);

    // Character set chips
    document.querySelectorAll(".charset-chip").forEach((chip) => {
      const key = chip.dataset.key;
      chip.classList.toggle("is-present", Boolean(data.charset[key]));
    });

    // Policy checklist
    $("policy-checklist").innerHTML = data.checks
      .map(
        (chk) => `
        <li class="check-item ${chk.passed ? "is-pass" : "is-fail"}">
          <span class="check-icon" aria-hidden="true">${chk.passed ? "✓" : "×"}</span>
          <div>
            <span class="check-label">${escapeHtml(chk.label)}</span>
            <span class="check-detail">${escapeHtml(chk.detail)}</span>
          </div>
        </li>`
      )
      .join("");

    // Feedback list
    $("feedback-list").innerHTML = data.feedback
      .map((tip) => `<li>${escapeHtml(tip)}</li>`)
      .join("");

    // Scenario Preview
    $("scenario-preview").innerHTML = data.crack_times
      .map(
        (sc) => `
        <div class="scenario-row">
          <div class="scenario-info">
            <div class="scenario-name">${escapeHtml(sc.name)}</div>
            <div class="scenario-desc">${escapeHtml(sc.description)}</div>
          </div>
          <div class="scenario-time ${timeToneClass(sc.log10_seconds_effective)}">
            ${escapeHtml(sc.display_effective)}
          </div>
        </div>`
      )
      .join("");
  }

  function renderXRay(password, patterns) {
    const stage = $("xray-stage");
    const list = $("findings-list");
    const countEl = $("finding-count");

    countEl.textContent =
      patterns.length === 1 ? "1 issue" : `${patterns.length} issues`;

    const displayChar = (ch) => (state.visible ? ch : "•");

    let html = "";
    let cursor = 0;
    patterns.forEach((pat, idx) => {
      if (pat.start > cursor) {
        const plain = Array.from(password.slice(cursor, pat.start)).map(displayChar).join("");
        html += `<span class="xray-plain">${escapeHtml(plain)}</span>`;
      }
      const chunk = Array.from(password.slice(pat.start, pat.end)).map(displayChar).join("");
      html += `<span class="xray-span" data-type="${escapeHtml(pat.type)}" data-idx="${idx}" title="${escapeHtml(pat.label)}: −${pat.entropy_penalty} bits">${escapeHtml(chunk)}</span>`;
      cursor = pat.end;
    });

    if (cursor < password.length) {
      const tail = Array.from(password.slice(cursor)).map(displayChar).join("");
      html += `<span class="xray-plain">${escapeHtml(tail)}</span>`;
    }

    stage.innerHTML = html;

    if (patterns.length === 0) {
      list.innerHTML = "";
      const existing = stage.parentNode.querySelector(".xray-clean-note");
      if (!existing) {
        const note = document.createElement("div");
        note.className = "xray-clean-note";
        note.textContent = "✓ No predictable words, walks, sequences, repeats, or dates detected.";
        stage.parentNode.appendChild(note);
      }
      return;
    }

    const oldNote = stage.parentNode.querySelector(".xray-clean-note");
    if (oldNote) oldNote.remove();

    list.innerHTML = patterns
      .map(
        (pat, idx) => `
        <div class="finding-item" data-idx="${idx}">
          <div class="finding-head">
            <span class="finding-title">
              <span class="finding-dot ${escapeHtml(pat.severity)}"></span>
              ${escapeHtml(pat.label)}
            </span>
            <span class="finding-penalty">−${Number(pat.entropy_penalty).toFixed(1)} bits</span>
          </div>
          <div>
            <span class="finding-token">${escapeHtml(state.visible ? pat.token : "•".repeat(pat.token.length))}</span>
            ${pat.normalized && state.visible ? `<span class="metric-sub"> → "${escapeHtml(pat.normalized)}"</span>` : ""}
          </div>
          <p class="finding-desc">${escapeHtml(pat.description)}</p>
        </div>`
      )
      .join("");

    // Cross-highlight between X-Ray span and detail card
    const toggleFocus = (idx, on) => {
      stage.querySelectorAll(`.xray-span[data-idx="${idx}"]`).forEach((el) =>
        el.classList.toggle("is-focused", on)
      );
      list.querySelectorAll(`.finding-item[data-idx="${idx}"]`).forEach((el) =>
        el.classList.toggle("is-focused", on)
      );
    };
    stage.querySelectorAll(".xray-span").forEach((el) => {
      const idx = el.dataset.idx;
      el.addEventListener("mouseenter", () => toggleFocus(idx, true));
      el.addEventListener("mouseleave", () => toggleFocus(idx, false));
    });
    list.querySelectorAll(".finding-item").forEach((el) => {
      const idx = el.dataset.idx;
      el.addEventListener("mouseenter", () => toggleFocus(idx, true));
      el.addEventListener("mouseleave", () => toggleFocus(idx, false));
    });
  }

  // ---------- Attack & Math Lab ----------
  function renderLab() {
    const data = state.analysis;
    const hasData = data && !data.empty;

    $("lab-pwd-preview").textContent = hasData
      ? state.visible
        ? state.analyzedPassword
        : "•".repeat(state.analyzedPassword.length)
      : "No password entered yet (switch to Analyzer to enter one)";

    const isRaw = state.labModel === "raw";
    $("model-effective-btn").classList.toggle("is-active", !isRaw);
    $("model-raw-btn").classList.toggle("is-active", isRaw);
    $("sim-model-name").textContent = isRaw ? "Raw Pool" : "Effective";

    const rawBits = hasData ? data.entropy.raw_bits : 0;
    const effBits = hasData ? data.entropy.effective_bits : 0;
    const gapBits = hasData ? data.entropy.gap_bits : 0;

    $("lab-raw-bits").textContent = `${rawBits.toFixed(1)} bits`;
    $("lab-eff-bits").textContent = `${effBits.toFixed(1)} bits`;
    $("bar-raw-entropy").style.width = `${Math.min(100, (rawBits / 128) * 100)}%`;
    $("bar-eff-entropy").style.width = `${Math.min(100, (effBits / 128) * 100)}%`;
    $("bar-eff-entropy").style.backgroundColor = hasData ? LEVEL_COLORS[data.level] : "#0f5c58";

    const gapBadge = $("entropy-gap-badge");
    if (!hasData) {
      gapBadge.textContent = "Gap: —";
      gapBadge.classList.remove("has-gap");
    } else if (gapBits > 1) {
      gapBadge.textContent = `Illusion gap: −${gapBits.toFixed(1)} bits`;
      gapBadge.classList.add("has-gap");
    } else {
      gapBadge.textContent = "No gap — true randomness";
      gapBadge.classList.remove("has-gap");
    }

    // Step-by-step math trace
    const stepsGrid = $("math-steps-grid");
    if (!hasData) {
      stepsGrid.innerHTML =
        '<div class="xray-empty">Select a demo password on the Analyzer tab to populate live formula steps.</div>';
    } else {
      stepsGrid.innerHTML = data.math_steps
        .map(
          (st) => `
          <div class="math-step-card">
            <span class="step-num">Step ${escapeHtml(st.step)}</span>
            <span class="step-title">${escapeHtml(st.title)}</span>
            <div class="step-formula">${escapeHtml(st.formula)}</div>
            <span class="step-result">${escapeHtml(st.result)}</span>
            <span class="step-desc">${escapeHtml(st.explanation)}</span>
          </div>`
        )
        .join("");
    }

    updateSimulatorReadout();
    renderLogChart();
    renderHashTable();
  }

  function updateSimulatorReadout() {
    const data = state.analysis;
    const exp = Number(state.simExponent);
    $("sim-rate-display").textContent = formatRate(exp);

    if (!data || data.empty) {
      $("sim-time-display").textContent = "—";
      $("sim-time-display").style.color = "";
      return;
    }

    const activeBits =
      state.labModel === "raw"
        ? data.entropy.raw_bits
        : data.entropy.effective_bits;
    const avgBits = Math.max(activeBits - 1, 0);
    const log10Sec = avgBits * Math.log10(2) - exp;
    $("sim-time-display").textContent = formatDurationFromLog10(log10Sec);
    $("sim-time-display").style.color = barColorForLog10(log10Sec);
  }

  function renderLogChart() {
    const chart = $("log-chart");
    const data = state.analysis;
    if (!data || data.empty) {
      chart.innerHTML = '<div class="xray-empty">Enter a password to visualize attack speeds.</div>';
      return;
    }

    const isRaw = state.labModel === "raw";
    // Map log10(seconds) from [-2, 18] to [3%, 100%]
    const pct = (log10Sec) => {
      const clamped = Math.max(-2, Math.min(18, log10Sec));
      return ((clamped + 2) / 20) * 97 + 3;
    };

    chart.innerHTML = data.crack_times
      .map((sc) => {
        const logSec = isRaw ? sc.log10_seconds_raw : sc.log10_seconds_effective;
        const label = isRaw ? sc.display_raw : sc.display_effective;
        return `
          <div class="log-row">
            <span class="log-label">${escapeHtml(sc.name)}</span>
            <div class="log-track">
              <div class="log-bar" style="width:${pct(logSec).toFixed(1)}%; background:${barColorForLog10(logSec)}"></div>
            </div>
            <span class="log-value">${escapeHtml(label)}</span>
          </div>`;
      })
      .join("");
  }

  function renderHashTable() {
    const body = $("hash-table-body");
    const data = state.analysis;
    const hasData = data && !data.empty;
    const activeBits = hasData
      ? state.labModel === "raw"
        ? data.entropy.raw_bits
        : data.entropy.effective_bits
      : 0;

    const statusClass = (status) => {
      if (status.includes("Unsafe")) return "unsafe";
      if (status.includes("Weak")) return "weak";
      if (status.includes("Acceptable")) return "ok";
      if (status.includes("Recommended")) return "good";
      return "best";
    };

    body.innerHTML = state.hashAlgorithms
      .map((alg) => {
        let crackDisplay = "—";
        if (hasData) {
          const logSec = Math.max(activeBits - 1, 0) * Math.log10(2) - Math.log10(alg.guesses_per_second);
          crackDisplay = formatDurationFromLog10(logSec);
        }
        return `
          <tr>
            <td><strong>${escapeHtml(alg.name)}</strong></td>
            <td>${escapeHtml(alg.era)}</td>
            <td class="mono">${escapeHtml(alg.approx_gpu_rate)}</td>
            <td class="mono"><strong>${escapeHtml(crackDisplay)}</strong></td>
            <td>${alg.memory_hard ? "Yes" : "No"}</td>
            <td><span class="status-tag ${statusClass(alg.status)}">${escapeHtml(alg.status)}</span></td>
          </tr>`;
      })
      .join("");
  }

  // ---------- Generator ----------
  async function generateCurrent(pushToHistory = true) {
    try {
      let res;
      if (state.genMode === "password") {
        const body = {
          length: Number($("pwd-length").value),
          include_uppercase: $("opt-upper").checked,
          include_lowercase: $("opt-lower").checked,
          include_digits: $("opt-digits").checked,
          include_symbols: $("opt-symbols").checked,
          exclude_ambiguous: $("opt-ambiguous").checked,
        };
        if (
          !body.include_uppercase &&
          !body.include_lowercase &&
          !body.include_digits &&
          !body.include_symbols
        ) {
          $("opt-lower").checked = true;
          body.include_lowercase = true;
          showToast("At least one character set must stay enabled");
        }
        res = await fetch("/api/generate/password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
      } else {
        const body = {
          word_count: Number($("phrase-words").value),
          separator: state.genSeparator,
          capitalize: $("opt-capitalize").checked,
          include_number: $("opt-phrase-num").checked,
          include_symbol: $("opt-phrase-sym").checked,
        };
        res = await fetch("/api/generate/passphrase", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
      }

      if (!res.ok) throw new Error("Generation failed");
      const data = await res.json();
      state.genResult = data;

      $("gen-output").textContent = data.value;
      $("gen-entropy-badge").textContent = `${data.generator_entropy_bits.toFixed(1)} bits (CSPRNG)`;
      updateMeter($("gen-meter"), data.analysis.level, false);

      if (data.mode === "passphrase") {
        $("gen-meta-text").textContent = `${data.analysis.label} · ${data.bits_per_word} bits/word from ${data.wordlist_size}-word list · ${data.analysis.default_crack_time} vs SHA-256`;
        $("passphrase-wordlist-note").innerHTML = `Words are drawn uniformly using <code>secrets.choice()</code> from a built-in ${data.wordlist_size}-word list (<code>log₂(${data.wordlist_size}) ≈ ${data.bits_per_word} bits/word</code>).`;
      } else {
        $("gen-meta-text").textContent = `${data.analysis.label} · Pool R = ${data.pool_size} chars · ${data.analysis.default_crack_time} vs SHA-256`;
      }

      if (pushToHistory) {
        state.history.unshift({
          value: data.value,
          mode: data.mode,
          bits: data.generator_entropy_bits,
        });
        if (state.history.length > 8) state.history.pop();
        renderHistory();
      }
    } catch (err) {
      console.error(err);
      showToast("Could not generate password");
    }
  }

  function renderHistory() {
    const list = $("history-list");
    if (state.history.length === 0) {
      list.innerHTML =
        '<div class="xray-empty">Generated items from this session will appear here.</div>';
      return;
    }
    list.innerHTML = state.history
      .map(
        (item, idx) => `
        <div class="history-item">
          <span class="history-value">${escapeHtml(item.value)}</span>
          <div class="history-meta">
            <span class="history-bits">${item.bits.toFixed(1)} bits · ${item.mode === "passphrase" ? "Phrase" : "Random"}</span>
            <button type="button" class="outline-btn" data-hist-copy="${idx}" style="padding:5px 10px;font-size:12px;">Copy</button>
          </div>
        </div>`
      )
      .join("");

    list.querySelectorAll("[data-hist-copy]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.histCopy);
        copyText(state.history[idx].value, "Copied from history");
      });
    });
  }

  // ---------- Event Binding ----------
  function bindEvents() {
    // Tabs
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    $("brand-home").addEventListener("click", (e) => {
      e.preventDefault();
      switchView("analyzer");
    });

    // Analyzer input
    const input = $("password-input");
    input.addEventListener("input", () => {
      state.password = input.value;
      clearTimeout(state.debounceTimer);
      state.debounceTimer = setTimeout(() => analyze(state.password), 60);
    });

    $("toggle-visibility").addEventListener("click", () => {
      state.visible = !state.visible;
      input.type = state.visible ? "text" : "password";
      $("eye-open-icon").classList.toggle("hidden", !state.visible);
      $("eye-closed-icon").classList.toggle("hidden", state.visible);
      $("toggle-visibility").title = state.visible ? "Hide password" : "Show password";
      if (state.analysis && !state.analysis.empty) {
        renderXRay(state.password, state.analysis.patterns);
        if (state.view === "lab") {
          $("lab-pwd-preview").textContent = state.visible
            ? state.analyzedPassword
            : "•".repeat(state.analyzedPassword.length);
        }
      }
    });

    $("copy-input-btn").addEventListener("click", () => copyText(state.password, "Password copied"));
    $("clear-input-btn").addEventListener("click", () => {
      input.value = "";
      state.password = "";
      analyze("");
      input.focus();
    });

    $("jump-to-lab").addEventListener("click", () => switchView("lab"));
    $("lab-edit-btn").addEventListener("click", () => {
      switchView("analyzer");
      $("password-input").focus();
    });

    // Lab controls
    document.querySelectorAll("[data-model]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.labModel = btn.dataset.model;
        renderLab();
      });
    });

    const simSlider = $("sim-speed-slider");
    simSlider.addEventListener("input", () => {
      state.simExponent = Number(simSlider.value);
      document.querySelectorAll(".preset-btn").forEach((p) => {
        p.classList.toggle("is-active", Math.abs(Number(p.dataset.exp) - state.simExponent) < 0.05);
      });
      updateSimulatorReadout();
    });

    document.querySelectorAll(".preset-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.simExponent = Number(btn.dataset.exp);
        simSlider.value = String(state.simExponent);
        document.querySelectorAll(".preset-btn").forEach((p) =>
          p.classList.toggle("is-active", p === btn)
        );
        updateSimulatorReadout();
      });
    });

    // Generator controls
    document.querySelectorAll("[data-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.genMode = btn.dataset.mode;
        document.querySelectorAll("[data-mode]").forEach((b) =>
          b.classList.toggle("is-active", b === btn)
        );
        $("opts-password").classList.toggle("hidden", state.genMode !== "password");
        $("opts-passphrase").classList.toggle("hidden", state.genMode !== "passphrase");
        generateCurrent(true);
      });
    });

    $("pwd-length").addEventListener("input", () => {
      $("pwd-length-val").textContent = `${$("pwd-length").value} chars`;
      generateCurrent(false);
    });
    ["opt-upper", "opt-lower", "opt-digits", "opt-symbols", "opt-ambiguous"].forEach((id) => {
      $(id).addEventListener("change", () => generateCurrent(false));
    });

    $("phrase-words").addEventListener("input", () => {
      $("phrase-words-val").textContent = `${$("phrase-words").value} words`;
      generateCurrent(false);
    });
    ["opt-capitalize", "opt-phrase-num", "opt-phrase-sym"].forEach((id) => {
      $(id).addEventListener("change", () => generateCurrent(false));
    });

    document.querySelectorAll(".sep-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.genSeparator = btn.dataset.sep;
        document.querySelectorAll(".sep-btn").forEach((b) =>
          b.classList.toggle("is-active", b === btn)
        );
        generateCurrent(false);
      });
    });

    $("gen-copy-btn").addEventListener("click", () => {
      if (state.genResult) copyText(state.genResult.value, "Generated value copied");
    });
    $("gen-refresh-btn").addEventListener("click", () => generateCurrent(true));
    $("gen-analyze-btn").addEventListener("click", () => {
      if (!state.genResult) return;
      state.password = state.genResult.value;
      $("password-input").value = state.password;
      analyze(state.password).then(() => switchView("lab"));
    });
    $("clear-history-btn").addEventListener("click", () => {
      state.history = [];
      renderHistory();
      showToast("Session history cleared");
    });
  }

  // ---------- Bootstrap ----------
  async function init() {
    bindEvents();

    const [samplesRes, hashesRes] = await Promise.all([
      fetch("/api/demo/samples").then((r) => r.json()).catch(() => ({ samples: [] })),
      fetch("/api/reference/hashes").then((r) => r.json()).catch(() => ({ algorithms: [] })),
    ]);

    state.samples = samplesRes.samples || [];
    state.hashAlgorithms = hashesRes.algorithms || [];

    const samplesList = $("samples-list");
    samplesList.innerHTML = state.samples
      .map(
        (s) =>
          `<button type="button" class="sample-chip" data-password="${escapeHtml(s.password)}" title="${escapeHtml(s.hint)}">${escapeHtml(s.label)}</button>`
      )
      .join("");

    samplesList.querySelectorAll(".sample-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        const pwd = chip.dataset.password;
        state.password = pwd;
        $("password-input").value = pwd;
        analyze(pwd);
      });
    });

    // Pre-populate with a striking cybersecurity demo example ("Qwerty2025!")
    // so visitors immediately see the difference between raw pool entropy & real-world strength!
    const initialSample = state.samples.find((s) => s.label === "Keyboard + year") || state.samples[0];
    if (initialSample) {
      state.password = initialSample.password;
      $("password-input").value = initialSample.password;
      await analyze(initialSample.password);
    } else {
      await analyze("");
    }

    // Honor URL hash if navigating directly to #lab or #generator
    const hash = window.location.hash.replace("#", "");
    if (hash === "lab" || hash === "generator") {
      switchView(hash);
    }
  }

  init();
})();
