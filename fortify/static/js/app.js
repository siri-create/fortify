"use strict";

// Text is always added with textContent, never innerHTML, so nothing typed or
// received can run as code. Nothing is saved in localStorage or in the address bar.

const $ = (id) => document.getElementById(id);
const csrfToken = document.querySelector('meta[name="csrf-token"]').content;
const input = $("password");
const toolButtons = document.querySelectorAll("[data-tool]");

const TYPING_PAUSE_MS = 250;     // wait for a pause in typing before asking the server
const FULL_BAR_BITS = 128;       // entropy bars are full at this many bits

let timer = null;
let version = 0;                 // goes up on every change, so late answers can be ignored
let lastReport = null;

// --- Helpers ---

function make(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}

function showError(element, message) {
  element.textContent = message || "";
  element.hidden = !message;
}

async function post(url, body) {
  let response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken },
      body: JSON.stringify(body),
    });
  } catch {
    throw new Error("Fortify's server is not answering. Check that it is still running.");
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "Something went wrong.");
  return data;
}

const number = (value) => value.toLocaleString("en");

// --- Live analysis ---

function clearToolResults() {
  // Old results belong to the previous password, so remove them.
  document.querySelectorAll(".tool").forEach((card) => {
    card.querySelector(".result").hidden = true;
    card.querySelector(".result").replaceChildren();
    showError(card.querySelector(".error"));
  });
}

// "lit" is how many blocks to fill. "level" picks the colour, from 0 (worst) to 4 (best).
function setMeter(id, lit, level) {
  const meter = $(id);
  meter.dataset.level = level;
  [...meter.children].forEach((part, i) => part.classList.toggle("on", i < lit));
}

function clearReport() {
  lastReport = null;
  $("report").hidden = true;
  setMeter("zxcvbn-meter", 0, "");
  setMeter("fortify-meter", 0, "");
  ["label", "fortify-label"].forEach((id) => { $(id).textContent = "Nothing entered yet"; });
  ["score", "fortify-score"].forEach((id) => { $(id).textContent = ""; });
}

function drawStrip() {
  if (!lastReport) return;
  const visible = input.type === "text";
  // Array.from splits by whole characters, which matches how Python counts them.
  const cells = Array.from(input.value).map((char, i) => {
    const flagged = lastReport.findings.some((f) => i >= f.start && i < f.end);
    return make("span", visible ? char : "•", flagged ? "flagged" : "");
  });
  $("strip").replaceChildren(...cells);
}

function drawFindings(findings) {
  if (!findings.length) {
    $("findings").replaceChildren(make("li", "None of Fortify's pattern checks matched."));
    return;
  }
  const names = {
    dictionary: "Common word", leetspeak: "Symbol swaps", keyboard: "Keyboard walk",
    sequence: "Sequence", repeat: "Repeat", date: "Date",
  };
  $("findings").replaceChildren(...findings.map((f) => {
    const item = make("li");
    item.append(make("strong", names[f.kind]), make("small",
      `${f.message} (characters ${f.start + 1} to ${f.end})`));
    return item;
  }));
}

function drawPolicies(policies) {
  $("policies").replaceChildren(...policies.map((policy) => {
    const block = make("div");
    const list = make("ul");
    policy.rules.forEach((rule) => {
      const item = make("li", rule.text, rule.passed ? "pass" : "fail");
      item.append(make("span", rule.passed ? " (passed)" : " (failed)", "sr-only"));
      list.append(item);
    });
    block.append(make("h3", `${policy.name}: ${policy.accepted ? "accepted" : "rejected"}`), list);
    return block;
  }));
}

// Turns a power of ten into words: 3 becomes "1,000" and 7.1 becomes "13 million".
function guessesText(power) {
  if (power >= 15) return `10^${Math.round(power)}`;
  const value = Number((10 ** power).toPrecision(2));
  for (const [size, name] of [[1e12, "trillion"], [1e9, "billion"], [1e6, "million"]]) {
    if (value >= size) return `${number(value / size)} ${name}`;
  }
  return number(Math.round(value));
}

const PIECE_NAMES = {
  // zxcvbn's names
  dictionary: "Known word", spatial: "Keyboard pattern", repeat: "Repeat", sequence: "Sequence",
  regex: "Recent year", date: "Date", bruteforce: "Not recognised",
  // Fortify's names
  word: "Listed word", passphrase: "Passphrase word", keyboard: "Keyboard walk", year: "Year",
  character: "Single character",
};

function pieceTable(pieces) {
  // Neighbouring single characters share one row, which keeps the table short.
  const rows = [];
  pieces.forEach((piece) => {
    const last = rows[rows.length - 1];
    if (last && piece.kind === "character" && last.kind === "character") {
      last.end = piece.end;
      last.guesses_log10 += piece.guesses_log10;
    } else {
      rows.push({ ...piece });
    }
  });
  return table(["Characters", "Seen as", "Guesses"], rows.map((row) => {
    const single = row.end - row.start === 1;
    let name = PIECE_NAMES[row.kind] || row.kind;
    if (row.kind === "character" && !single) name = "Single characters";
    if (row.rank) name += `, number ${number(row.rank)}`;
    return [single ? `${row.end}` : `${row.start + 1} to ${row.end}`, name,
      guessesText(row.guesses_log10)];
  }));
}

function drawFortifyScore(fortify) {
  const level = Math.max(0, Math.ceil(fortify.score / 2) - 1);
  setMeter("fortify-meter", fortify.score, level);
  $("fortify-label").textContent = fortify.label;
  $("fortify-score").textContent = `${fortify.score} out of ${fortify.max_score}`;

  $("fortify-rank").textContent = fortify.list_rank
    ? `This password is number ${number(fortify.list_rank)} of the ${number(fortify.list_size)} on the list.`
    : `This password is not one of the ${number(fortify.list_size)} on the list.`;
  $("fortify-pieces").replaceChildren(pieceTable(fortify.pieces));
  $("fortify-total").textContent = `Multiplied together: about ${guessesText(fortify.guesses_log10)} ` +
    "guesses. Every 100 times more guesses adds 1 point, so 10 points needs 10^20 guesses.";
}

function drawZxcvbnWorking(report) {
  $("zxcvbn-pieces").replaceChildren(pieceTable(report.zxcvbn.pieces));
  $("zxcvbn-total").textContent =
    `Total: about ${guessesText(report.zxcvbn.guesses_log10)} guesses, which scores ${report.score}.`;
  const bands = table(["Score", "Guesses needed"], [
    ["0", "Under 1,000"], ["1", "1,000 to 1 million"], ["2", "1 million to 100 million"],
    ["3", "100 million to 10 billion"], ["4", "Over 10 billion"],
  ]);
  const current = bands.querySelectorAll("tbody tr")[report.score];
  current.classList.add("current");
  current.lastElementChild.append(make("small", "This password"));
  $("zxcvbn-bands").replaceChildren(bands);
}

function drawReport(report) {
  lastReport = report;
  $("report").hidden = false;
  setMeter("zxcvbn-meter", report.score + 1, report.score);
  $("label").textContent = report.label;
  $("score").textContent = `${report.score} out of 4`;

  drawFortifyScore(report.fortify);
  drawZxcvbnWorking(report);

  drawStrip();
  drawFindings(report.findings);
  drawPolicies(report.policies);
  $("advice").replaceChildren(...report.recommendations.map((text) => make("li", text)));

  $("length").textContent = `${report.length} character${report.length === 1 ? "" : "s"}`;
  $("pool").textContent = `${report.pool_size} per position`;
  $("groups").textContent = Object.keys(report.groups).filter((g) => report.groups[g]).join(", ");

  const width = (bits) => `${Math.min(100, (bits / FULL_BAR_BITS) * 100)}%`;
  $("pool-bar").style.width = width(report.pool_entropy_bits);
  $("guess-bar").style.width = width(report.guess_entropy_bits);
  $("pool-bits").textContent = `${report.pool_entropy_bits} bits`;
  $("guess-bits").textContent = `${report.guess_entropy_bits} bits`;
  $("entropy-note").textContent = report.zxcvbn_found_pattern
    ? "Each extra bit doubles the guesses needed. The top bar is only true for random characters. " +
      "zxcvbn recognised patterns here, so the lower bar is more realistic."
    : "Each extra bit doubles the guesses needed. zxcvbn recognised no patterns, so its estimate is " +
      "very cautious. If you generated this randomly, the top bar is closer to the truth.";
}

async function analyze() {
  const asked = version;
  try {
    const report = await post("/api/analyze", { password: input.value });
    if (asked !== version) return;
    showError($("entry-error"));
    drawReport(report);
  } catch (error) {
    if (asked !== version) return;
    clearReport();
    ["label", "fortify-label"].forEach((id) => { $(id).textContent = "Not checked"; });
    showError($("entry-error"), error.message);
  }
}

input.addEventListener("input", () => {
  version += 1;
  clearTimeout(timer);
  clearToolResults();
  toolButtons.forEach((button) => {
    resetProgress(button);
    button.disabled = !input.value;
  });
  if (!input.value) {
    clearReport();
    showError($("entry-error"));
    return;
  }
  timer = setTimeout(analyze, TYPING_PAUSE_MS);
});

$("toggle").addEventListener("click", () => {
  const show = input.type === "password";
  input.type = show ? "text" : "password";
  $("toggle").textContent = show ? "Hide" : "Show";
  $("toggle").setAttribute("aria-pressed", String(show));
  drawStrip();
});

function setPassword(text) {
  input.value = text;
  input.dispatchEvent(new Event("input"));    // run the same steps as typing
}

document.querySelectorAll("[data-example]").forEach((button) => {
  button.addEventListener("click", () => setPassword(button.dataset.example));
});

// --- Tools ---

function table(headings, rows) {
  const wrapper = make("div", undefined, "scroll");
  const element = make("table");
  const headRow = make("tr");
  headings.forEach((text) => { const th = make("th", text); th.scope = "col"; headRow.append(th); });
  const head = make("thead");
  head.append(headRow);
  const body = make("tbody");
  rows.forEach((cells) => {
    const row = make("tr");
    cells.forEach((cell, i) => {
      const [text, small] = Array.isArray(cell) ? cell : [cell];
      const element = make(i === 0 ? "th" : "td", text);
      if (i === 0) element.scope = "row";
      if (small) element.append(make("small", small));
      row.append(element);
    });
    body.append(row);
  });
  element.append(head, body);
  wrapper.append(element);
  return wrapper;
}

function barRow(label, share, value) {
  const row = make("div", undefined, "bar-row");
  const track = make("span", undefined, "track");
  const fill = make("span", undefined, "fill");
  fill.style.width = `${share * 100}%`;
  track.append(fill);
  row.append(make("span", label), track, make("span", value, "value"));
  return row;
}

function drawAttack(data) {
  const last = data.rules || data.dictionary;
  const total = data.dictionary.attempts + (data.rules ? data.rules.attempts : 0);
  const cracked = last.outcome === "cracked";
  const outcomes = {
    cracked: `Cracked on guess ${number(total)}. Rule that worked: ${last.rule}.`,
    exhausted: `Not cracked. All ${number(total)} guesses failed.`,
    attempt_limit: `Not cracked. Stopped at the attempt limit after ${number(total)} guesses.`,
    cancelled: "Stopped, because a newer attack was started.",
    time_limit: `Not cracked. Stopped at the time limit after ${number(total)} guesses.`,
  };
  const parts = [make("p", outcomes[last.outcome], `outcome ${cracked ? "bad" : ""}`)];
  if (data.warning) parts.push(make("p", data.warning, "outcome warn"));
  if (!cracked) {
    parts.push(make("p", "This is a small wordlist. Real attackers use lists of millions or " +
      "billions, so surviving this test does not prove a password is safe.", "note"));
  }

  const attackRow = (name, result) => [name, number(result.attempts),
    `${(result.seconds * 1000).toFixed(1)} ms`, `${number(result.guesses_per_second)} per second`];
  const rows = [attackRow([
    "Dictionary", `${number(data.wordlist_size)} words as written`], data.dictionary)];
  if (data.rules) rows.push(attackRow([
    "Rule-based", `Up to ${number(data.rule_words)} words, changed many ways`], data.rules));
  parts.push(table(["Attack", "Guesses", "Time", "Speed here"], rows));
  parts.push(make("p", `Each attack stops after ${number(data.limits.max_attempts)} guesses or ` +
    `${data.limits.max_seconds} seconds.`, "note"));

  parts.push(make("h3", "Estimated average time to crack"));
  parts.push(table(["Attacker", "Likely guesses first", "Every combination"],
    data.estimates.map((e) => [
      [e.name, `${number(Math.round(e.guesses_per_second))} guesses per second. ${e.basis}.`],
      e.smart_time, e.brute_time,
    ])));
  parts.push(make("p", "The true time is usually between the two columns. The first uses zxcvbn's " +
    "cautious estimate. For a randomly generated password, the second is closer.", "note"));
  return parts;
}

function drawHash(data) {
  const { sha256, bcrypt, argon2 } = data;
  const slowest = Math.max(...bcrypt.by_cost.map((c) => c.ms));
  const bars = make("div", undefined, "bars");
  bcrypt.by_cost.forEach((c) => bars.append(barRow(`Cost ${c.cost}`, c.ms / slowest, `${c.ms} ms`)));

  const salts = make("div");
  sha256.examples.forEach((example, i) => {
    const line = make("p", `Salt ${i + 1}: `);
    line.append(make("code", example.salt), make("br"), "Hash: ", make("code", example.hash));
    salts.append(line);
  });
  const stored = make("p");
  stored.append(make("code", bcrypt.hash));

  const argonStored = make("p");
  argonStored.append(make("code", argon2.hash));

  return [
    make("p", `bcrypt was about ${number(data.times_slower)} times slower than SHA-256, and Argon2id ` +
      `about ${number(data.argon2_times_slower)} times slower. Slow is what you want.`, "outcome ok"),
    table(["Method", "One hash", "Hashes per second here", "Memory per hash", "Use for passwords?"], [
      ["Salted SHA-256", `${sha256.ms.toFixed(5)} ms`, number(sha256.hashes_per_second),
        "Almost none", "No. Too fast, so guessing is cheap."],
      [`bcrypt, cost ${bcrypt.cost}`, `${bcrypt.ms.toFixed(1)} ms`, number(bcrypt.hashes_per_second),
        "About 4 KB", "Yes, where Argon2id is not available."],
      ["Argon2id", `${argon2.ms.toFixed(1)} ms`, number(argon2.hashes_per_second),
        `${argon2.memory_mib} MB`, "Yes. OWASP's first choice."],
    ]),
    make("p", "Argon2id can be quicker than bcrypt here and still be the better choice. Each guess also " +
      "needs a lot of memory, so an attacker's GPU cannot run nearly as many at once.", "note"),
    make("h3", "Adding 1 to the bcrypt cost doubles the work"), bars,
    make("h3", "The same password with two salts gives two different SHA-256 hashes"), salts,
    make("h3", "bcrypt and Argon2id hashes include their own settings and salt"), stored, argonStored,
    make("p", "A salt stops attackers using one precomputed table against everyone. It does not " +
      "make a fast hash slow.", "note"),
  ];
}

function drawBreach(data) {
  return [
    make("p", data.breached
      ? `Found in known breaches ${number(data.count)} time${data.count === 1 ? "" : "s"}. ` +
        "Do not use this password anywhere."
      : "Not found in the known breaches.", `outcome ${data.breached ? "bad" : "ok"}`),
    make("p", `Sent to the service: ${data.sent}. The other 35 characters of the hash were ` +
      "compared on this computer."),
    make("p", "Not being found does not mean a password is strong. It only means it is not in this " +
      "collection.", "note"),
  ];
}

// Shows the seconds passing on a button. Returns a function that puts the button back.
const progressTimers = new Map();

function showProgress(button) {
  button.dataset.label = button.dataset.label || button.textContent;
  clearInterval(progressTimers.get(button));
  const started = Date.now();
  const update = () => {
    const seconds = Math.floor((Date.now() - started) / 1000);
    button.textContent = seconds ? `Working… ${seconds} s` : "Working…";
  };
  button.disabled = true;
  update();
  const id = setInterval(update, 1000);
  progressTimers.set(button, id);
  return () => {
    clearInterval(id);
    if (progressTimers.get(button) === id) button.textContent = button.dataset.label;
  };
}

function resetProgress(button) {
  clearInterval(progressTimers.get(button));
  progressTimers.delete(button);
  if (button.dataset.label) button.textContent = button.dataset.label;
}

const drawTool = { attack: drawAttack, hash: drawHash, breach: drawBreach, defence: drawDefence };

toolButtons.forEach((button) => {
  button.addEventListener("click", async () => {
    const card = button.closest(".tool");
    const result = card.querySelector(".result");
    const error = card.querySelector(".error");
    const asked = version;
    const stopTimer = showProgress(button);
    showError(error);
    try {
      const tool = button.dataset.tool;
      const body = tool === "defence"
        ? { password: input.value, ...defenceOptions() }
        : { password: input.value };
      const data = await post(`/api/${tool}`, body);
      if (asked === version) {
        result.replaceChildren(...drawTool[button.dataset.tool](data));
        result.hidden = false;
      }
    } catch (problem) {
      if (asked === version) {
        result.hidden = true;
        showError(error, problem.message);
      }
    } finally {
      // If the password changed, a newer run may own the button, so leave it alone.
      stopTimer();
      if (asked === version) button.disabled = !input.value;
    }
  });
});

// --- Passphrase generator ---

const WEAK_PASSPHRASE_BITS = 64;    // five words of any length give 64.6

function describePassphrase(data, options) {
  const notes = [`${data.entropy_bits} bits of entropy, even if an attacker knows your options and has ` +
    `the same ${number(data.list_size)} words.`];
  if (data.entropy_bits < WEAK_PASSPHRASE_BITS) {
    notes.push("This is on the weak side. Add more words, or allow words of any length.");
  }
  if (options.capitals) {
    notes.push("Capitals add no strength, because every word gets one, but some websites demand them.");
  }
  notes.push("If you test it above, trust this figure over the ones there, because they cannot tell " +
    "how it was made.");
  return notes.join(" ");
}

$("generate").addEventListener("click", async () => {
  $("generate").disabled = true;
  showError($("maker-error"));
  const options = {
    words: Number($("word-count").value),
    letters: $("letter-count").value ? Number($("letter-count").value) : null,
    capitals: $("add-capitals").checked,
    number: $("add-number").checked,
    symbol: $("add-symbol").checked,
  };
  try {
    const data = await post("/api/passphrase", options);
    $("passphrase").textContent = data.passphrase;
    $("maker-note").textContent = describePassphrase(data, options);
    $("copy").textContent = "Copy";
    $("maker-result").hidden = false;
  } catch (problem) {
    $("maker-result").hidden = true;
    showError($("maker-error"), problem.message);
  } finally {
    $("generate").disabled = false;
  }
});

$("copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("passphrase").textContent);
    $("copy").textContent = "Copied";
  } catch {
    showError($("maker-error"), "Your browser blocked copying. Select the text and copy it instead.");
  }
});

$("use").addEventListener("click", () => {
  setPassword($("passphrase").textContent);
  input.focus();
});

// --- Login defence simulator ---

function defenceOptions() {
  // The server checks these numbers, so an empty box gives an error and not a guess.
  return {
    rate_limit: $("def-rate").checked,
    rate_per_min: Number($("def-rate-value").value),
    lockout: $("def-lockout").checked,
    threshold: Number($("def-threshold").value),
    minutes: Number($("def-minutes").value),
    two_factor: $("def-2fa").checked,
  };
}

function drawDefence(data) {
  const d = data.defended;
  const parts = [];
  if (d.blocked) {
    parts.push(make("p", "Blocked. Guessing the password is not enough, because the attacker also " +
      "needs the second factor.", "outcome ok"));
  } else if (!data.any_defence) {
    parts.push(make("p", `No defences are on. Time to break in: ${data.no_protection.time}.`,
      `outcome ${d.under_a_day ? "bad" : "ok"}`));
  } else {
    parts.push(make("p", `Time to break in with your defences: ${d.time}.`,
      `outcome ${d.under_a_day ? "bad" : "ok"}`));
  }
  if (data.active.lockout && !d.locked_out && !d.blocked) {
    parts.push(make("p", "The lockout never starts, because this password is guessed before the " +
      "limit on wrong tries is reached."));
  }
  parts.push(table(["Setting", "Time to break in"], [
    ["No protection", data.no_protection.time],
    ["Your defences", d.blocked ? "Blocked by two-factor" : d.time],
  ]));
  parts.push(make("p", `Assumes the attacker needs about ${number(data.attempts_needed)} guesses ` +
    "(the zxcvbn estimate), and 100 guesses a second with no protection. Over a long attack, your " +
    `rate limit and lockout settings allow about ${number(d.guesses_per_day)} guesses a day. ` +
    "Two-factor stops password guessing, but phishing can still steal some kinds of code.", "note"));
  return parts;
}

// Some browsers put old text back after a reload. Always start empty.
input.value = "";
window.addEventListener("pageshow", (event) => {
  if (event.persisted) window.location.reload();
});
