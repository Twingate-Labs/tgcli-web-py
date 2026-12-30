"use strict";
// Every element is built with textContent, never innerHTML: tenant data must not become markup.

const $ = (selector) => document.querySelector(selector);
const state = { connections: [], entities: [], rows: [], busy: false };

function el(tag, text, attributes) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = text;
  for (const [name, value] of Object.entries(attributes || {})) node.setAttribute(name, value);
  return node;
}

function showError(message) {
  const box = $("#error");
  box.textContent = message || "";
  box.hidden = !message;
  if (message) box.scrollIntoView({ block: "nearest" });
}

async function api(path, options = {}) {
  const request = { method: options.method || "GET", headers: { "X-Tgcli-Web": "1" }, credentials: "same-origin" };
  if (options.json !== undefined) {
    request.headers["Content-Type"] = "application/json";
    request.body = JSON.stringify(options.json);
  } else if (options.form) {
    request.body = options.form;
  }
  const response = await fetch(path, request);
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401 && path !== "/api/login") showLogin();
    throw new Error(typeof body.error === "string" ? body.error : `The request failed (${response.status}).`);
  }
  return body;
}

// Start a slow piece of work and wait for it, showing where it has got to.
async function runJob(path, options) {
  const progress = $("#progress");
  setBusy(true);
  progress.hidden = false;
  progress.textContent = "Working...";
  try {
    let job = await api(path, options);
    while (job.status === "running") {
      await new Promise((resolve) => setTimeout(resolve, 700));
      job = await api(`/api/jobs/${job.id}`);
      if (job.message) progress.textContent = job.message;
    }
    if (job.status === "error") throw new Error(job.error);
    return job.result;
  } finally {
    progress.hidden = true;
    setBusy(false);
  }
}

function setBusy(busy) {
  state.busy = busy;
  for (const node of document.querySelectorAll("#work button, #work select, #connections button")) node.disabled = busy;
}

function guarded(work) {
  return async (event) => {
    if (event) event.preventDefault();
    if (state.busy) return;
    showError("");
    try {
      await work(event);
    } catch (error) {
      showError(error.message);
    }
  };
}

function current() {
  return $("#current").value;
}

function showLogin() {
  $("#app").hidden = true;
  $("#logout").hidden = true;
  $("#login").hidden = false;
}

async function refresh(select) {
  const data = await api("/api/state");
  state.connections = data.connections;
  state.entities = data.entities;
  $("#login").hidden = true;
  $("#app").hidden = false;
  $("#logout").hidden = false;
  $("#versions").textContent = `console ${data.version} · CLI ${data.cliVersion}`;

  const previous = select || current();
  const list = $("#connections");
  const picker = $("#current");
  list.replaceChildren();
  picker.replaceChildren();
  for (const connection of data.connections) {
    const name = `${connection.tenant}.${data.hostname}`;
    picker.append(el("option", name, { value: connection.id }));
    const item = el("li", `${name} `);
    const remove = el("button", "Disconnect", { type: "button", class: "quiet" });
    remove.addEventListener("click", guarded(async () => {
      await api(`/api/connections/${connection.id}`, { method: "DELETE" });
      clearResults();
      await refresh();
    }));
    item.append(remove);
    list.append(item);
  }
  if (data.connections.some((c) => c.id === previous)) picker.value = previous;
  $("#work").hidden = data.connections.length === 0;
  if (!$("#entity").options.length) {
    for (const entity of data.entities) $("#entity").append(el("option", entity.label, { value: entity.key }));
  }
}

function clearResults() {
  $("#plan").replaceChildren();
  $("#browse-table").replaceChildren();
  $("#browse-count").textContent = "";
  $("#backup-result").replaceChildren();
  state.rows = [];
}

// ---------------------------------------------------------------- browse

function cell(value) {
  if (value === null || value === undefined) return "";
  if (Array.isArray(value)) {
    const names = value.map((v) => cell(v && v.principal ? v.principal : v)).filter(Boolean);
    return names.length > 3 ? `${names.length}: ${names.slice(0, 3).join(", ")}, ...` : names.join(", ");
  }
  if (typeof value === "object") {
    const person = [value.firstName, value.lastName].filter(Boolean).join(" ");
    return value.name || value.email || person || value.address || value.type || JSON.stringify(value);
  }
  // A timestamp is easier to scan as a date.
  return String(value).replace(/^(\d{4}-\d{2}-\d{2})T.*$/, "$1");
}

function drawRows() {
  const table = $("#browse-table");
  const wanted = $("#search").value.trim().toLowerCase();
  table.replaceChildren();
  if (!state.rows.length) return;
  // Leave out IDs and anything no row has a value for.
  const columns = Object.keys(state.rows[0]).filter((key) => key !== "id" && state.rows.some((row) => cell(row[key]) !== ""));
  const head = el("tr");
  for (const column of columns) head.append(el("th", column));
  table.append(head);
  let shown = 0;
  for (const row of state.rows) {
    const cells = columns.map((column) => cell(row[column]));
    if (wanted && !cells.some((text) => text.toLowerCase().includes(wanted))) continue;
    if (++shown > 500) continue;
    const line = el("tr");
    for (const text of cells) line.append(el("td", text, { title: text }));
    table.append(line);
  }
  $("#browse-count").textContent = shown > 500 ? `${shown} rows; the first 500 are shown. Filter to narrow them.` : `${shown} rows`;
}

async function browse() {
  clearResults();
  const result = await runJob("/api/browse", { method: "POST", json: { connection: current(), entity: $("#entity").value } });
  state.rows = result.items;
  drawRows();
  if (!result.items.length) $("#browse-count").textContent = `No ${result.label}.`;
  if (result.problems.length) showError(result.problems.join("\n"));
}

// ---------------------------------------------------------------- backup

async function backup() {
  const box = $("#backup-result");
  box.replaceChildren();
  const result = await runJob("/api/backup", { method: "POST", json: { connection: current() } });
  const list = el("ul");
  for (const [label, count] of Object.entries(result.counts)) list.append(el("li", `${label}: ${count}`));
  box.append(el("p", "Backup created."), el("a", "Download the backup (.zip)", { href: result.zip }), list);
  if (result.problems.length) showError(`This backup could not be fully verified. Run it again.\n${result.problems.slice(0, 10).join("\n")}`);
}

// ---------------------------------------------------------------- restore and import

function planTable(rows) {
  const table = el("table", null, { class: "plan" });
  const head = el("tr");
  for (const title of ["Status", "Type", "Name", "What"]) head.append(el("th", title));
  table.append(head);
  for (const row of rows.slice(0, 500)) {
    const line = el("tr");
    const what = [row.detail, ...row.warnings.map((w) => `Warning: ${w}`)].filter(Boolean).join(". ");
    for (const text of [row.status, row.kind, row.name, what]) line.append(el("td", text));
    table.append(line);
  }
  const wrap = el("div", null, { class: "scroll" });
  wrap.append(table);
  return wrap;
}

function drawPlan(result, applied) {
  const box = $("#plan");
  box.replaceChildren();
  box.append(el("h2", applied ? `Result of the ${result.mode}` : `Preview of the ${result.mode}: nothing has changed yet`));
  if (result.snapshot) box.append(el("a", "Download the snapshot taken before this restore", { href: result.snapshot }));
  const notes = el("ul");
  for (const note of result.notes) notes.append(el("li", note));
  box.append(notes);
  box.append(el("p", Object.entries(result.counts).map(([status, n]) => `${n} ${status}`).join(" · ") || "Nothing to compare."));
  if (result.rows.length) box.append(planTable(result.rows));
  if (result.rows.length > 500) box.append(el("p", "Only the first 500 rows are shown. The report has all of them."));
  if (result.notCarried.length) {
    const list = el("ul");
    for (const notice of result.notCarried) list.append(el("li", `${notice.what}: ${notice.detail}`));
    box.append(el("h2", "Not carried over"), list);
  }
  box.append(el("a", "Download the full report (.csv)", { href: result.report }));
  if (applied) {
    box.append(el("p", result.failed ? `${result.failed} row(s) were blocked, failed or were not run. See the report.` : "Done.", result.failed ? { class: "blocker" } : {}));
    return;
  }
  if (result.blocker) {
    box.append(el("p", result.blocker, { class: "blocker" }));
    return;
  }
  if (!result.writes) {
    box.append(el("p", "There is nothing to change: the tenant already has everything in this file, so there is no Apply button."));
    return;
  }
  const slow = result.minutes ? ` The API limits writes, so this takes about ${result.minutes} minute(s). Leave the console running.` : "";
  box.append(el("p", `Applying makes ${result.writes} change request(s) to ${result.tenant}.${slow}`));
  const form = el("form");
  const label = el("label", `Type ${result.tenant} to confirm`);
  const input = el("input", null, { autocomplete: "off", required: "" });
  label.append(input);
  form.append(label, el("button", "Apply", { type: "submit" }));
  form.addEventListener("submit", guarded(async () => {
    const outcome = await runJob(`/api/plans/${result.plan}/apply`, { method: "POST", json: { confirm: input.value } });
    drawPlan(outcome, true);
  }));
  box.append(form);
}

async function preview(event) {
  const form = event.target;
  const body = new FormData();
  body.append("connection", current());
  body.append("file", form.querySelector("input[type=file]").files[0]);
  $("#plan").replaceChildren();
  drawPlan(await runJob(`/api/${form.dataset.preview}/preview`, { method: "POST", form: body }), false);
}

// ---------------------------------------------------------------- wiring

function showTab(name) {
  for (const button of document.querySelectorAll("nav button")) button.setAttribute("aria-current", String(button.dataset.tab === name));
  for (const panel of document.querySelectorAll("[data-panel]")) panel.hidden = panel.dataset.panel !== name;
  $("#plan").replaceChildren();
}

async function logIn(token) {
  await api("/api/login", { method: "POST", json: { token } });
  await refresh();
}

$("#login-form").addEventListener("submit", guarded(async () => {
  await logIn($("#token").value);
  $("#token").value = "";
}));
$("#logout").addEventListener("click", guarded(async () => {
  await api("/api/logout", { method: "POST" });
  clearResults();
  showLogin();
}));
$("#connect-form").addEventListener("submit", guarded(async () => {
  const added = await api("/api/connections", { method: "POST", json: { tenant: $("#tenant").value, api_key: $("#api-key").value } });
  $("#api-key").value = "";
  $("#tenant").value = "";
  clearResults();
  await refresh(added.id);
}));
$("#current").addEventListener("change", clearResults);
for (const button of document.querySelectorAll("nav button")) button.addEventListener("click", () => showTab(button.dataset.tab));
$("#browse").addEventListener("click", guarded(browse));
$("#search").addEventListener("input", drawRows);
$("#backup").addEventListener("click", guarded(backup));
for (const form of document.querySelectorAll("[data-preview]")) form.addEventListener("submit", guarded(preview));

// The start-up link carries the token after '#', which browsers never send to a server. Drop it at once.
async function start() {
  const token = new URLSearchParams(location.hash.slice(1)).get("token");
  if (location.hash) history.replaceState(null, "", location.pathname);
  try {
    if (token) await logIn(token);
    else await refresh();
  } catch (error) {
    showLogin();
    if (token) showError(error.message);
  }
}

// Following the start-up link in a tab that already shows the console only changes the '#' part: no reload happens.
window.addEventListener("hashchange", start);
showTab("browse");
start();
