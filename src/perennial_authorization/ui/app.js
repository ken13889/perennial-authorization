"use strict";
let credential = "";
let current = null;
let nextCursor = null;
let loadedCount = 0;
let queueGeneration = 0;
let queueRequest = 0;
let loadingQueue = false;
let connectSession = 0;
const PAGE_LIMIT = 100;
const byId = (id) => document.getElementById(id);
const status = (message) => { byId("status").textContent = message; };
async function api(path, options = {}) {
  if (!credential) throw new Error("Connect with a reviewer credential first.");
  const response = await fetch(path, {
    ...options, credentials: "omit", cache: "no-store",
    headers: { Authorization: `Bearer ${credential}`, "Content-Type": "application/json", ...options.headers },
  });
  const body = await response.json();
  if (!response.ok) throw new Error(`${body.code ?? response.status}: ${body.message ?? "Request failed"}`);
  return body;
}
function renderQueue(requests, { append }) {
  const list = byId("pending");
  if (!append) list.replaceChildren();
  for (const receipt of requests) {
    const li = document.createElement("li"), button = document.createElement("button");
    button.className = "request"; button.textContent = receipt.request_id;
    const digest = document.createElement("small"); digest.textContent = receipt.action_sha256.slice(0, 20) + "…";
    button.append(digest); button.addEventListener("click", () => show(receipt.request_id).catch(showError));
    li.append(button); list.append(li);
  }
}
function showEmpty(message) {
  const li = document.createElement("li"); li.className = "empty"; li.textContent = message;
  byId("pending").append(li);
}
function queueControls() {
  const more = byId("more"), note = byId("queue-note");
  more.hidden = !nextCursor || loadingQueue;
  note.hidden = true; note.textContent = "";
}
// A request owns its cleanup: a superseded response must never clear the lock,
// controls, count or continuation state that now belong to a newer request.
const requestOwnsQueue = (token, generation) =>
  token === queueRequest && generation === queueGeneration && Boolean(credential);
async function loadPage({ append }) {
  if (!credential || loadingQueue) return;
  const generation = queueGeneration;
  const token = ++queueRequest;
  loadingQueue = true; queueControls();
  try {
    const query = new URLSearchParams({ limit: String(PAGE_LIMIT) });
    if (append && nextCursor) query.set("after", nextCursor);
    const page = await api(`/v1/reviews?${query.toString()}`);
    if (!requestOwnsQueue(token, generation)) return; // A newer refresh/connect won.
    nextCursor = page.next_cursor;
    loadedCount += page.items.length;
    renderQueue(page.items, { append });
    if (!page.items.length) {
      showEmpty(
        page.next_cursor
          ? "This scanned page contained no reviews you can access. Load more to check later reviews."
          : "No pending reviews in your authorized queue."
      );
    }
    const more = nextCursor ? "; more reviews may follow" : "; queue fully loaded";
    status(`${loadedCount} pending review${loadedCount === 1 ? "" : "s"} loaded${more}.`);
  } catch (error) {
    // Publish a failure only while this exact request still owns the queue; a
    // superseded failure must not overwrite a newer session's status.
    if (requestOwnsQueue(token, generation)) throw error;
    return;
  } finally {
    if (requestOwnsQueue(token, generation)) { loadingQueue = false; queueControls(); }
  }
}
async function refresh() {
  queueGeneration += 1; queueRequest += 1; nextCursor = null; loadedCount = 0; loadingQueue = false;
  byId("pending").replaceChildren(); byId("more").hidden = true;
  await loadPage({ append: false });
}
async function loadMore() {
  if (!nextCursor) return;
  await loadPage({ append: true });
}
function showError(error) { status(error.message); }
async function show(id) {
  current = await api(`/v1/actions/${encodeURIComponent(id)}/detail`);
  const { action, receipt } = current;
  byId("selection-hint").hidden = true; byId("review-content").hidden = false;
  byId("action-state").textContent = receipt.state.toUpperCase();
  const summary = byId("summary"); summary.replaceChildren();
  const values = { Request: action.request_id, Operation: action.action_kind,
    Destination: `${action.target_environment} / ${action.target_id}`, "Expected revision": action.expected_target_revision ?? "None",
    "Action SHA-256": receipt.action_sha256, "Candidate SHA-256": action.candidate_sha256 ?? "None",
    "Review deadline": action.review_deadline ?? "No deadline", "Policy reason": current.policy_reason, Provider: current.provider_id,
    Project: current.resource_binding?.project_id ?? "Host-resolved resource",
    "Resource class": current.resource_binding?.resource_class ?? "Host-resolved resource" };
  for (const [name, value] of Object.entries(values)) {
    const dt = document.createElement("dt"), dd = document.createElement("dd"); dt.textContent = name; dd.textContent = value; summary.append(dt, dd);
  }
  byId("action-json").textContent = JSON.stringify(action, null, 2);
  byId("evidence-json").textContent = JSON.stringify(current.evidence_pins, null, 2);
  byId("evidence-items").replaceChildren(); byId("evidence-content").hidden = true;
  byId("evidence-content").textContent = "";
  for (const artifact of action.evidence) {
    const button = document.createElement("button"); button.className = "secondary"; button.type = "button";
    button.textContent = `Inspect ${artifact.artifact_id}`;
    button.addEventListener("click", async () => {
      try {
        const content = await api(`/v1/actions/${encodeURIComponent(action.request_id)}/evidence/${encodeURIComponent(artifact.artifact_id)}`);
        if (current?.action.request_id !== action.request_id) return;
        byId("evidence-content").textContent = content.content_utf8; byId("evidence-content").hidden = false;
        status("Evidence bytes verified against the retained SHA-256 digest and length.");
      } catch (error) { showError(error); }
    });
    byId("evidence-items").append(button);
  }
  byId("decision").reset(); byId("decision").hidden = receipt.state !== "pending";
  status("Loaded retained action and current review revision.");
}
byId("connect").addEventListener("submit", async (event) => {
  event.preventDefault();
  const token = byId("token").value.trim(); byId("token").value = "";
  const session = ++connectSession;
  // A newer connect or disconnect supersedes this attempt entirely.
  const ownsSession = () => session === connectSession && credential === token;
  credential = token;
  try {
    await refresh();
    if (!ownsSession()) return;
    if (window.location.pathname.startsWith("/review/")) {
      await show(decodeURIComponent(window.location.pathname.slice("/review/".length)));
    }
  } catch (error) {
    if (!ownsSession()) return; // A stale failure never clears a newer login.
    credential = ""; showError(error);
  }
});
byId("disconnect").addEventListener("click", () => {
  credential = ""; current = null; connectSession += 1; queueGeneration += 1; queueRequest += 1;
  nextCursor = null; loadedCount = 0; loadingQueue = false;
  byId("token").value = ""; byId("pending").replaceChildren(); byId("more").hidden = true;
  byId("queue-note").hidden = true; byId("queue-note").textContent = "";
  byId("review-content").hidden = true; byId("action-json").textContent = ""; byId("evidence-json").textContent = "";
  byId("evidence-content").textContent = ""; byId("evidence-items").replaceChildren();
  byId("summary").replaceChildren(); byId("selection-hint").hidden = false; status("Disconnected. Credential and action view cleared.");
});
byId("refresh").addEventListener("click", () => refresh().catch(showError));
byId("more").addEventListener("click", () => loadMore().catch(showError));
byId("decision").addEventListener("submit", async (event) => {
  event.preventDefault(); if (!current || !event.submitter) return;
  const { receipt } = current; const buttons = [...byId("decision").querySelectorAll("button")]; buttons.forEach((b) => { b.disabled = true; });
  try {
    await api(`/v1/actions/${encodeURIComponent(receipt.request_id)}/decision`, { method: "POST", body: JSON.stringify({
      action_sha256: receipt.action_sha256, expected_revision: receipt.revision, decision: event.submitter.value,
      reason: byId("reason").value,
    }) });
    await show(receipt.request_id); await refresh(); status("Immutable decision recorded. Execution still requires current permission and a claim.");
  } catch (error) { showError(error); } finally { buttons.forEach((b) => { b.disabled = false; }); }
});
