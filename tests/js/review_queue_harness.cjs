"use strict";
// Executable behavior harness for the reviewer queue concurrency rules.
// Loads the real ui/app.js in a VM with a minimal DOM and controlled fetch
// completion order, then prints observable results as JSON.
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

class Element {
  constructor(tag) {
    this.tag = tag;
    this.hidden = false;
    this.textContent = "";
    this.value = "";
    this.disabled = false;
    this.children = [];
    this.handlers = {};
  }
  addEventListener(type, fn) { (this.handlers[type] = this.handlers[type] || []).push(fn); }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; }
  appendChild(node) { this.children.push(node); }
  querySelectorAll() { return []; }
  reset() {}
  async fire(type, event = {}) {
    const base = { preventDefault() {}, submitter: null, ...event };
    for (const handler of this.handlers[type] || []) await handler(base);
  }
}

function createHarness(appSource) {
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, new Element(id === "pending" ? "ul" : "div"));
    return elements.get(id);
  };
  const requests = [];

  const document = {
    getElementById: (id) => element(id),
    createElement: (tag) => new Element(tag),
  };
  const window = { location: { pathname: "/review" } };
  const context = {
    document,
    window,
    URLSearchParams,
    console,
    fetch: (url) => {
      let resolve, reject;
      const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
      requests.push({ url, resolve, reject });
      return promise;
    },
  };
  vm.createContext(context);
  vm.runInContext(appSource, context, { filename: "ui/app.js" });

  const pendingList = () => element("pending").children;
  const reviewIds = () =>
    pendingList()
      .filter((li) => li.children.length > 0)
      .map((li) => li.children[0].textContent);
  const statusText = () => element("status").textContent;
  const moreVisible = () => !element("more").hidden;

  const flush = () => new Promise((r) => setImmediate(r));

  async function resolve(index, body) {
    requests[index].resolve({ ok: true, json: async () => body });
    await flush();
    await flush();
  }

  async function reject(index, message) {
    requests[index].reject(new Error(message));
    await flush();
    await flush();
  }

  async function connect(token = "reviewer-token") {
    element("token").value = token;
    // The handler awaits its first network response; keep the promise and flush.
    element("connect").fire("submit");
    await flush();
  }

  return {
    requests,
    resolve,
    reject,
    connect,
    reviewIds,
    statusText,
    moreVisible,
    element,
    flush,
  };
}

async function duplicateContinuationScenario() {
  const h = createHarness(fs.readFileSync(path.join(__dirname, "../../src/continuum_authorization/ui/app.js"), "utf8"));
  await h.connect();                                  // request 0: initial page (stale A)
  h.element("refresh").fire("click");                 // request 1: refresh (B)
  await h.flush();
  await h.resolve(1, {
    items: [{ request_id: "review-b", action_sha256: "a".repeat(64) }],
    next_cursor: "cursor-1",
    scanned: 1,
  });
  h.element("more").fire("click");                    // request 2: continuation (C), pending
  await h.flush();
  const cursorBefore = h.requests.filter((r) => r.url.includes("after=cursor-1")).length;
  // Stale A resolves after C started: its cleanup must not release C's lock.
  await h.resolve(0, { items: [], next_cursor: null, scanned: 0 });
  h.element("more").fire("click");                    // must not start request 3
  await h.flush();
  const duplicatesWhilePending = h.requests.filter((r) => r.url.includes("after=cursor-1")).length;
  await h.resolve(2, {
    items: [{ request_id: "review-c", action_sha256: "b".repeat(64) }],
    next_cursor: null,
    scanned: 1,
  });
  const idsAfter = h.reviewIds();
  h.element("more").fire("click");                    // exhausted: no continuation
  await h.flush();
  return {
    scenario: "duplicateContinuation",
    cursorRequestsWhileOnePending: cursorBefore,
    cursorRequestsAfterStaleResolution: duplicatesWhilePending,
    totalRequests: h.requests.length,
    renderedReviewIds: idsAfter,
    moreVisibleAfterExhaustion: h.moreVisible(),
  };
}

async function staleSuccessCannotAppendScenario() {
  const h = createHarness(fs.readFileSync(path.join(__dirname, "../../src/continuum_authorization/ui/app.js"), "utf8"));
  await h.connect();                                  // request 0 (A)
  h.element("refresh").fire("click");                 // request 1 (B)
  await h.flush();
  await h.resolve(1, {
    items: [{ request_id: "review-b", action_sha256: "a".repeat(64) }],
    next_cursor: "cursor-b",
    scanned: 1,
  });
  // A stale empty-scan page must not append or clear the continuation state.
  await h.resolve(0, { items: [], next_cursor: "cursor-a", scanned: 5 });
  return {
    scenario: "staleSuccess",
    renderedReviewIds: h.reviewIds(),
    status: h.statusText(),
    moreVisible: h.moreVisible(),
  };
}

async function disconnectResetScenario() {
  const h = createHarness(fs.readFileSync(path.join(__dirname, "../../src/continuum_authorization/ui/app.js"), "utf8"));
  await h.connect();
  h.element("refresh").fire("click");
  await h.flush();
  await h.resolve(1, {
    items: [{ request_id: "review-b", action_sha256: "a".repeat(64) }],
    next_cursor: "cursor-1",
    scanned: 1,
  });
  h.element("disconnect").fire("click");
  await h.flush();
  const beforeReconnect = {
    moreVisible: h.moreVisible(),
    renderedReviewIds: h.reviewIds(),
  };
  await h.connect();                                  // must restart from the first page
  await h.flush();
  const lastUrl = h.requests[h.requests.length - 1].url;
  return {
    scenario: "disconnectReset",
    afterDisconnect: beforeReconnect,
    reconnectUrl: lastUrl,
  };
}

async function staleConnectFailureScenario() {
  const h = createHarness(fs.readFileSync(path.join(__dirname, "../../src/continuum_authorization/ui/app.js"), "utf8"));
  await h.connect("token-A");                        // request 0: connect A (pending)
  await h.connect("token-B");                        // request 1: connect B
  await h.resolve(1, {
    items: [{ request_id: "review-b", action_sha256: "a".repeat(64) }],
    next_cursor: "cursor-b",
    scanned: 1,
  });
  await h.reject(0, "old request A failed");        // stale connect failure
  h.element("more").fire("click");                   // B's session must stay usable
  await h.flush();
  return {
    scenario: "staleConnectFailure",
    renderedReviewIds: h.reviewIds(),
    statusAfterStaleFailure: h.statusText(),
    continuationStillAvailable: h.moreVisible(),
    continuationRequested: h.requests.some((r) => r.url.includes("after=cursor-b")),
  };
}

async function failureAfterReconnectScenario() {
  const h = createHarness(fs.readFileSync(path.join(__dirname, "../../src/continuum_authorization/ui/app.js"), "utf8"));
  await h.connect("token-A");                        // request 0 (A), left pending
  h.element("disconnect").fire("click");
  await h.flush();
  await h.connect("token-B");                        // request 1: new session
  await h.resolve(1, {
    items: [{ request_id: "review-b", action_sha256: "a".repeat(64) }],
    next_cursor: null,
    scanned: 1,
  });
  await h.reject(0, "stale request A failed");      // old session failure
  return {
    scenario: "failureAfterReconnect",
    renderedReviewIds: h.reviewIds(),
    statusAfterStaleFailure: h.statusText(),
  };
}

async function staleContinuationFailureScenario() {
  const h = createHarness(fs.readFileSync(path.join(__dirname, "../../src/continuum_authorization/ui/app.js"), "utf8"));
  await h.connect("token-A");
  h.element("refresh").fire("click");                // request 1 (B)
  await h.flush();
  await h.resolve(1, {
    items: [{ request_id: "review-b", action_sha256: "a".repeat(64) }],
    next_cursor: "cursor-1",
    scanned: 1,
  });
  h.element("more").fire("click");                   // request 2 (C), pending
  await h.flush();
  // A stale refresh failure must not alter the active continuation's state.
  await h.reject(0, "stale refresh failed");
  const cursorRequests = h.requests.filter((r) => r.url.includes("after=cursor-1")).length;
  const statusBefore = h.statusText();
  await h.resolve(2, {
    items: [{ request_id: "review-c", action_sha256: "b".repeat(64) }],
    next_cursor: null,
    scanned: 1,
  });
  return {
    scenario: "staleContinuationFailure",
    cursorRequestsWhilePending: cursorRequests,
    statusAfterStaleFailure: statusBefore,
    renderedReviewIds: h.reviewIds(),
    moreVisibleAfterExhaustion: h.moreVisible(),
  };
}

async function currentFailureStaysVisibleScenario() {
  const h = createHarness(fs.readFileSync(path.join(__dirname, "../../src/continuum_authorization/ui/app.js"), "utf8"));
  await h.connect("token-A");
  await h.reject(0, "current refresh failed");
  return {
    scenario: "currentFailureVisible",
    status: h.statusText(),
  };
}

(async () => {
  const results = [
    await duplicateContinuationScenario(),
    await staleSuccessCannotAppendScenario(),
    await disconnectResetScenario(),
    await staleConnectFailureScenario(),
    await failureAfterReconnectScenario(),
    await staleContinuationFailureScenario(),
    await currentFailureStaysVisibleScenario(),
  ];
  process.stdout.write(JSON.stringify(results));
})().catch((error) => {
  process.stderr.write(String(error && error.stack ? error.stack : error));
  process.exit(1);
});
