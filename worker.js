// Gradexia push worker (Node 20, GitHub Actions).
// Polls Firestore through REST and sends FCM v1 pushes, so chat messages and
// announcements reach devices when the app is closed. No Blaze plan needed.
// Secret: FIREBASE_SERVICE_ACCOUNT (service account JSON), read from env.

const crypto = require("node:crypto");

const MAX_CALLS = 400; // safety cap of Firestore calls per poll
const RETENTION_DAYS = Number(process.env.RETENTION_DAYS || 3); // chat messages older than this are deleted
const PRUNE_EVERY_MS = 30 * 60 * 1000; // run the prune at most every 30 minutes
const PRUNE_BATCH = 300;
const POLL_SECONDS = Number(process.env.POLL_SECONDS || 60);
const LOOP_SECONDS = Number(process.env.LOOP_SECONDS || 0);

// ---------- auth ----------
const b64url = (buf) => Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const enc = (o) => b64url(JSON.stringify(o));

async function getAccessToken(sa) {
  const now = Math.floor(Date.now() / 1000);
  const head = enc({ alg: "RS256", typ: "JWT" });
  const claim = enc({
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase.messaging",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3500,
  });
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(`${head}.${claim}`);
  const sig = signer.sign(sa.private_key);
  const assertion = `${head}.${claim}.${b64url(sig)}`;
  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: `grant_type=${encodeURIComponent("urn:ietf:params:oauth:grant-type:jwt-bearer")}&assertion=${assertion}`,
  });
  const j = await res.json();
  if (!j.access_token) throw new Error("token error " + JSON.stringify(j).slice(0, 200));
  return j.access_token;
}

// ---------- Firestore REST helpers ----------
function ctxOf(sa, token) {
  const project = sa.project_id;
  const base = `https://firestore.googleapis.com/v1/projects/${project}/databases/(default)/documents`;
  const budget = { n: 0 };
  const headers = { authorization: `Bearer ${token}`, "content-type": "application/json" };
  const call = async (url, init = {}) => {
    if (budget.n >= MAX_CALLS) throw new Error("call budget used");
    budget.n++;
    const res = await fetch(url, { ...init, headers });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch {}
    return { ok: res.ok, status: res.status, json, text };
  };
  return { project, base, call, budget, headers };
}

const val = (f) => {
  if (!f) return undefined;
  if ("stringValue" in f) return f.stringValue;
  if ("integerValue" in f) return Number(f.integerValue);
  if ("timestampValue" in f) return Date.parse(f.timestampValue);
  if ("booleanValue" in f) return f.booleanValue;
  if ("arrayValue" in f) return (f.arrayValue.values ?? []).map(val);
  if ("nullValue" in f) return null;
  return undefined;
};
const fieldsOf = (doc) => Object.fromEntries(Object.entries(doc.fields ?? {}).map(([k, v]) => [k, val(v)]));
const idOf = (doc) => doc.name.split("/").pop();

async function runQuery(c, parentPath, structuredQuery) {
  const url = `${c.base}${parentPath ? "/" + parentPath : ""}:runQuery`;
  const r = await c.call(url, { method: "POST", body: JSON.stringify({ structuredQuery }) });
  if (!r.ok) throw new Error(`runQuery ${parentPath || "(root)"} ${r.status} ${r.text.slice(0, 400)}`);
  return (r.json ?? []).filter((x) => x.document).map((x) => x.document);
}

// Tokens straight from a users query: one read per user, no second lookup.
function tokensFromUserDocs(docs, skipUid) {
  const map = new Map(); // token -> uid
  for (const d of docs) {
    const uid = idOf(d);
    if (uid === skipUid) continue;
    const tokens = fieldsOf(d).fcmTokens;
    if (Array.isArray(tokens)) tokens.forEach((t) => typeof t === "string" && t && map.set(t, uid));
  }
  return map;
}

async function getUserTokens(c, uids) {
  const map = new Map(); // token -> uid
  const unique = [...new Set(uids)].filter(Boolean);
  for (let i = 0; i < unique.length; i += 100) {
    const names = unique.slice(i, i + 100).map((u) => `projects/${c.project}/databases/(default)/documents/users/${u}`);
    const r = await c.call(`${c.base}:batchGet`, {
      method: "POST",
      body: JSON.stringify({ documents: names, mask: { fieldPaths: ["fcmTokens"] } }),
    });
    (r.json ?? []).forEach((x) => {
      if (!x.found) return;
      const tokens = fieldsOf(x.found).fcmTokens;
      if (Array.isArray(tokens)) tokens.forEach((t) => typeof t === "string" && t && map.set(t, idOf(x.found)));
    });
  }
  return map;
}

async function removeToken(c, uid, token) {
  const name = `projects/${c.project}/databases/(default)/documents/users/${uid}`;
  await c.call(`${c.base}:commit`, {
    method: "POST",
    body: JSON.stringify({
      writes: [{
        transform: {
          document: name,
          fieldTransforms: [{ fieldPath: "fcmTokens", removeAllFromArray: { values: [{ stringValue: token }] } }],
        },
      }],
    }),
  });
}

// ---------- FCM v1 ----------
// FCM calls are not Firestore reads, so they do not use the call budget.
// They go out 20 at a time, which keeps an announcement to ~1000 students
// to a few seconds instead of minutes.
const FCM_PARALLEL = 20;

async function sendOne(c, token, { title, body, data }) {
  const res = await fetch(`https://fcm.googleapis.com/v1/projects/${c.project}/messages:send`, {
    method: "POST",
    headers: c.headers,
    body: JSON.stringify({
      message: {
        token,
        notification: { title, body },
        data: Object.fromEntries(Object.entries(data ?? {}).map(([k, v]) => [k, String(v)])),
        android: { priority: "HIGH", notification: { channel_id: "gradexia_default_channel" } },
      },
    }),
  });
  if (res.ok) return { ok: true };
  const t = await res.text();
  return { ok: false, status: res.status, text: t.slice(0, 160), dead: res.status === 404 || t.includes("UNREGISTERED") || t.includes("INVALID_ARGUMENT") };
}

async function sendTo(c, tokenToUid, tokens, payload) {
  let sent = 0;
  const errors = [];
  for (let i = 0; i < tokens.length; i += FCM_PARALLEL) {
    const chunk = tokens.slice(i, i + FCM_PARALLEL);
    const results = await Promise.all(chunk.map((t) => sendOne(c, t, payload).catch((e) => ({ ok: false, status: 0, text: String(e.message).slice(0, 100) }))));
    for (let k = 0; k < results.length; k++) {
      const r = results[k];
      if (r.ok) { sent++; continue; }
      if (errors.length < 5) errors.push(`${r.status}:${r.text}`);
      if (r.dead) {
        const uid = tokenToUid.get(chunk[k]);
        if (uid && c.budget.n < MAX_CALLS) await removeToken(c, uid, chunk[k]).catch(() => {});
      }
    }
  }
  return { sent, done: true, errors };
}

const short = (s) => {
  const t = String(s ?? "");
  return t.length > 120 ? t.slice(0, 117) + "..." : t;
};

async function pushToMap(c, map, payload) {
  const out = await sendTo(c, map, [...map.keys()], payload);
  return { tokens: map.size, sent: out.sent, errors: out.errors };
}

// ---------- state (kept in memory; Firestore is read only at start) ----------
const state = { loaded: false, lastMessageMs: 0, lastAnnouncementMs: 0, lastPruneAt: 0 };
let cachedToken = { value: null, at: 0 };

async function saveState(c, fields) {
  const body = {};
  const mask = [];
  for (const [k, v] of Object.entries(fields)) {
    body[k] = { integerValue: String(v) };
    mask.push("updateMask.fieldPaths=" + k);
  }
  await c.call(`${c.base}/push_server/state?${mask.join("&")}`, {
    method: "PATCH",
    body: JSON.stringify({ fields: body }),
  });
}

async function loadState(c) {
  const st = await c.call(`${c.base}/push_server/state`);
  if (!st.ok && st.status === 429) throw new Error("firestore quota/rate limited (429)");
  if (!st.ok && st.status !== 404) throw new Error(`state read ${st.status}`);
  const f = st.ok ? fieldsOf(st.json) : {};
  if (Number.isFinite(Number(f.lastMessageMs)) && f.lastMessageMs) state.lastMessageMs = Number(f.lastMessageMs);
  else {
    state.lastMessageMs = Date.now();
    await saveState(c, { lastMessageMs: state.lastMessageMs });
    console.log("initialised message cursor");
  }
  state.lastAnnouncementMs = Number(f.lastAnnouncementMs) || 0;
  state.loaded = true;
}

// ---------- main ----------
async function run() {
  const sa = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
  if (!cachedToken.value || Date.now() - cachedToken.at > 3000 * 1000) {
    cachedToken = { value: await getAccessToken(sa), at: Date.now() };
  }
  const c = ctxOf(sa, cachedToken.value);
  if (!state.loaded) await loadState(c);

  // ----- new chat messages: ONE collection-group query for every room -----
  // (1 read when nothing is new). Needs a collection-group index on
  // `messages.createdAt` (see README).
  const cursorIso = new Date(state.lastMessageMs).toISOString();
  const docs = await runQuery(c, "", {
    from: [{ collectionId: "messages", allDescendants: true }],
    where: { fieldFilter: { field: { fieldPath: "createdAt" }, op: "GREATER_THAN", value: { timestampValue: cursorIso } } },
    orderBy: [{ field: { fieldPath: "createdAt" }, direction: "ASCENDING" }],
    limit: 100,
  });
  if (docs.length) console.log(`new messages: ${docs.length}`);
  let newCursor = state.lastMessageMs;
  for (const d of docs) {
    // name = .../documents/{staff_chat|project_chats}/{roomId}/messages/{id}
    const parts = d.name.split("/documents/")[1].split("/");
    const coll = parts[0];
    const roomId = parts[1];
    const m = fieldsOf(d);
    try {
      let r = null;
      if (coll === "staff_chat") r = await staffPush(c, m);
      else if (coll === "project_chats") r = await projectPush(c, roomId, m);
      if (r) console.log(`pushed ${coll}/${roomId} msg=${idOf(d)} tokens=${r.tokens} sent=${r.sent} errors=${JSON.stringify(r.errors)}`);
    } catch (e) {
      console.error("push failed", coll, roomId, e.message);
    }
    newCursor = Math.max(newCursor, m.createdAt ?? 0);
    if (c.budget.n >= MAX_CALLS - 10) break;
  }
  if (newCursor > state.lastMessageMs) {
    state.lastMessageMs = newCursor;
    await saveState(c, { lastMessageMs: newCursor });
  }

  // ----- announcements newer than the announcement cursor -----
  if (c.budget.n < MAX_CALLS - 10) await announcements(c);

  // ----- delete chat messages older than RETENTION_DAYS -----
  if (c.budget.n < MAX_CALLS - 10) await prune(c);

  console.log("done, calls used", c.budget.n);
}

const staffCache = { at: 0, docs: [] };
async function staffPush(c, m) {
  if (Date.now() - staffCache.at > 120 * 1000) {
    staffCache.docs = await runQuery(c, "", {
      from: [{ collectionId: "users" }],
      select: { fields: [{ fieldPath: "fcmTokens" }] },
      where: { fieldFilter: { field: { fieldPath: "role" }, op: "IN", value: { arrayValue: { values: [{ stringValue: "professor" }, { stringValue: "assistant" }] } } } },
    });
    staffCache.at = Date.now();
  }
  const map = tokensFromUserDocs(staffCache.docs, m.senderUid);
  return pushToMap(c, map, {
    title: `رسالة جديدة من ${m.senderName}`,
    body: short(m.text),
    data: { type: "staff_chat" },
  });
}

async function projectPush(c, proposalId, m) {
  const r = await c.call(`${c.base}/project_proposals/${proposalId}`);
  if (!r.ok) return { tokens: 0, sent: 0, errors: ["proposal not readable"] };
  const p = fieldsOf(r.json);
  const uids = new Set(Array.isArray(p.memberUids) ? p.memberUids : []);
  if (p.supervisorUid) uids.add(p.supervisorUid);
  uids.delete(m.senderUid);
  const map = await getUserTokens(c, [...uids]);
  return pushToMap(c, map, {
    title: `رسالة جديدة من ${m.senderName}`,
    body: short(m.text),
    data: { type: "project_chat", proposalId },
  });
}

// Announcements: admin/professor creates a doc in `announcements`
// {title, body, audience, createdBy, createdByName, createdAt}. Only those newer
// than the saved announcement cursor are read (1 read when nothing is new), each
// is pushed once, and the cursor moves past it.
async function announcements(c) {
  const cursorIso = new Date(state.lastAnnouncementMs).toISOString();
  const docs = await runQuery(c, "", {
    from: [{ collectionId: "announcements" }],
    where: { fieldFilter: { field: { fieldPath: "createdAt" }, op: "GREATER_THAN", value: { timestampValue: cursorIso } } },
    orderBy: [{ field: { fieldPath: "createdAt" }, direction: "ASCENDING" }],
    limit: 10,
  });
  for (const d of docs) {
    const a = fieldsOf(d);
    const docPath = `${c.base}/announcements/${idOf(d)}`;
    const done = async () => {
      state.lastAnnouncementMs = Math.max(state.lastAnnouncementMs, a.createdAt ?? 0);
      await saveState(c, { lastAnnouncementMs: state.lastAnnouncementMs });
    };
    if (a.pushedAt) { await done(); continue; } // already sent by the older worker
    const sender = await c.call(`${c.base}/users/${a.createdBy ?? "-"}`);
    const role = sender.ok ? fieldsOf(sender.json).role : null;
    if (!["admin", "professor"].includes(role)) {
      await c.call(`${docPath}?updateMask.fieldPaths=pushedAt&updateMask.fieldPaths=rejected`, {
        method: "PATCH",
        body: JSON.stringify({ fields: { pushedAt: { timestampValue: new Date().toISOString() }, rejected: { booleanValue: true } } }),
      });
      await done();
      continue;
    }
    const audience = ["all", "student", "professor", "assistant", "teamLeader"].includes(a.audience) ? a.audience : "all";
    const q = { from: [{ collectionId: "users" }], select: { fields: [{ fieldPath: "fcmTokens" }] } };
    if (audience !== "all") {
      q.where = { fieldFilter: { field: { fieldPath: "role" }, op: "EQUAL", value: { stringValue: audience } } };
    }
    const users = await runQuery(c, "", q); // one read per user, once per announcement
    const map = tokensFromUserDocs(users, a.createdBy);
    const out = await pushToMap(c, map, { title: short(a.title), body: short(a.body), data: { type: "announcement" } });
    await c.call(`${docPath}?updateMask.fieldPaths=pushedAt`, {
      method: "PATCH",
      body: JSON.stringify({ fields: { pushedAt: { timestampValue: new Date().toISOString() } } }),
    });
    await done();
    console.log("announcement", idOf(d), "tokens", out.tokens, "sent", out.sent);
  }
}

// Chat history is kept for RETENTION_DAYS; older messages are deleted here
// (the service account bypasses security rules, so no rules change is needed).
// It runs at most every 30 minutes and deletes up to PRUNE_BATCH per pass.
async function prune(c) {
  if (Date.now() - state.lastPruneAt < PRUNE_EVERY_MS) return;
  state.lastPruneAt = Date.now();
  const cutoff = new Date(Date.now() - RETENTION_DAYS * 24 * 3600 * 1000).toISOString();
  const old = await runQuery(c, "", {
    from: [{ collectionId: "messages", allDescendants: true }],
    select: { fields: [{ fieldPath: "createdAt" }] },
    where: { fieldFilter: { field: { fieldPath: "createdAt" }, op: "LESS_THAN", value: { timestampValue: cutoff } } },
    orderBy: [{ field: { fieldPath: "createdAt" }, direction: "ASCENDING" }],
    limit: PRUNE_BATCH,
  });
  if (!old.length) return;
  const r = await c.call(`${c.base}:commit`, {
    method: "POST",
    body: JSON.stringify({ writes: old.map((d) => ({ delete: d.name })) }),
  });
  console.log(`pruned ${old.length} messages older than ${RETENTION_DAYS} days`, r.ok ? "ok" : `failed ${r.status} ${r.text.slice(0, 200)}`);
  if (r.ok && old.length >= PRUNE_BATCH) state.lastPruneAt = 0; // more waiting: continue next poll
}

// ---------- entry ----------
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// GitHub scheduled workflows do not fire reliably for this repository, so the
// worker starts the next run itself just before this one ends. Needs a
// fine-grained token with Actions: write on this repo, stored as the
// GH_DISPATCH_TOKEN secret.
async function redispatch() {
  const token = process.env.GH_DISPATCH_TOKEN;
  if (!token) {
    console.log("GH_DISPATCH_TOKEN not set; the next run will not be started automatically.");
    return;
  }
  try {
    const res = await fetch(
      "https://api.github.com/repos/ahmedAi-cloud/gradexia-push/actions/workflows/push.yml/dispatches",
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          accept: "application/vnd.github+json",
          "content-type": "application/json",
          "user-agent": "gradexia-push-worker",
        },
        body: JSON.stringify({ ref: "main" }),
      },
    );
    console.log("redispatch status", res.status);
  } catch (e) {
    console.error("redispatch failed", e.message);
  }
}

(async () => {
  if (!process.env.FIREBASE_SERVICE_ACCOUNT) {
    // Nothing to do until the repository secret is added. Exit cleanly so the
    // scheduled run does not fail and send failure emails.
    console.log("FIREBASE_SERVICE_ACCOUNT is not set yet; skipping this run.");
    return;
  }
  const until = LOOP_SECONDS > 0 ? Date.now() + LOOP_SECONDS * 1000 : 0;
  let backoff = 0;
  for (;;) {
    try {
      await run();
      backoff = 0;
    } catch (e) {
      const msg = e && e.message ? e.message : String(e);
      console.error("run failed:", msg);
      // Quota exhausted: back off instead of retrying every minute.
      backoff = msg.includes("429") ? 600 : 120;
    }
    const wait = POLL_SECONDS * 1000 + backoff * 1000;
    if (!until || Date.now() + wait >= until) break;
    await sleep(wait);
  }
  await redispatch();
})();


