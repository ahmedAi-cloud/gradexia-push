// Gradexia push worker (Node 20, GitHub Actions).
// Polls Firestore through REST and sends FCM v1 pushes, so chat messages and
// announcements reach devices when the app is closed. No Blaze plan needed.
// Secret: FIREBASE_SERVICE_ACCOUNT (service account JSON), read from env.

const crypto = require("node:crypto");

const MAX_CALLS = 400; // safety cap per run
const POLL_SECONDS = Number(process.env.POLL_SECONDS || 20);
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
  if (!r.ok) throw new Error(`runQuery ${parentPath} ${r.status} ${r.text.slice(0, 200)}`);
  return (r.json ?? []).filter((x) => x.document).map((x) => x.document);
}

async function listPhantomIds(c, collection) {
  const ids = [];
  let pageToken = "";
  do {
    const r = await c.call(`${c.base}/${collection}?showMissing=true&pageSize=100&mask.fieldPaths=__name__${pageToken ? "&pageToken=" + pageToken : ""}`);
    if (!r.ok) throw new Error(`list ${collection} ${r.status}`);
    (r.json.documents ?? []).forEach((d) => ids.push(idOf(d)));
    pageToken = r.json.nextPageToken ?? "";
  } while (pageToken);
  return ids;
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
async function sendTo(c, tokenToUid, tokens, { title, body, data }) {
  let sent = 0;
  const errors = [];
  for (const token of tokens) {
    if (c.budget.n >= MAX_CALLS) return { sent, done: false };
    c.budget.n++;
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
    if (res.ok) sent++;
    else {
      const t = await res.text();
      errors.push(`${res.status}:${t.slice(0, 160)}`);
      if (res.status === 404 || t.includes("UNREGISTERED") || t.includes("INVALID_ARGUMENT")) {
        const uid = tokenToUid.get(token);
        if (uid && c.budget.n < MAX_CALLS) await removeToken(c, uid, token).catch(() => {});
      }
    }
  }
  return { sent, done: true, errors };
}

const short = (s) => {
  const t = String(s ?? "");
  return t.length > 120 ? t.slice(0, 117) + "..." : t;
};

async function pushToUids(c, uids, payload) {
  const map = await getUserTokens(c, uids);
  const out = await sendTo(c, map, [...map.keys()], payload);
  return { uids: uids.length, tokens: map.size, sent: out.sent, errors: out.errors };
}

// ---------- main ----------
async function run() {
  const sa = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
  const token = await getAccessToken(sa);
  const c = ctxOf(sa, token);

  const stateUrl = `${c.base}/push_server/state`;
  const st = await c.call(stateUrl);
  let cursor = st.ok ? Number(fieldsOf(st.json).lastMessageMs) : NaN;
  const nowMs = Date.now();
  if (!Number.isFinite(cursor)) {
    await saveCursor(c, nowMs);
    console.log("initialised cursor");
    cursor = nowMs;
  }

  // ----- chat messages -----
  const rooms = [];
  (await listPhantomIds(c, "staff_chat")).forEach((id) => rooms.push(["staff_chat", id]));
  (await listPhantomIds(c, "project_chats")).forEach((id) => rooms.push(["project_chats", id]));
  console.log("rooms:", rooms.map(([coll, id]) => `${coll}/${id}`).join(", ") || "(none)");

  // Diagnostic: how many users have registered a device token.
  try {
    const u = await c.call(`${c.base}/users?pageSize=200&mask.fieldPaths=fcmTokens&mask.fieldPaths=role`);
    const users = u.json && u.json.documents ? u.json.documents : [];
    const withTokens = users.filter((d) => {
      const t = fieldsOf(d).fcmTokens;
      return Array.isArray(t) && t.filter(Boolean).length > 0;
    });
    console.log(`users scanned=${users.length} with_tokens=${withTokens.length} roles=${JSON.stringify([...new Set(users.map((d) => fieldsOf(d).role))])}`);
  } catch (e) {
    console.error("token scan failed", e.message);
  }

  let newCursor = cursor;
  const cursorIso = new Date(cursor).toISOString();
  for (const [coll, id] of rooms) {
    if (c.budget.n >= MAX_CALLS - 6) break;
    const docs = await runQuery(c, `${coll}/${id}`, {
      from: [{ collectionId: "messages" }],
      where: { fieldFilter: { field: { fieldPath: "createdAt" }, op: "GREATER_THAN", value: { timestampValue: cursorIso } } },
      orderBy: [{ field: { fieldPath: "createdAt" }, direction: "ASCENDING" }],
      limit: 20,
    });
    if (docs.length) console.log(`new messages in ${coll}/${id}: ${docs.length}`);
    for (const d of docs) {
      const m = fieldsOf(d);
      newCursor = Math.max(newCursor, m.createdAt ?? 0);
      try {
        const r = coll === "staff_chat" ? await staffPush(c, m) : await projectPush(c, id, m);
        console.log(`pushed ${coll}/${id} msg=${idOf(d)} from=${m.senderUid} recipients=${r.uids} tokens=${r.tokens} sent=${r.sent} errors=${JSON.stringify(r.errors)}`);
      } catch (e) {
        console.error("push failed", coll, id, e.message);
      }
    }
  }
  if (newCursor > cursor) await saveCursor(c, newCursor);

  // ----- announcements -----
  if (c.budget.n < MAX_CALLS - 8) await announcements(c);
  console.log("done, calls used", c.budget.n);
}

async function saveCursor(c, ms) {
  await c.call(`${c.base}/push_server/state?updateMask.fieldPaths=lastMessageMs`, {
    method: "PATCH",
    body: JSON.stringify({ fields: { lastMessageMs: { integerValue: String(ms) } } }),
  });
}

async function staffPush(c, m) {
  const docs = await runQuery(c, "", {
    from: [{ collectionId: "users" }],
    where: { fieldFilter: { field: { fieldPath: "role" }, op: "IN", value: { arrayValue: { values: [{ stringValue: "professor" }, { stringValue: "assistant" }] } } } },
  });
  const uids = docs.map(idOf).filter((u) => u !== m.senderUid);
  return pushToUids(c, uids, {
    title: `رسالة جديدة من ${m.senderName}`,
    body: short(m.text),
    data: { type: "staff_chat" },
  });
}

async function projectPush(c, proposalId, m) {
  const r = await c.call(`${c.base}/project_proposals/${proposalId}`);
  if (!r.ok) return { uids: 0, tokens: 0, sent: 0, errors: ["proposal not readable"] };
  const p = fieldsOf(r.json);
  const uids = new Set(Array.isArray(p.memberUids) ? p.memberUids : []);
  if (p.supervisorUid) uids.add(p.supervisorUid);
  uids.delete(m.senderUid);
  return pushToUids(c, [...uids], {
    title: `رسالة جديدة من ${m.senderName}`,
    body: short(m.text),
    data: { type: "project_chat", proposalId },
  });
}

// Announcements: admin/professor creates a doc in `announcements`
// {title, body, audience, createdBy, createdByName, createdAt}. This pushes it
// once (resuming across runs if there are many devices) and marks pushedAt.
async function announcements(c) {
  const docs = await runQuery(c, "", {
    from: [{ collectionId: "announcements" }],
    orderBy: [{ field: { fieldPath: "createdAt" }, direction: "DESCENDING" }],
    limit: 10,
  });
  for (const d of docs) {
    const a = fieldsOf(d);
    if (a.pushedAt || c.budget.n >= MAX_CALLS - 6) continue;
    const docPath = `${c.base}/announcements/${idOf(d)}`;
    const sender = await c.call(`${c.base}/users/${a.createdBy ?? "-"}`);
    const role = sender.ok ? fieldsOf(sender.json).role : null;
    if (!["admin", "professor"].includes(role)) {
      await c.call(`${docPath}?updateMask.fieldPaths=pushedAt&updateMask.fieldPaths=rejected`, {
        method: "PATCH",
        body: JSON.stringify({ fields: { pushedAt: { timestampValue: new Date().toISOString() }, rejected: { booleanValue: true } } }),
      });
      continue;
    }
    const audience = ["all", "student", "professor", "assistant", "teamLeader"].includes(a.audience) ? a.audience : "all";
    const q = { from: [{ collectionId: "users" }] };
    if (audience !== "all") {
      q.where = { fieldFilter: { field: { fieldPath: "role" }, op: "EQUAL", value: { stringValue: audience } } };
    }
    const users = (await runQuery(c, "", q)).map(idOf).filter((u) => u !== a.createdBy);
    const map = await getUserTokens(c, users);
    const tokens = [...map.keys()].sort();
    const from = Number(a.pushedIndex ?? 0);
    const todo = tokens.slice(from);
    const room = MAX_CALLS - c.budget.n - 3;
    const batch = todo.slice(0, Math.max(room, 0));
    const out = await sendTo(c, map, batch, { title: short(a.title), body: short(a.body), data: { type: "announcement" } });
    const finished = batch.length >= todo.length;
    const fields = { pushedIndex: { integerValue: String(from + batch.length) } };
    const mask = ["pushedIndex"];
    if (finished) {
      fields.pushedAt = { timestampValue: new Date().toISOString() };
      mask.push("pushedAt");
    }
    await c.call(`${docPath}?${mask.map((m) => "updateMask.fieldPaths=" + m).join("&")}`, {
      method: "PATCH",
      body: JSON.stringify({ fields }),
    });
    console.log("announcement", idOf(d), "sent", out.sent, "finished", finished);
  }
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
  for (;;) {
    try {
      await run();
    } catch (e) {
      console.error("run failed:", e && e.message ? e.message : e);
    }
    if (!until || Date.now() + POLL_SECONDS * 1000 >= until) break;
    await sleep(POLL_SECONDS * 1000);
  }
  await redispatch();
})();
