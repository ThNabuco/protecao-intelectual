import { id, nowIso, sha256Text } from "./ids.js";

const ZERO = "0".repeat(64);

export function appendEvent(db, { tenantId, workId, type, payload, actorUserId }) {
  const last = db
    .prepare("SELECT seq, event_hash FROM timeline_events WHERE work_id = ? ORDER BY seq DESC LIMIT 1")
    .get(workId);
  const seq = last ? last.seq + 1 : 1;
  const prevHash = last ? last.event_hash : ZERO;
  const createdAt = nowIso();
  const eventId = id("evt_");
  const canonical = JSON.stringify({
    id: eventId,
    workId,
    seq,
    type,
    payload,
    prevHash,
    createdAt,
    actorUserId: actorUserId || null,
  });
  const eventHash = sha256Text(canonical);
  db.prepare(
    `INSERT INTO timeline_events
      (id, tenant_id, work_id, seq, type, payload_json, prev_hash, event_hash, actor_user_id, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(eventId, tenantId, workId, seq, type, JSON.stringify(payload), prevHash, eventHash, actorUserId || null, createdAt);
  return { id: eventId, seq, prevHash, eventHash, createdAt };
}

export function recordView(db, { tenantId, workId, userId }) {
  db.prepare(
    "INSERT INTO timeline_views (id, tenant_id, work_id, user_id, viewed_at) VALUES (?, ?, ?, ?, ?)",
  ).run(id("view_"), tenantId, workId, userId, nowIso());
}

export function listEvents(db, workId) {
  return db
    .prepare("SELECT * FROM timeline_events WHERE work_id = ? ORDER BY seq ASC")
    .all(workId)
    .map((row) => ({ ...row, payload: JSON.parse(row.payload_json) }));
}

export function listViews(db, workId) {
  return db
    .prepare(
      `SELECT v.viewed_at, u.name, u.email
       FROM timeline_views v
       JOIN users u ON u.id = v.user_id
       WHERE v.work_id = ?
       ORDER BY v.viewed_at ASC`,
    )
    .all(workId);
}

export function verifyChain(db, workId) {
  const events = listEvents(db, workId);
  let prev = ZERO;
  for (const event of events) {
    if (event.prev_hash !== prev) return { ok: false, reason: "ligação quebrada" };
    const canonical = JSON.stringify({
      id: event.id,
      workId: event.work_id,
      seq: event.seq,
      type: event.type,
      payload: event.payload,
      prevHash: event.prev_hash,
      createdAt: event.created_at,
      actorUserId: event.actor_user_id || null,
    });
    if (sha256Text(canonical) !== event.event_hash) return { ok: false, reason: "hash do evento não confere" };
    prev = event.event_hash;
  }
  return { ok: true, count: events.length };
}
