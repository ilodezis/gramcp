export interface InferredPeer {
  peer_id: string;
  kind: "self" | "user" | "basic_group" | "supergroup";
  title: string;
  username: null;
}

export function normalizeHandle(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") return null;
  const cleaned = raw.trim().replace(/^@/, "").toLowerCase();
  return cleaned || null;
}

export function inferCanonicalClientFallback(raw: string): InferredPeer | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^(me|self)$/i.test(trimmed)) {
    return { peer_id: "me", kind: "self", title: "Saved Messages (me)", username: null };
  }
  if (/^-\d+$/.test(trimmed)) {
    const id = BigInt(trimmed);
    if (id < -9223372036854775807n) return null;
    const canonical = String(id);
    if (id <= -1000000000001n) {
      return { peer_id: canonical, kind: "supergroup", title: canonical, username: null };
    }
    if (id === -1000000000000n) {
      return null;
    }
    if (id >= -999999999999n && id <= -1n) {
      return { peer_id: canonical, kind: "basic_group", title: canonical, username: null };
    }
    return null;
  }
  if (/^\+?\d+$/.test(trimmed)) {
    const unsigned = trimmed.startsWith("+") ? trimmed.slice(1) : trimmed;
    const id = BigInt(unsigned);
    if (id >= 1n && id <= 9223372036854775807n) {
      const canonical = String(id);
      return { peer_id: canonical, kind: "user", title: canonical, username: null };
    }
    return null;
  }
  return null;
}
