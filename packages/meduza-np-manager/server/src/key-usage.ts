// Live references protect both format changes and deletion. Keep dormant settings and saved drafts
// recoverable too when deleting. Historical revisions are immutable and do not reserve a key forever.
import { collectSecretRefs, type ClusterDocument } from "./cluster.js";
import type { Db } from "./db.js";

export interface KeyUse {
  source: "published" | "draft" | "applied" | "pki" | "ldap";
  node?: string;
}

export function keyUsage(db: Db, current: ClusterDocument, liveOnly = false): Map<string, KeyUse[]> {
  const usage = new Map<string, KeyUse[]>();
  const add = (id: string, use: KeyUse) => {
    const uses = usage.get(id) ?? [];
    if (!uses.some((u) => u.source === use.source && u.node === use.node)) uses.push(use);
    usage.set(id, uses);
  };
  const collect = (value: unknown, use: KeyUse) => {
    for (const id of collectSecretRefs(value, new Set(), !liveOnly)) add(id, use);
  };
  const document = ({ nodes, ...global }: ClusterDocument, source: "published" | "draft") => {
    collect(global, { source });
    for (const [node, spec] of Object.entries(nodes ?? {})) collect(spec, { source, node });
  };
  document(current, "published");

  // A node can still be running an older snapshot after a failed apply or while offline.
  for (const row of db.all<{ node: string; config: string }>(
    `SELECT s.node_id AS node, s.config FROM node_sync n JOIN node_snapshots s
     ON s.node_id = n.node_id AND s.revision = n.applied_revision
     JOIN nodes owner ON owner.id = n.node_id AND owner.revoked_at IS NULL
     JOIN node_desired d ON d.node_id = n.node_id WHERE d.revision != n.applied_revision`,
  )) collect(JSON.parse(row.config), { source: "applied", node: row.node });
  if (liveOnly) return usage;

  for (const row of db.all<{ document: string }>("SELECT document FROM drafts WHERE status = 'open'")) {
    document(JSON.parse(row.document) as ClusterDocument, "draft");
  }
  const ldap = db.setting("ldap");
  if (ldap) add(JSON.parse(ldap).bindPasswordRef ?? "ldap-bind-password", { source: "ldap" });
  for (const ca of db.all<{ id: string; key_secret_id: string }>("SELECT id, key_secret_id FROM pki_cas")) {
    for (const ref of [ca.key_secret_id, `pki-ca-${ca.id}-cert`, `pki-ca-${ca.id}-crl`]) add(ref, { source: "pki" });
  }
  for (const cert of db.all<{ serial: string; key_secret_id: string | null }>("SELECT serial, key_secret_id FROM pki_certs")) {
    if (cert.key_secret_id) add(cert.key_secret_id, { source: "pki" });
    add(`pki-${cert.serial}-cert`, { source: "pki" });
  }
  return usage;
}
