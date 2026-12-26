// Node-held keys requested from the console (D28). The private half of a Tinc/WireGuard key is generated on the node
// by its package, so a node that does not have the package yet cannot generate it — and before D28 its configuration
// could not be applied without the key, so the package was never installed. Now:
//   1. a request records the key as pending (a node-held secret without a public value): the configuration applies,
//      the node's updater installs the package, the feature waits on the node for its key;
//   2. as soon as the node reports the package registered, the generation job is queued (again after a failed
//      attempt, e.g. when the job ran before the package was ready, up to MAX_ATTEMPTS);
//   3. when the public key arrives, the current revision is published again so the other nodes receive it
//      (compiled snapshots change, the document does not).

import type { Audit } from "./audit.js";
import type { Db } from "./db.js";
import { nowIso } from "./db.js";
import { NodeApiError, type NodeService } from "./nodes.js";
import type { ConfigService } from "./publish.js";
import { collectSecretRefs, isError } from "./cluster.js";
import { deleting, effectiveKey, SecretConflict, type SecretKind, type SecretStore } from "./secrets.js";
import { tincKeyFormat } from "./keys.js";
import { keyUsage } from "./key-usage.js";

/** Keys a node generates itself (its package's `generate-keypair`). */
export const NODE_KEY_KINDS: SecretKind[] = ["tinc-rsa-private", "tinc-ed25519-private", "wireguard-private-key", "pem-private-key"];
const MAX_ATTEMPTS = 5;
const SYSTEM = "system";

export interface KeyRequest {
  secretId: string;
  keyKind: SecretKind;
  package: string;
  replace?: boolean;
  expectedVersion?: number;
  expectedCreatedAt?: string;
}

export interface KeyRemoval {
  expectedVersion?: number;
  expectedCreatedAt?: string;
  /** A revoked holder can no longer confirm deletion of its local copy. */
  forgetRecordOnly?: boolean;
}

interface Row {
  secret_id: string;
  node_id: string;
  kind: string;
  package: string;
  replace: number;
  attempts: number;
  job_id: string | null;
}

export class NodeKeys {
  constructor(
    private readonly db: Db,
    private readonly secrets: SecretStore,
    private readonly nodes: NodeService,
    private readonly config: ConfigService,
    private readonly audit: Audit,
  ) {}

  /** Requests a key on `node`; generated at once when the package is there, otherwise once it is installed. */
  request(node: string, input: KeyRequest, actor: string): { pending: boolean; jobId: string | null } {
    const invalid = (message: string) => new NodeApiError(400, "invalid-key-request", message);
    const holder = this.nodes.get(node);
    if (!holder || holder.revoked_at) throw new NodeApiError(404, "not-found", "node not found or revoked");
    if (!input || !NODE_KEY_KINDS.includes(input.keyKind)) throw invalid(`${input?.keyKind} is not generated on nodes`);
    if (typeof input.secretId !== "string" || !/^[a-z0-9][a-z0-9_.-]{0,95}$/.test(input.secretId)) throw invalid("invalid secret ID");
    const format = tincKeyFormat(input.keyKind);
    if (!input.package || typeof input.package !== "string") throw invalid("package is required");
    if (Boolean(format) !== (input.package === "meduza-np-tinc")) throw invalid("Tinc key requests require the Tinc package and a Tinc key kind");
    if (input.replace !== undefined && typeof input.replace !== "boolean") throw invalid("replace must be a boolean");
    const meta = this.secrets.meta(input.secretId);
    if (meta && (meta.holder !== "node" || meta.holderNode !== node)) throw invalid(`secret ${input.secretId} already exists and is not held by ${node}`);
    if ((input.expectedVersion !== undefined && meta?.version !== input.expectedVersion)
        || (input.expectedCreatedAt !== undefined && meta?.createdAt !== input.expectedCreatedAt)) throw new SecretConflict("key changed. Refresh before replacing it.");
    const op = this.secrets.keyOperations().get(input.secretId);
    if (deleting(op)) throw new SecretConflict(`key ${input.secretId} is being deleted`);
    if (op?.action === "generate" && (op.status === "pending" || op.status === "delivered" || (op.status === "waiting" && op.kind === input.keyKind))) {
      if (op.kind !== input.keyKind) throw new SecretConflict(`key ${input.secretId} is already being generated as ${op.kind}`);
      return { pending: true, jobId: op.jobId };
    }
    const previous = meta && effectiveKey(meta, op);
    if (previous && previous.kind !== input.keyKind) {
      if (!format || !tincKeyFormat(previous.kind)) throw invalid(`cannot change ${previous.kind} into ${input.keyKind}`);
      if (!input.replace) throw new SecretConflict(`key ${input.secretId} is ${previous.kind}. Confirm replacement to switch to ${input.keyKind}.`);
      const use = keyUsage(this.db, this.config.currentDocument().document, true).get(input.secretId)?.[0];
      if (use) throw new SecretConflict(`key ${input.secretId} is still used by ${use.node ?? node} (${use.source}). Disable Tinc and apply first, or use a different key ID.`);
    }
    // Retrying a previously confirmed change must keep the replacement flag and must not reuse the old key.
    const replace = !!input.replace || (!!meta && meta.kind !== input.keyKind);
    if (meta?.publicValue && !replace) return { pending: false, jobId: null };
    if (!meta) this.secrets.putPending({ id: input.secretId, kind: input.keyKind, node });
    this.db.run(
      `INSERT INTO key_requests (secret_id, node_id, kind, package, replace, attempts, job_id, requested_by, created_at) VALUES (?, ?, ?, ?, ?, 0, NULL, ?, ?)
       ON CONFLICT(secret_id) DO UPDATE SET node_id = excluded.node_id, kind = excluded.kind, package = excluded.package,
         replace = excluded.replace, attempts = 0, job_id = NULL, requested_by = excluded.requested_by, created_at = excluded.created_at`,
      input.secretId, node, input.keyKind, input.package, replace ? 1 : 0, actor, nowIso(),
    );
    this.audit.record(actor, "node-key.request", input.secretId, { node, kind: input.keyKind, previousKind: meta?.kind, replace, package: input.package });
    this.kick(node);
    const row = this.db.get<Row>("SELECT job_id FROM key_requests WHERE secret_id = ?", input.secretId);
    return { pending: true, jobId: row?.job_id ?? null };
  }

  list(withUsage: boolean) {
    const operations = this.secrets.keyOperations();
    const uses = withUsage ? keyUsage(this.db, this.config.currentDocument().document) : undefined;
    const revoked = withUsage ? new Set(this.nodes.list().filter((n) => n.revoked_at).map((n) => n.id)) : undefined;
    return this.secrets.list().map((meta) => {
      const operation = operations.get(meta.id);
      const effective = effectiveKey(meta, operation);
      return {
        ...effective, operation,
        ...(effective.kind !== meta.kind && meta.publicValue ? { previousKind: meta.kind } : {}),
        ...(meta.holderNode && revoked?.has(meta.holderNode) ? { holderRevoked: true } : {}),
        ...(uses ? { uses: uses.get(meta.id) ?? [] } : {}),
      };
    });
  }

  /** Only an administrator can request this operation. A node-held secret is retired after the node
   * confirms removal. While the job is outstanding the ID is reserved and cannot be published. */
  remove(id: string, actor: string, { expectedVersion, expectedCreatedAt, forgetRecordOnly }: KeyRemoval = {}) {
    const meta = this.secrets.meta(id);
    if (!meta) throw new NodeApiError(404, "not-found", "secret not found");
    if ((expectedVersion !== undefined && expectedVersion !== meta.version)
        || (expectedCreatedAt !== undefined && expectedCreatedAt !== meta.createdAt)) throw new SecretConflict("key changed. Refresh before deleting it.");
    const revoked = !!(meta.holderNode && this.nodes.get(meta.holderNode)?.revoked_at);
    if (revoked && forgetRecordOnly !== true) throw new SecretConflict("holder revoked. Explicitly confirm removal of the manager record only.");
    if (!revoked && forgetRecordOnly) throw new SecretConflict("record-only removal requires a revoked holder");
    const op = this.secrets.keyOperations().get(id);
    if (deleting(op)) return { ok: true, pending: true, jobId: op!.jobId };
    const use = keyUsage(this.db, this.config.currentDocument().document).get(id)?.[0];
    if (use) throw new SecretConflict(`key ${id} is referenced by ${use.source}${use.node ? " on " + use.node : ""}`);
    if (op?.action === "generate" && op.status === "delivered") throw new SecretConflict(`key ${id} is being generated on the node`);
    return this.db.tx(() => {
      if (op?.action === "generate" && op.jobId) {
        this.db.run("UPDATE jobs SET status = 'cancelled', finished_at = ? WHERE id = ? AND status = 'pending'", nowIso(), op.jobId);
      }
      this.db.run("DELETE FROM key_requests WHERE secret_id = ?", id);
      if (!revoked && meta.holder === "node" && meta.holderNode && meta.publicValue) {
        const params = { secretId: id, keyKind: meta.kind, publicKey: meta.publicValue, version: meta.version, createdAt: meta.createdAt };
        const jobId = this.nodes.createJob({ nodeId: meta.holderNode, kind: "delete-key", params }, actor);
        this.audit.record(actor, "node-key.delete-request", id, { node: meta.holderNode, jobId });
        return { ok: true, pending: true, jobId };
      }
      // Manager-held secret, unissued request, or an explicitly forgotten revoked holder.
      this.secrets.delete(id);
      if (revoked) {
        this.audit.record(actor, "node-key.forget", id, { node: meta.holderNode });
        return { ok: true, pending: false, jobId: null, recordOnly: true };
      }
      this.audit.record(actor, "secret.delete", id);
      return { ok: true, pending: false, jobId: null };
    });
  }

  /** Pending key ids of `node` (the console shows them as "generated once the package is installed"). */
  pending(node?: string): Array<{ secretId: string; node: string; package: string; attempts: number; queued: boolean }> {
    const rows = node ? this.db.all<Row>("SELECT * FROM key_requests WHERE node_id = ?", node) : this.db.all<Row>("SELECT * FROM key_requests");
    return rows.map((r) => ({ secretId: r.secret_id, node: r.node_id, package: r.package, attempts: r.attempts, queued: !!r.job_id }));
  }

  /** Queues the generation jobs of `node` whose package it reports as registered; returns the last job id. */
  kick(node: string): string | undefined {
    const report = this.nodes.latestReport(node)?.report as { packages?: Array<{ name?: string; registration?: string }> } | undefined;
    const registered = new Set((report?.packages ?? []).filter((p) => p.registration === "registered").map((p) => String(p.name)));
    let last: string | undefined;
    for (const r of this.db.all<Row>("SELECT * FROM key_requests WHERE node_id = ?", node)) {
      if (r.job_id) {
        const job = this.db.get<{ status: string }>("SELECT status FROM jobs WHERE id = ?", r.job_id);
        if (job && !["failed", "expired", "cancelled"].includes(job.status)) continue; // still on its way
        if (r.attempts >= MAX_ATTEMPTS) continue; // retain the final failure for the console
        this.db.run("UPDATE key_requests SET job_id = NULL WHERE secret_id = ?", r.secret_id);
      }
      if (!registered.has(r.package) || r.attempts >= MAX_ATTEMPTS) continue;
      const previous = r.replace ? this.secrets.meta(r.secret_id) : undefined;
      const expectedPublicKey = previous && previous.kind !== r.kind ? previous.publicValue ?? undefined : undefined;
      const id = this.nodes.createJob(
        { nodeId: node, kind: "generate-keypair", package: r.package, params: { secretId: r.secret_id, keyKind: r.kind, package: r.package, replace: !!r.replace, expectedPublicKey } },
        SYSTEM,
      );
      this.db.run("UPDATE key_requests SET job_id = ?, attempts = attempts + 1 WHERE secret_id = ?", id, r.secret_id);
      last = id;
    }
    return last;
  }

  /** Only the current job of the correct holder can complete a request. A delayed result cannot
   * resurrect a deleted key or overwrite a newer request for the same ID. */
  finished(node: string, job: Record<string, unknown>): string | undefined {
    const params = JSON.parse(String(job.params ?? "{}")) as KeyRequest & { version?: number; createdAt?: string; publicKey?: string };
    if (!params.secretId) return;
    const meta = this.secrets.meta(params.secretId);
    if (!meta || meta.holder !== "node" || meta.holderNode !== node) return;
    if (job.kind === "delete-key") {
      if (meta.version !== params.version || meta.createdAt !== params.createdAt || meta.kind !== params.keyKind || meta.publicValue !== params.publicKey) return;
      if (job.status === "succeeded") this.secrets.delete(params.secretId);
      this.audit.record(String(job.created_by), job.status === "succeeded" ? "secret.delete" : "node-key.delete-failed", params.secretId, { node, jobId: job.id });
      return;
    }
    const request = this.db.get<Row>("SELECT * FROM key_requests WHERE secret_id = ?", params.secretId);
    if (!request || request.job_id !== job.id || request.node_id !== node || request.kind !== params.keyKind) return;
    if (job.status !== "succeeded") {
      this.kick(node); // retried once the cause (package not ready yet) is gone, up to MAX_ATTEMPTS
      return;
    }
    const { publicKey } = JSON.parse(String(job.result)) as { publicKey: string };
    this.secrets.putNodeHeld({ id: params.secretId, kind: params.keyKind, node, publicValue: publicKey });
    this.db.run("DELETE FROM key_requests WHERE secret_id = ?", params.secretId);
    return params.secretId;
  }

  /** Publishes the current document again when the new key changes what nodes receive. */
  distribute(secretId: string, node: string): void {
    const current = this.config.currentDocument();
    if (!current.revision) return;
    if (!collectSecretRefs(current.document.nodes[node]?.services).has(secretId)) return;
    try {
      const preview = this.config.preview(current.document);
      if (preview.problems.some(isError) || !preview.nodes.some((n) => n.changed)) return;
      this.config.publish(current.document, SYSTEM, { message: `distribute key ${secretId} generated on ${node}` });
    } catch (e) {
      this.audit.record(SYSTEM, "node-key.distribute-failed", secretId, { node, error: e instanceof Error ? e.message : String(e) });
    }
  }
}
