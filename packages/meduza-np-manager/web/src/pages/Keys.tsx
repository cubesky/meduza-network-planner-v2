import { useState } from "preact/hooks";
import { Badge, Button, Card, Checkbox, Loadable, Table, TextInput, ask, msg, t, toast, useAsync } from "@meduza-np/ui-kit";
import type { SecretOption } from "@meduza-np/descriptor-renderer";
import { api, errorText, get } from "../api.ts";
import { useConfig } from "../store.ts";

const sources = {
  published: msg("Published settings"),
  applied: msg("Still applied"),
  draft: msg("Saved changes"),
  pki: msg("Certificate authority or certificate"),
  ldap: msg("LDAP"),
};

export type Secret = SecretOption & {
  [name: string]: unknown;
  holderNode: string | null;
  holderRevoked?: boolean;
  nodeScope: string[];
  version: number;
  createdAt: string;
  previousKind?: string;
  operation?: { action: "delete" | "generate"; status: string; message: string | null };
  uses?: Array<{ source: keyof typeof sources; node?: string }>;
};

export const deleting = (key: Secret) => key.operation?.action === "delete" && ["pending", "delivered"].includes(key.operation.status);

function localRefs(value: unknown, ids = new Set<string>()) {
  if (value && typeof value === "object") {
    for (const [key, v] of Object.entries(value)) {
      if (key.endsWith("Ref") && typeof v === "string") ids.add(v);
      else if (key.endsWith("Refs") && Array.isArray(v)) v.forEach((id) => typeof id === "string" && ids.add(id));
      else localRefs(v, ids);
    }
  }
  return ids;
}

function operation(key: Secret) {
  const op = key.operation;
  if (!op) return null;
  if (deleting(key)) return <Badge tone="warn">{t("Waiting for node deletion")}</Badge>;
  if (["failed", "cancelled", "expired"].includes(op.status)) {
    return <div class="small"><Badge tone="bad">{op.action === "delete" ? t("Deletion failed") : t("Generation failed")}</Badge> {op.message || op.status}</div>;
  }
  return <Badge tone="info">{op.status === "waiting" ? t("Waiting for package") : t("Generating")}</Badge>;
}

/** Key operations run independently of the staged configuration. Also accessible after removing a service. */
export function Keys(props: { admin: boolean; node?: string }) {
  const { doc } = useConfig();
  const keys = useAsync(() => get<Secret[]>("/api/v1/secrets?usage=1"), [], 10_000);
  const [unused, setUnused] = useState(false);
  const [filter, setFilter] = useState("");
  const [busy, setBusy] = useState("");
  const refs = localRefs(doc);
  const used = (key: Secret) => !!key.uses?.length || refs.has(key.id);

  const remove = async (key: Secret) => {
    const message = key.holderRevoked
      ? t("Remove the manager record for {id}? The revoked node {node} may still have the private key. Remove that copy separately.", { id: key.id, node: key.holderNode! })
      : key.holderNode && (key.publicValue || key.previousKind)
      ? t("Delete {id} and its private key on {node}? This cannot be undone. The ID is released when the node confirms deletion.", { id: key.id, node: key.holderNode })
      : t("Delete {id} and cancel any waiting request? Earlier configurations may need a new key. This cannot be undone.", { id: key.id });
    if (!(await ask(message, { ok: key.holderRevoked ? t("Remove record") : t("Delete"), danger: true }))) return;
    setBusy(key.id);
    try {
      const result = await api<{ pending: boolean; recordOnly?: boolean }>("DELETE", `/api/v1/secrets/${encodeURIComponent(key.id)}`, {
        expectedVersion: key.version, expectedCreatedAt: key.createdAt, forgetRecordOnly: key.holderRevoked,
      });
      if (result.recordOnly) toast(t("Removed only the manager record for {id}.", { id: key.id }), "info");
      else toast(result.pending ? t("Waiting for node deletion") : t("Deleted {id}", { id: key.id }), result.pending ? "info" : "ok");
    } catch (e) {
      toast(errorText(e), "bad");
    } finally {
      keys.reload();
      setBusy("");
    }
  };

  return <Card title={t("Keys and secrets")} actions={<Button small onClick={keys.reload}>{t("Refresh now")}</Button>}>
    <p class="small muted">{t("Only unused keys can be deleted. Remove references from saved changes and published settings first. Deletion takes effect without applying a configuration.")}</p>
    <div class="row">
      <TextInput value={filter} onInput={setFilter} placeholder={t("Filter by ID, type or node")} />
      <Checkbox checked={unused} onChange={setUnused} label={t("Unused only")} />
    </div>
    <Loadable state={keys}>{(list) => {
      const rows = list.filter((key) => (!props.node || key.holderNode === props.node || key.nodeScope.includes(props.node))
        && (!unused || !used(key)) && [key.id, key.kind, key.holderNode, ...key.nodeScope].some((v) => v?.toLowerCase().includes(filter.trim().toLowerCase())));
      return <Table rows={rows} rowKey={(key) => key.id} empty={t("No matching keys")} columns={[
        { key: "id", label: t("Secret ID"), render: (key) => <code>{key.id}</code> },
        { key: "kind", label: t("Type"), render: (key) => key.previousKind ? `${key.previousKind} → ${key.kind}` : key.kind },
        { key: "holderNode", label: t("Stored on"), render: (key) => <>{key.holderNode || t("Manager")} {key.holderRevoked && <Badge tone="warn">{t("Node revoked")}</Badge>}</> },
        { key: "uses", label: t("Usage"), render: (key) => <>
          {key.uses?.map((use) => <div class="small">{t(sources[use.source])} {use.node && <a href={`#/nodes/${encodeURIComponent(use.node)}/settings`}>{use.node}</a>}</div>)}
          {!key.uses?.length && (refs.has(key.id) ? t("Unsaved changes") : <Badge tone="idle">{t("Unused")}</Badge>)}
          {operation(key)}
        </> },
        { key: "action", label: "", render: (key) => props.admin && !used(key) && !deleting(key) &&
          <Button small variant="danger" disabled={!!busy || (key.operation?.action === "generate" && key.operation.status === "delivered")} busy={busy === key.id} onClick={() => void remove(key)}>
            {key.holderRevoked ? t("Remove record") : t("Delete")}
          </Button> },
      ]} />;
    }}</Loadable>
  </Card>;
}
