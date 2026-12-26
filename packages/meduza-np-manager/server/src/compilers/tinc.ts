// Tinc mesh compilation (AGENT.md §9.1, D22): there is one internal mesh; every node with Tinc enabled is a member.
// Each member's snapshot gets the *public* material of all other members (name, public key, addresses, port,
// subnets); private keys never leave their node or the manager's scoped secret store.
//
// Static members must be reachable on publicAddresses. Roaming members dial out to them (D27).

import type { CompileContext } from "./index.js";
import type { ClusterDocument, Problem, SecretSource } from "../cluster.js";
import { validTincPublicKey, type TincKeyFormat } from "../keys.js";

export interface TincMesh {
  enabled?: boolean;
  name?: string;
  port?: number;
  address?: string;
  device?: string;
  subnets?: string[];
  publicAddresses?: string[];
  keyFormat?: TincKeyFormat;
  privateKeyRef?: string;
  publicKey?: string;
  connectTo?: string[] | null;
  hosts?: Array<Record<string, unknown>>;
  [k: string]: unknown;
}

export function normalizeTincName(nodeId: string): string {
  return nodeId.replace(/[^A-Za-z0-9]/g, "_");
}

/**
 * `services.tinc` as the single mesh. Documents of earlier versions listed networks (`instances`); their first
 * entry is the mesh (its `enabled` combined with the service's), and `id`/`netname` are dropped.
 */
export function normalizeTinc(service: Record<string, unknown>): TincMesh {
  if (!Array.isArray(service.instances)) return service as TincMesh;
  const first = (service.instances[0] ?? {}) as Record<string, unknown>;
  const { id: _id, netname: _netname, ...mesh } = first;
  return { ...mesh, enabled: service.enabled !== false && first.enabled !== false };
}

/** The node's mesh membership, or undefined when Tinc is absent or disabled. */
export function tincMesh(service: unknown): TincMesh | undefined {
  if (!service || typeof service !== "object") return undefined;
  const m = normalizeTinc(service as Record<string, unknown>);
  return m.enabled === false ? undefined : m;
}

/** Interface name of the mesh (`tnc-mesh` unless the node sets `device`). */
export const tincDevice = (m: TincMesh): string => m.device ?? "tnc-mesh";

/** Each member currently has one private key. RSA-only and Ed25519-only members cannot authenticate
 * each other. Check once per member, including pending keys, before fan-out or automatic publication. */
export function resolveTincKeys(doc: ClusterDocument, ids: string[], secrets: SecretSource, problems: Problem[]) {
  const keys = new Map<string, string | null>();
  const groups: Record<TincKeyFormat, string[]> = { rsa: [], ed25519: [] };
  for (const node of ids) {
    const mesh = tincMesh(doc.nodes[node]?.services?.tinc);
    if (!mesh) continue;
    const format = mesh.keyFormat ?? "rsa";
    if (format !== "rsa" && format !== "ed25519") continue; // reported by the schema
    groups[format].push(node);
    const ref = mesh.privateKeyRef;
    if (!ref || typeof ref !== "string") continue;
    const key = secrets.publicKey(ref);
    if (!key) continue; // secret resolution reports missing, inaccessible or retiring keys
    const path = `/nodes/${node}/services/tinc/privateKeyRef`;
    if (key.kind !== `tinc-${format}-private`) {
      problems.push({ path, node, message: `Tinc key ${ref} is ${key.kind}. Choose a ${format} key to match keyFormat on ${node}.` });
    } else if (key.pending) {
      keys.set(node, null);
    } else if (!validTincPublicKey(key.publicValue, format)) {
      problems.push({ path, node, message: `Tinc key ${ref} on ${node} has no valid ${format} public key. Generate or import a matching key.` });
    } else {
      keys.set(node, key.publicValue);
    }
  }
  // Identify the outliers instead of reporting the same error on every receiving node.
  for (const format of ["rsa", "ed25519"] as const) {
    const other = format === "rsa" ? "ed25519" : "rsa";
    if (groups[format].length > groups[other].length) continue;
    for (const node of groups[format]) {
      problems.push({ path: `/nodes/${node}/services/tinc/keyFormat`, node,
        message: `Tinc mesh keyFormat must match across all enabled members. ${node} uses ${format} and ${groups[other][0]} uses ${other}. Choose matching keys or disable Tinc on the conflicting member.` });
    }
  }
  return keys;
}

function hostPrefix(cidr: string | undefined): string | null {
  if (!cidr) return null;
  const addr = cidr.split("/")[0]!;
  return addr.includes(":") ? `${addr}/128` : `${addr}/32`;
}

export function compileTinc(nodeId: string, service: Record<string, unknown>, ctx: CompileContext): Record<string, unknown> {
  const out = structuredClone(normalizeTinc(service));
  const base = `/nodes/${nodeId}/services/tinc`;
  // mesh-wide defaults (D58): every member speaks the same cipher/digest unless it sets its own
  if (ctx.doc.tinc?.cipher && out.cipher === undefined) out.cipher = ctx.doc.tinc.cipher;
  if (ctx.doc.tinc?.digest && out.digest === undefined) out.digest = ctx.doc.tinc.digest;
  const behavior = ctx.doc.nodes[nodeId]?.behavior ?? "static";
  // Static members are reached directly (no NAT between them); a roaming member (D27) may sit behind NAT and only
  // dials out to the static members, so it needs no publicAddresses.
  if (out.enabled !== false && behavior !== "roaming" && !(out.publicAddresses ?? []).length) {
    ctx.problems.push({
      path: `${base}/publicAddresses`,
      node: nodeId,
      message: "every static internal mesh member needs publicAddresses that the other members reach directly (no NAT)",
    });
  }
  // Never carry a stale public key from a draft across a change of privateKeyRef.
  const ownKey = ctx.tincKeys.get(nodeId);
  if (ownKey) out.publicKey = ownKey;
  else delete out.publicKey;
  const ownName = out.name ?? normalizeTincName(nodeId);
  const names = new Map<string, string>([[ownName, nodeId]]);
  const memberNames = new Set<string>();
  const managed: Array<Record<string, unknown>> = [];
  let pendingStatic = false;
  for (const other of ctx.nodeIds) {
    if (other === nodeId) continue;
    const service = ctx.doc.nodes[other]?.services?.tinc;
    const peer = service && normalizeTinc(service);
    const name = peer?.name ?? normalizeTincName(other);
    memberNames.add(name);
    if (!peer || peer.enabled === false) continue;
    if (names.has(name)) {
      ctx.problems.push({ path: base, node: nodeId, message: `tinc name ${name} of ${other} collides with ${names.get(name)}; set an explicit name` });
      continue;
    }
    names.set(name, other);
    const key = ctx.tincKeys.get(other);
    if (key === undefined || (peer.keyFormat ?? "rsa") !== (out.keyFormat ?? "rsa")) continue;
    if (!key) {
      // D28: a key requested on a node without the Tinc package yet; the member joins once the node generated it
      // (the manager then distributes it with a new revision).
      if ((peer.publicAddresses ?? []).length) pendingStatic = true;
      ctx.problems.push({ path: base, node: nodeId, severity: "warning", message: `member ${other} joins once its tinc key is generated on ${other}` });
      continue;
    }
    managed.push({
      name,
      publicKey: key,
      addresses: peer.publicAddresses ?? [],
      port: peer.port ?? 655,
      subnets: [hostPrefix(peer.address), ...(peer.subnets ?? [])].filter((x): x is string => !!x),
      node: other,
    });
  }
  // Manually listed (unmanaged) hosts are kept; managed members are always regenerated.
  const manual = (out.hosts ?? []).filter((h, index) => {
    if (h.node || names.has(String(h.name))) return false;
    if (validTincPublicKey(h.publicKey, out.keyFormat ?? "rsa")) return true;
    ctx.problems.push({ path: `${base}/hosts/${index}/publicKey`, node: nodeId, message: `Tinc host ${h.name} needs a valid ${out.keyFormat ?? "rsa"} public key` });
    return false;
  });
  out.hosts = [...manual, ...managed];
  if (out.connectTo) {
    // Do not send a ConnectTo without a host file while a member is waiting for its key or disabled.
    // Retain the operator's list in the document so it comes back on the next compilation.
    const available = new Set(out.hosts.map((h) => h.name));
    out.connectTo = out.connectTo.filter((name, index) => {
      if (available.has(name)) return true;
      const path = `${base}/connectTo/${index}`;
      if (memberNames.has(name)) ctx.problems.push({ path, node: nodeId, severity: "warning", message: `Tinc will connect to ${name} once that member is enabled and its key is ready.` });
      else ctx.problems.push({ path, node: nodeId, message: `Tinc connectTo target ${name} has no host entry.` });
      return false;
    });
  }
  if (out.enabled !== false && behavior === "roaming" && !out.hosts.some((h) => ((h.addresses as unknown[] | undefined) ?? []).length)) {
    ctx.problems.push(
      pendingStatic
        ? { path: base, node: nodeId, severity: "warning", message: "a roaming mesh member dials out to the static members: it connects once their tinc keys are generated" }
        : { path: base, node: nodeId, message: "a roaming mesh member dials out to the static members: no member with publicAddresses to connect to" },
    );
  }
  return out as Record<string, unknown>;
}
