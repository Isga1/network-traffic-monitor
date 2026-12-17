import type { ProtocolNode } from "./api/index";

export type InteractionSource = "tree" | "hex" | "ascii";
export interface ByteRange {
  start: number;
  end: number;
}
export interface IndexedField {
  id: string;
  node: ProtocolNode;
  protocol: string;
  ancestors: readonly ProtocolNode[];
  depth: number;
  order: number;
  range: ByteRange | null;
  typeRank: number;
  bitWidth: number;
}
interface IntervalBranch {
  center: number;
  starts: IndexedField[];
  ends: IndexedField[];
  left: IntervalBranch | null;
  right: IntervalBranch | null;
}
export interface FieldMatch {
  candidates: IndexedField[];
  preferred: IndexedField | null;
  peers: IndexedField[];
}

function comparePrecision(a: IndexedField, b: IndexedField) {
  return (
    a.range!.end - a.range!.start - (b.range!.end - b.range!.start) ||
    a.typeRank - b.typeRank ||
    b.depth - a.depth ||
    a.bitWidth - b.bitWidth
  );
}
export function sameFieldPrecision(a: IndexedField, b: IndexedField) {
  return comparePrecision(a, b) === 0;
}
function branch(sorted: IndexedField[]): IntervalBranch | null {
  if (!sorted.length) return null;
  const center = sorted[Math.floor(sorted.length / 2)]!.range!.start;
  const left: IndexedField[] = [],
    right: IndexedField[] = [],
    crossing: IndexedField[] = [];
  for (const entry of sorted) {
    if (entry.range!.end <= center) left.push(entry);
    else if (entry.range!.start > center) right.push(entry);
    else crossing.push(entry);
  }
  return {
    center,
    starts: crossing,
    ends: [...crossing].sort((a, b) => b.range!.end - a.range!.end),
    left: branch(left),
    right: branch(right),
  };
}

/** Build once for each protocol tree. Byte lookup visits one interval-tree path. */
export function createFieldIndex(
  nodes: ProtocolNode[],
  capturedLength: number,
) {
  const byNode = new Map<ProtocolNode, IndexedField>(),
    byId = new Map<string, IndexedField>();
  const entries: IndexedField[] = [],
    selectable: IndexedField[] = [];
  function walk(
    children: ProtocolNode[],
    ancestors: readonly ProtocolNode[],
    protocol: string,
  ) {
    for (const node of children) {
      const sourceProtocol = node.kind === "protocol" ? node.name : protocol;
      const start = node.position,
        length = node.length;
      const reliable =
        node.byte_mapping.available &&
        start != null &&
        length != null &&
        Number.isSafeInteger(start) &&
        Number.isSafeInteger(length) &&
        start >= 0 &&
        length > 0 &&
        start + length <= capturedLength;
      const alias =
        /^(?:ip|ipv6)\.(?:addr|host|src_host|dst_host)$|^(?:tcp|udp)\.port$/.test(
          node.name,
        ) || /^(?:yes|true|1)$/.test(node.attributes.hide || "");
      const entry: IndexedField = {
        id: `field-${entries.length}`,
        node,
        protocol: sourceProtocol,
        ancestors,
        depth: ancestors.length,
        order: entries.length,
        range: reliable ? { start: start!, end: start! + length! } : null,
        typeRank:
          node.kind === "protocol"
            ? 3
            : node.children.length
              ? 2
              : alias
                ? 1
                : 0,
        bitWidth: node.byte_mapping.bit_positions.length || (length || 0) * 8,
      };
      entries.push(entry);
      byNode.set(node, entry);
      byId.set(entry.id, entry);
      // Protocol containers are useful for explicit tree previews, but do not
      // manufacture a field match for otherwise unmapped payload bytes.
      if (entry.range && node.kind === "field" && node.name)
        selectable.push(entry);
      walk(node.children, [...ancestors, node], sourceProtocol);
    }
  }
  walk(nodes, [], "");
  const root = branch(
    selectable.sort(
      (a, b) => a.range!.start - b.range!.start || a.order - b.order,
    ),
  );
  function match(offset: number): FieldMatch {
    const candidates: IndexedField[] = [];
    if (
      Number.isSafeInteger(offset) &&
      offset >= 0 &&
      offset < capturedLength
    ) {
      let current = root;
      while (current) {
        if (offset < current.center) {
          for (const entry of current.starts) {
            if (entry.range!.start > offset) break;
            candidates.push(entry);
          }
          current = current.left;
        } else {
          for (const entry of current.ends) {
            if (entry.range!.end <= offset) break;
            candidates.push(entry);
          }
          current = current.right;
        }
      }
    }
    candidates.sort((a, b) => comparePrecision(a, b) || a.order - b.order);
    const preferred = candidates[0] || null;
    return {
      candidates,
      preferred,
      peers: preferred
        ? candidates.filter((entry) => comparePrecision(entry, preferred) === 0)
        : [],
    };
  }
  return { entries, byNode, byId, match };
}

export function containsByte(range: ByteRange | null, offset: number) {
  return range != null && offset >= range.start && offset < range.end;
}
