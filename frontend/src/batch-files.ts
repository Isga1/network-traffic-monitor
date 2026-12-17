import { requestArchive } from "./api/index";

export const captureSelectionLimit = 50;
export const packetSelectionLimit = 200;

export interface BatchResult {
  capture_id: string;
  packet_id?: number;
  status: "completed" | "failed" | "skipped";
  filename?: string;
  message?: string;
}

export const batchStates = { completed: "已完成", failed: "失败", skipped: "已跳过" };

export function saveFile(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

async function readManifest(blob: Blob): Promise<BatchResult[]> {
  const decoder = new TextDecoder();
  let offset = 0;
  while (offset + 30 <= blob.size) {
    // The backend uses a seekable ZIP with stored entries and known sizes.
    const header = new DataView(await blob.slice(offset, offset + 30).arrayBuffer());
    if (header.getUint32(0, true) !== 0x04034b50) break;
    const nameLength = header.getUint16(26, true);
    const extraLength = header.getUint16(28, true);
    const length = header.getUint32(18, true);
    const dataStart = offset + 30 + nameLength + extraLength;
    const end = dataStart + length;
    if (end > blob.size) break;
    const filename = decoder.decode(await blob.slice(offset + 30, offset + 30 + nameLength).arrayBuffer());
    if (filename === "manifest.json" && header.getUint16(8, true) === 0 && length <= 128 * 1024) {
      const manifest = JSON.parse(await blob.slice(dataStart, end).text());
      if (manifest.version === 1 && Array.isArray(manifest.items)) return manifest.items;
      break;
    }
    offset = end;
  }
  throw new Error("无法读取抓包归档中的导出结果");
}

export async function exportArchive(path: string, body: unknown, filename: string) {
  const blob = await requestArchive(path, body);
  const items = await readManifest(blob);
  saveFile(blob, filename);
  return items;
}

export function csvField(value: string | number | null | undefined) {
  let text = String(value ?? "");
  if (typeof value === "string" && (/^[\t\r\n]/.test(text) || /^\s*[=+@-]/.test(text))) text = "'" + text;
  return '"' + text.replaceAll('"', '""') + '"';
}
