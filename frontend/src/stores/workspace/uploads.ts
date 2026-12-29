import { computed, nextTick, ref } from "vue";
import type { RouteLocationNormalizedLoaded } from "vue-router";
import {
  APIError,
  request,
  bytes,
  newRequestId as importRequestId,
  type ImportJob,
} from "../../api/index";
import type { OfflineMode } from "../../offline-analysis";
import type { WorkspaceContext } from "./context";

export interface UploadEntry {
  file: File;
  requestId: string;
  validation: string;
  error: string;
  uploading: boolean;
  job: ImportJob | null;
}

export function createUploads(ctx: WorkspaceContext, route: RouteLocationNormalizedLoaded) {
  const showUpload = ref(false);
  const uploadBusy = ref(false);
  const uploadError = ref("");
  const uploadEntries = ref<UploadEntry[]>([]);
  const uploadOptions = ref<{
    label: string;
    ips: string[];
    networks: string[];
    mode: OfflineMode;
    reclaim: boolean;
  } | null>(null);
  const uploadReady = computed(() =>
    uploadEntries.value.filter(
      (entry) => !entry.validation && !entry.error && !entry.job,
    ),
  );
  const fileInput = ref<HTMLInputElement | null>(null);
  const sourceLabel = ref("");
  const localIps = ref("");
  const offlineMode = ref<OfflineMode>("auto");
  const reclaimMetadata = ref(false);
  const dragging = ref(false);
  const currentJob = ref<ImportJob | null>(null);
  const modal = ref<HTMLElement | null>(null);
  let previousFocus: HTMLElement | null = null;

  const pending = computed(
    () =>
      currentJob.value &&
      ["queued", "analyzing"].includes(currentJob.value.status),
  );

  function chooseFiles(chosen: FileList | undefined | null) {
    if (!chosen?.length || uploadBusy.value) return;
    if (chosen.length > 20) {
      uploadError.value = "每次最多选择 20 个文件，请减少选择后重试。";
      return;
    }
    uploadError.value = "";
    uploadOptions.value = null;
    const limit = ctx.health?.value?.limits.max_upload_bytes;
    uploadEntries.value = Array.from(chosen, (file) => ({
      file,
      requestId: importRequestId(),
      validation: !/\.pcap(ng)?$/i.test(file.name)
        ? "请选择 PCAP 或 PCAPNG 文件"
        : limit != null && file.size > limit
          ? `单文件不能超过 ${bytes(limit)}`
          : "",
      error: "",
      uploading: false,
      job: null,
    }));
  }

  function fileChange(event: Event) {
    const input = event.target as HTMLInputElement;
    chooseFiles(input.files);
    input.value = "";
  }

  function dropFile(event: DragEvent) {
    dragging.value = false;
    chooseFiles(event.dataTransfer?.files);
  }

  async function openUpload() {
    if (route.name === "detail") {
      ctx.view.value = "tasks";
      return;
    }
    previousFocus = document.activeElement as HTMLElement;
    showUpload.value = true;
    uploadError.value = "";
    await nextTick();
    modal.value?.focus();
  }

  function closeUpload() {
    if (uploadBusy.value) return;
    showUpload.value = false;
    previousFocus?.focus();
  }

  function trapFocus(event: KeyboardEvent) {
    if (event.key === "Escape") closeUpload();
    if (event.key !== "Tab") return;
    const nodes = modal.value?.querySelectorAll<HTMLElement>(
      'button:not(:disabled), input:not(:disabled), [tabindex="0"]',
    );
    if (!nodes?.length) return;
    const first = nodes[0]!;
    const last = nodes[nodes.length - 1]!;
    if (
      event.shiftKey &&
      (document.activeElement === first || document.activeElement === modal.value)
    ) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }

  async function upload(entries = uploadReady.value) {
    if (!entries.length || uploadBusy.value) return;
    uploadBusy.value = true;
    uploadError.value = "";
    const addresses = localIps.value.split(/[,，\s]+/).filter(Boolean);
    const options = (uploadOptions.value ??= {
      label: sourceLabel.value,
      ips: addresses.filter((address) => !address.includes("/")),
      networks: addresses.filter((address) => address.includes("/")),
      mode: offlineMode.value,
      reclaim: offlineMode.value !== "summary" && reclaimMetadata.value,
    });
    let invalidIpCount = 0;
    try {
      for (const entry of entries) {
        entry.uploading = true;
        entry.error = "";
        const data = new FormData();
        data.append("file", entry.file);
        data.append("request_id", entry.requestId);
        data.append("source_label", options.label);
        options.ips.forEach((ip) => data.append("local_ips", ip));
        options.networks.forEach((network) => data.append("local_networks", network));
        data.append("analysis_mode", options.mode);
        data.append("reclaim_metadata", String(options.reclaim));
        try {
          entry.job = await request<ImportJob>("/imports", {
            method: "POST",
            body: data,
            signal: AbortSignal.timeout(180000),
          });
        } catch (reason) {
          if (reason instanceof APIError && reason.code === "INVALID_IP") invalidIpCount++;
          entry.error = ctx.message(reason);
        } finally {
          entry.uploading = false;
        }
      }
      if (
        invalidIpCount === entries.length &&
        uploadEntries.value.every((entry) => !entry.job)
      )
        uploadOptions.value = null;
      const single = uploadEntries.value.length === 1 ? uploadEntries.value[0]?.job : null;
      if (single && single.status !== "failed") {
        currentJob.value = single;
        uploadBusy.value = false;
        closeUpload();
        uploadEntries.value = [];
        uploadOptions.value = null;
        if (single.status === "completed" && single.capture_id)
          await ctx.selectCapture(single.capture_id, "");
      }
      if (entries.some((entry) => entry.job))
        await Promise.all([ctx.loadJobs(0), ctx.loadHistory()]);
    } catch (reason) {
      uploadError.value = ctx.message(reason);
    } finally {
      uploadBusy.value = false;
    }
  }

  function retryUpload(entry: UploadEntry) {
    if (entry.job?.status === "failed") {
      entry.requestId = importRequestId();
      entry.job = null;
    }
    void upload([entry]);
  }

  async function openImport(entry: UploadEntry) {
    if (!entry.job?.capture_id || entry.job.status !== "completed") return;
    closeUpload();
    await ctx.selectCapture(entry.job.capture_id, "");
  }

  return {
    showUpload,
    uploadBusy,
    uploadError,
    uploadEntries,
    uploadOptions,
    uploadReady,
    fileInput,
    sourceLabel,
    localIps,
    offlineMode,
    reclaimMetadata,
    dragging,
    currentJob,
    modal,
    previousFocus,
    pending,
    chooseFiles,
    fileChange,
    dropFile,
    openUpload,
    closeUpload,
    trapFocus,
    upload,
    retryUpload,
    openImport,
  };
}
