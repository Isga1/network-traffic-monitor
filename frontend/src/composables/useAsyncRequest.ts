import { ref, type Ref } from "vue";

export function errorMessage(value: unknown, fallback = "请求失败，请稍后重试") {
  return value instanceof Error && value.message ? value.message : fallback;
}

/** Shared busy/error wrapper for asynchronous user actions. */
export function useAsyncRequest(options: { onError?: (message: string) => void } = {}) {
  const busy = ref(false);
  const error = ref("");
  let generation = 0;

  async function run<T>(task: () => Promise<T>, fallback?: string): Promise<T | undefined> {
    const current = ++generation;
    busy.value = true;
    error.value = "";
    try {
      return await task();
    } catch (reason) {
      if (current === generation) {
        const message = errorMessage(reason, fallback);
        error.value = message;
        options.onError?.(message);
      }
      return undefined;
    } finally {
      if (current === generation) busy.value = false;
    }
  }

  return { busy, error, run };
}

export type AsyncRequest = ReturnType<typeof useAsyncRequest> & { error: Ref<string> };
