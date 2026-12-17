import { onScopeDispose } from "vue";

export interface PollingOptions {
  immediate?: boolean;
  /** Skip the tick while a previous one is still running. */
  skipWhileRunning?: boolean;
}

/** Reusable interval runner with lifecycle cleanup and overlap guard. */
export function usePolling(
  task: () => void | Promise<void>,
  interval: number,
  options: PollingOptions = {},
) {
  let timer: ReturnType<typeof setInterval> | undefined;
  let running = false;
  let disposed = false;

  async function tick() {
    if (disposed || (options.skipWhileRunning !== false && running)) return;
    running = true;
    try {
      await task();
    } finally {
      running = false;
    }
  }

  function start() {
    if (timer !== undefined) return;
    disposed = false;
    if (options.immediate) void tick();
    timer = setInterval(() => void tick(), interval);
  }

  function stop() {
    if (timer !== undefined) clearInterval(timer);
    timer = undefined;
  }

  function dispose() {
    disposed = true;
    stop();
  }

  onScopeDispose(dispose);
  return { start, stop, dispose, trigger: tick };
}
