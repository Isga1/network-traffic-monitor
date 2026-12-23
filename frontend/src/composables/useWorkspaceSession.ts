import { onBeforeUnmount } from "vue";
import { getActivePinia } from "pinia";
import { useWorkspaceStore } from "@/stores/workspace";
import { usePolling } from "./usePolling";

// A node workspace and the admin console each own their requests and selection.
export function useWorkspaceSession() {
  const pinia = getActivePinia()!;
  const store = useWorkspaceStore();
  const scopePoller = usePolling(() => {
    if (store.view === "analysis" && store.analysisKind === "monitor" && store.autoRefresh)
      return store.refreshScope("automatic");
  }, 2000);
  scopePoller.start();

  onBeforeUnmount(() => {
    scopePoller.stop();
    store.dispose();
    store.$dispose();
    delete pinia.state.value[store.$id];
  });
  return store;
}
