import { usePageSize } from "@/composables/useTableQuery";

/** Persisted page size plus offset helpers shared by list views. */
export function usePagination(list: string, fallback = 10) {
  const size = usePageSize(list, fallback);
  const offset = (page: number, pageSize = size.value) => Math.max(0, page) * pageSize;
  const pageOf = (currentOffset: number, pageSize = size.value) => Math.floor(currentOffset / pageSize) + 1;
  return { size, offset, pageOf };
}
