import { ref, watch } from "vue";
import type { Page } from "./api/index";

export type Sort = { sort: string; order: "asc" | "desc" };
export const pageSizes = [10, 20, 50, 100, 200];

export function usePageSize(list: string, fallback: number) {
  const key = "monitor.page-size." + list;
  const saved = Number(localStorage.getItem(key));
  const size = ref(pageSizes.includes(saved) ? saved : fallback);
  watch(size, (value) => localStorage.setItem(key, String(value)));
  return size;
}

export function nextSort(current: Sort | null, key: string): Sort {
  return { sort: key, order: current?.sort === key && current.order === "asc" ? "desc" : "asc" };
}

export async function checkedPage<T>(
  fetchPage: (offset: number) => Promise<Page<T>>, offset: number, sort?: Sort | null,
) {
  let page = await fetchPage(offset);
  const last = Math.floor(Math.max(0, page.total - 1) / page.limit) * page.limit;
  if (offset > last) page = await fetchPage(last);
  if (sort && (page.sort !== sort.sort || page.order !== sort.order)) {
    throw new Error("节点版本未提供此排序，请更新 Agent 后重试。");
  }
  return page;
}
