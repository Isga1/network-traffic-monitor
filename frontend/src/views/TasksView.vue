<script setup lang="ts">
import { storeToRefs } from "pinia";
import { useWorkspaceStore } from "@/stores/workspace";
import { date, number } from "@/utils/format";
import { states } from "@/utils/labels";
import InfoHint from "@/components/common/InfoHint.vue";
import Icon from "@/components/common/AppIcon.vue";
import EmptyState from "@/components/ui/empty/EmptyState.vue";

const store = useWorkspaceStore();
const { jobs, loading, error } = storeToRefs(store);
const { loadJobs, run, selectCapture } = store;
</script>

<template>
  <section class="panel tasks-panel">
    <div class="panel-header">
      <h2>本地文件<span v-if="!loading && !error" class="count-pill">{{ number(jobs.total) }}</span><InfoHint label="任务刷新说明">自动刷新导入状态。解析完成后可打开对应的历史批次。</InfoHint></h2>
      <button class="button small" @click="run(() => loadJobs())">
        <Icon name="refresh" :size="15" />刷新
      </button>
    </div>
    <p v-if="loading && !jobs.items.length" class="empty" role="status">正在读取任务…</p>
    <div v-else-if="jobs.items.length" class="table-scroll">
      <table>
        <thead>
          <tr>
            <th>文件 / 任务 ID</th>
            <th>导入状态</th>
            <th class="numeric">已读取包数</th>
            <th>创建时间</th>
            <th>结果</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="job in jobs.items" :key="job.import_id">
            <td>
              <strong>{{ job.filename }}</strong><small class="job-id">{{
                job.import_id
              }}</small>
            </td>
            <td>
              <span
                class="badge"
                :class="
                  job.status === 'failed'
                    ? 'red'
                    : job.status === 'completed'
                      ? 'green'
                      : 'amber'
                "
                ><span
                  v-if="job.status === 'analyzing'"
                  class="spinner tiny"
                />{{ states[job.status] }}</span
              >
            </td>
            <td class="numeric"><span class="mobile-label">已读取包数 </span>{{ number(job.processed_packets) }}</td>
            <td><span class="mobile-label">创建时间 </span>{{ date(job.created_at) }}</td>
            <td>
              <button
                v-if="job.capture_id"
                class="text-button"
                @click="selectCapture(job.capture_id, '')"
              >
                查看分析<Icon name="arrow" :size="15" /></button
              ><span v-else-if="job.error" class="job-error">{{
                job.error.message
              }}</span
              ><span v-else class="muted">—</span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <EmptyState v-else-if="!error" class="py-4" description="暂无导入任务" />
    <div v-if="jobs.total > jobs.limit || jobs.offset" class="table-footer">
      <div class="pagination">
        <button
          :disabled="jobs.offset === 0"
          aria-label="上一页任务"
          @click="run(() => loadJobs(jobs.offset - jobs.limit))"
        >
          ‹</button
        ><span
          >{{ Math.floor(jobs.offset / jobs.limit) + 1 }} /
          {{ Math.max(1, Math.ceil(jobs.total / jobs.limit)) }}</span
        ><button
          :disabled="jobs.offset + jobs.limit >= jobs.total"
          aria-label="下一页任务"
          @click="run(() => loadJobs(jobs.offset + jobs.limit))"
        >
          ›
        </button>
      </div>
    </div>
  </section>
</template>

<style scoped>
.mobile-label { display: none; }
@media (max-width: 720px) {
  .mobile-label { display: inline; color: var(--secondary); }
  table, tbody, td { display: block; min-width: 0; width: auto; }
  thead { position: absolute; clip-path: inset(50%); width: 1px; height: 1px; overflow: hidden; }
  tr { display: grid; gap: 4px; padding: 12px 14px; border-top: 1px solid var(--line); }
  td, td.numeric { white-space: normal; overflow-wrap: anywhere; padding: 0; text-align: left; border: 0; }
}
</style>
