<script setup lang="ts">
import { storeToRefs } from "pinia";
import { useWorkspaceStore } from "@/stores/workspace";
import { date, number } from "@/utils/format";
import { states } from "@/utils/labels";
import Icon from "@/components/common/AppIcon.vue";
import EmptyState from "@/components/ui/empty/EmptyState.vue";

const store = useWorkspaceStore();
const { jobs } = storeToRefs(store);
const { loadJobs, run, selectCapture } = store;
</script>

<template>
        <section class="panel tasks-panel">
          <div class="panel-header">
            <div>
              <h2>
                全部导入任务<span class="count-pill">{{ jobs.total }}</span>
              </h2>
              <p>等待解析 → 正在解析 → 导入完成 · 自动刷新</p>
            </div>
            <button class="button small" @click="run(() => loadJobs())">
              <Icon name="refresh" :size="15" />刷新
            </button>
          </div>
          <div class="table-scroll">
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
                  <td class="numeric">{{ number(job.processed_packets) }}</td>
                  <td>{{ date(job.created_at) }}</td>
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
                    ><span v-else class="muted">解析完成后可查询</span>
                  </td>
                </tr>
              </tbody>
            </table>
            <EmptyState
              v-if="!jobs.items.length"
              class="empty"
              description="暂无导入任务。"
            />
          </div>
          <div class="table-footer">
            <span>共 {{ jobs.total }} 个任务</span>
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
