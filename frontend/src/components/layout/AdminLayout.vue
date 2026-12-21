<script setup lang="ts">
import { computed } from "vue";
import { RouterView, useRoute, useRouter } from "vue-router";
import { storeToRefs } from "pinia";
import Icon from "@/components/common/AppIcon.vue";
import ErrorState from "@/components/states/ErrorState.vue";
import { useWorkspaceStore } from "@/stores/workspace";

const route = useRoute();
const router = useRouter();
const workspace = useWorkspaceStore();

const {
  nodes,
  sourceNodeId,
  health,
  connectionError,
  error,
  history,
  currentJob,
  pending,
  states,
} = storeToRefs(workspace);

const navItems = computed(() => [
  { name: "admin-nodes", label: "节点管理", icon: "network" },
  { name: "admin-rules", label: "告警规则", icon: "filter" },
  { name: "admin-storage", label: "存储策略", icon: "database" },
  {
    name: "admin-tasks",
    label: "离线导入",
    icon: "upload",
    dot: pending.value,
  },
  {
    name: "admin-history",
    label: "批次管理",
    icon: "history",
    count: history.value.total,
  },
  { name: "admin-appearance", label: "主题与外观", icon: "palette" },
]);

const pageMeta = computed(() => ({
  eyebrow: (route.meta.eyebrow as string) || "ADMIN CONSOLE",
  title: (route.meta.title as string) || "后台管理",
  description:
    (route.meta.description as string) || "管理采集节点、规则策略、存储配额与外观配置。",
}));

const showSourceSwitch = computed(() =>
  ["admin-rules", "admin-storage", "admin-history"].includes(String(route.name || "")),
);
</script>

<template>
  <div class="admin-shell">
    <aside class="admin-rail panel" aria-label="后台配置导航">
      <div class="rail-head">
        <span class="rail-eyebrow">ADMIN WORKSPACE</span>
        <strong>后台配置中心</strong>
      </div>

      <nav class="rail-nav">
        <button
          v-for="item in navItems"
          :key="item.name"
          type="button"
          class="rail-link"
          :class="{ active: route.name === item.name }"
          @click="router.push({ name: item.name })"
        >
          <Icon :name="item.icon" :size="17" />
          <span>{{ item.label }}</span>
          <span v-if="item.count !== undefined" class="rail-count">{{ item.count }}</span>
          <span v-if="item.dot" class="status-dot" />
        </button>
      </nav>

      <div class="rail-foot">
        <button
          type="button"
          class="rail-back-btn"
          @click="router.push({ name: 'home' })"
        >
          <Icon name="arrow-left" :size="15" />
          <span>返回节点卡片首页</span>
        </button>
      </div>
    </aside>

    <section class="admin-content">
      <div class="admin-heading">
        <div>
          <div class="eyebrow">{{ pageMeta.eyebrow }}</div>
          <h1>{{ pageMeta.title }}</h1>
          <p>{{ pageMeta.description }}</p>
        </div>

        <button
          type="button"
          class="button primary"
          :disabled="!health?.analysis_ready"
          @click="workspace.openUpload"
        >
          <Icon name="upload" :size="16" />
          {{ sourceNodeId ? "导入本地文件" : "导入抓包文件" }}
        </button>
      </div>

      <ErrorState
        v-if="error || connectionError"
        :message="error || connectionError"
        dismissible
        @retry="workspace.refresh"
        @close="
          error = '';
          connectionError = '';
        "
      />

      <div
        v-if="health && !health.analysis_ready"
        class="notice warning"
        role="alert"
      >
        <Icon name="info" :size="18" />
        <span>{{ health.tshark.message }}。本地导入不可用，历史结果和远程节点仍可访问。</span>
      </div>

      <div
        v-if="currentJob"
        class="notice job-notice"
        :class="{ error: currentJob.status === 'failed' }"
        role="status"
      >
        <span v-if="pending" class="spinner" />
        <Icon
          v-else
          :name="currentJob.status === 'completed' ? 'check' : 'info'"
          :size="18"
        />
        <span>
          <strong>{{ states[currentJob.status] }}</strong> · {{ currentJob.filename }}
          <template v-if="currentJob.status === 'analyzing'">
            · 已读取 {{ workspace.number(currentJob.processed_packets) }} 个包
          </template>
          <template v-if="currentJob.error"> · {{ currentJob.error.message }}</template>
        </span>
        <button
          v-if="!pending"
          class="icon-button"
          aria-label="关闭任务提示"
          @click="currentJob = null"
        >
          <Icon name="close" :size="16" />
        </button>
      </div>

      <div v-if="showSourceSwitch" class="source-switch">
        <label>
          <Icon name="network" :size="16" />数据来源
          <select
            :value="sourceNodeId"
            aria-label="数据来源"
            @change="workspace.switchSource(($event.target as HTMLSelectElement).value)"
          >
            <option value="">本地面板</option>
            <option
              v-for="node in nodes"
              :key="node.node_id"
              :value="node.node_id"
            >
              {{ node.name }}{{ node.reachability === "online" ? "" : " · 暂不可达" }}
            </option>
          </select>
        </label>
        <span>{{ sourceNodeId ? "配置与数据作用在选定节点" : "本地面板存储与规则配置" }}</span>
      </div>

      <RouterView />
    </section>
  </div>
</template>

<style scoped>
.admin-shell {
  max-width: 1320px;
  margin: 0 auto;
  padding: 20px 20px 44px;
  display: grid;
  grid-template-columns: 236px minmax(0, 1fr);
  gap: 20px;
  align-items: start;
}

.admin-rail {
  position: sticky;
  top: 78px;
  padding: 16px 12px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.rail-head {
  padding: 4px 8px 8px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  border-bottom: 1px solid rgba(148, 163, 184, 0.2);
}

.rail-eyebrow {
  font-size: 9.5px;
  letter-spacing: 1.3px;
  opacity: 0.65;
}

.rail-head strong {
  font-size: 14.5px;
  font-weight: 700;
}

.rail-nav {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.rail-link {
  display: flex;
  align-items: center;
  gap: 10px;
  height: 40px;
  padding: 0 12px;
  border-radius: 10px;
  font-size: 13px;
  font-weight: 500;
  color: var(--glass-light-muted-text);
  transition: background-color 0.16s ease, color 0.16s ease;
  text-align: left;
}

:global(.dark) .rail-link {
  color: var(--glass-dark-muted-text);
}

.rail-link:hover {
  background: rgba(148, 163, 184, 0.14);
}

.rail-link.active {
  background: linear-gradient(135deg, rgba(16, 185, 129, 0.22), rgba(16, 185, 129, 0.1));
  color: #047857;
  font-weight: 600;
}

:global(.dark) .rail-link.active {
  background: linear-gradient(135deg, rgba(16, 185, 129, 0.26), rgba(16, 185, 129, 0.12));
  color: #34d399;
}

.rail-count {
  margin-left: auto;
  font-size: 11px;
  padding: 1px 7px;
  border-radius: 999px;
  background: rgba(148, 163, 184, 0.18);
  font-variant-numeric: tabular-nums;
}

.rail-foot {
  padding-top: 10px;
  border-top: 1px solid rgba(148, 163, 184, 0.2);
}

.rail-back-btn {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  height: 36px;
  border-radius: 10px;
  font-size: 12.5px;
  font-weight: 500;
  background: rgba(148, 163, 184, 0.12);
  transition: background-color 0.15s ease;
}

.rail-back-btn:hover {
  background: rgba(16, 185, 129, 0.15);
}

.admin-content {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.admin-heading {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
}

.admin-heading h1 {
  font-size: 24px;
  font-weight: 700;
  margin: 4px 0 4px;
}

.admin-heading p {
  font-size: 13px;
  opacity: 0.78;
}

@media (max-width: 920px) {
  .admin-shell {
    grid-template-columns: 1fr;
    padding: 14px 14px 32px;
  }
  .admin-rail {
    position: static;
    padding: 10px;
  }
  .rail-head,
  .rail-foot {
    display: none;
  }
  .rail-nav {
    flex-direction: row;
    overflow-x: auto;
  }
  .rail-link {
    flex-shrink: 0;
    height: 34px;
    padding: 0 11px;
    font-size: 12px;
  }
}
</style>
