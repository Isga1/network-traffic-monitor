<script setup lang="ts">
import { storeToRefs } from "pinia";
import { BellRing, HardDrive } from "@lucide/vue";
import { useWorkspaceStore } from "@/stores/workspace";
import Icon from "@/components/common/AppIcon.vue";

const store = useWorkspaceStore();
const { view, history, pending, sourceNodeId, recentCaptures, selectedId, health } = storeToRefs(store);
const { navigate, openContinuous, run, loadHistory, selectCapture, date } = store;
const appVersion = __MONITOR_VERSION__;
</script>

<template>
  <aside class="sidebar">
      <RouterLink class="brand" to="/" aria-label="流量观测台首页">
        <span class="brand-mark"><Icon name="pulse" :size="25" /></span>
        <span>流量观测台</span>
      </RouterLink>
      <div class="workspace-label">数据工作区</div>
      <nav class="primary-nav" aria-label="主导航">
        <button
          aria-label="流量分析"
          :class="{ active: view === 'analysis' }"
          @click="store.openAnalysis()"
        >
          <Icon name="dashboard" />流量分析<Icon
            class="nav-arrow"
            name="chevron"
            :size="15"
          />
        </button>
        <button
          aria-label="历史批次"
          :class="{ active: view === 'history' }"
          @click="navigate('history')"
        >
          <Icon name="history" />历史批次<span class="nav-count">{{
            history.total
          }}</span>
        </button>
        <button
          aria-label="导入任务"
          :class="{ active: view === 'tasks' }"
          @click="navigate('tasks')"
        >
          <Icon name="tasks" />导入任务<span
            v-if="pending"
            class="status-dot"
          />
        </button>
        <div class="workspace-label">后台配置</div>
        <button
          aria-label="节点管理"
          :class="{ active: view === 'nodes' }"
          @click="navigate('nodes')"
        >
          <Icon name="network" />节点管理
        </button>
        <button
          aria-label="告警规则"
          :class="{ active: view === 'rules' }"
          @click="navigate('rules')"
        >
          <BellRing :size="20" />告警规则
        </button>
        <button
          aria-label="持续监控"
          :class="{ active: view === 'monitor' }"
          @click="openContinuous"
        >
          <Icon name="pulse" />持续监控
        </button>
        <button
          aria-label="存储策略"
          :class="{ active: view === 'storage' }"
          @click="navigate('storage')"
        >
          <HardDrive :size="20" />存储策略
        </button>
      </nav>
      <div class="sidebar-section">
        <span>{{ sourceNodeId ? "最近采集" : "最近导入" }}</span><button
          class="icon-button"
          aria-label="刷新历史"
          @click="run(() => loadHistory(0))"
        >
          <Icon name="refresh" :size="14" />
        </button>
      </div>
      <div class="recent-list">
        <button
          v-for="item in recentCaptures"
          :key="item.capture_id"
          class="recent-item"
          :class="{ selected: selectedId === item.capture_id }"
          @click="selectCapture(item.capture_id, sourceNodeId, item.analysis_kind)"
        >
          <Icon name="file" :size="17" /><span
            ><strong :title="item.filename">{{ item.filename }}</strong
            ><small>{{ date(item.created_at) }}</small></span
          >
        </button>
        <p v-if="!recentCaptures.length" class="sidebar-empty">
          导入后，在这里快速访问
        </p>
      </div>
      <div class="sidebar-bottom">
        <div class="local-node">
          <span class="node-icon"><Icon name="network" :size="20" /></span
          ><span
            >本地分析节点<small
              ><i
                class="status-dot"
                :class="{ offline: !health?.analysis_ready }"
              />{{
                health?.analysis_ready ? "解析服务就绪" : "解析服务未就绪"
              }}</small
            ></span
          >
        </div>
        <div class="version">网络观测工作空间 <span>v{{ appVersion }}</span></div>
      </div>
    </aside>
</template>
