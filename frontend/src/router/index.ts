import { createRouter, createWebHistory } from "vue-router";

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    {
      path: "/",
      name: "home",
      component: () => import("../views/HomeView.vue"),
      meta: {
        eyebrow: "NODE OBSERVATORY",
        title: "节点总览",
        description: "点击任意节点卡片，查看实时状态、持续监控与深度流量分析。",
      },
    },
    {
      path: "/node/:id",
      name: "node-detail",
      component: () => import("../views/NodeDetailView.vue"),
      meta: {
        eyebrow: "NODE DETAIL",
        title: "节点详情",
        description: "节点运行环境、持续监控与深度流量分析。",
      },
    },
    {
      path: "/admin",
      component: () => import("../components/layout/AdminLayout.vue"),
      redirect: { name: "admin-nodes" },
      children: [
        {
          path: "nodes",
          name: "admin-nodes",
          component: () => import("../views/NodesView.vue"),
          meta: {
            eyebrow: "EDGE NODES",
            title: "节点管理",
            description: "登记、部署与管理远程采集节点，发起即时抓包任务。",
          },
        },
        {
          path: "rules",
          name: "admin-rules",
          component: () => import("../views/RulesView.vue"),
          meta: {
            eyebrow: "ALERT POLICIES",
            title: "告警规则",
            description: "配置秒级流量阈值告警与异常检测策略。",
          },
        },
        {
          path: "storage",
          name: "admin-storage",
          component: () => import("../views/StorageView.vue"),
          meta: {
            eyebrow: "RETENTION",
            title: "存储策略",
            description: "配置原包配额、元数据保留周期与磁盘水位清理。",
          },
        },
        {
          path: "tasks",
          name: "admin-tasks",
          component: () => import("../views/TasksView.vue"),
          meta: {
            eyebrow: "IMPORT PIPELINE",
            title: "导入与任务",
            description: "上传本地 PCAP / PCAPNG 文件并追踪解析进度。",
          },
        },
        {
          path: "history",
          name: "admin-history",
          component: () => import("../views/HistoryView.vue"),
          meta: {
            eyebrow: "CAPTURE ARCHIVE",
            title: "历史批次管理",
            description: "检索、导出归档、清理原包或批量删除历史抓包批次。",
          },
        },
        {
          path: "appearance",
          name: "admin-appearance",
          component: () => import("../views/AppearanceView.vue"),
          meta: {
            eyebrow: "APPEARANCE",
            title: "主题与外观",
            description: "切换亮色/暗夜模式、毛玻璃质感预设与卡片密度。",
          },
        },
      ],
    },
    // Legacy routes redirected cleanly to the new structure
    { path: "/nodes", redirect: { name: "admin-nodes" } },
    { path: "/rules", redirect: { name: "admin-rules" } },
    { path: "/storage", redirect: { name: "admin-storage" } },
    { path: "/tasks", redirect: { name: "admin-tasks" } },
    { path: "/history", redirect: { name: "admin-history" } },
    { path: "/analysis", redirect: "/node/local?tab=analysis" },
    { path: "/monitor", redirect: "/node/local?tab=monitor" },
    { path: "/:pathMatch(.*)*", redirect: { name: "home" } },
  ],
  scrollBehavior() {
    return { top: 0 };
  },
});

export default router;
