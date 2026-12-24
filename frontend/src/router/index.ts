import { createRouter, createWebHistory } from "vue-router";
import { viewNames, type ViewName } from "./names";
const StatusView = () => import("../views/StatusView.vue");

const pageMeta: Record<ViewName, { title: string; description: string; eyebrow: string }> = {
  analysis: { eyebrow: "TRAFFIC INSIGHTS", title: "流量分析", description: "从每一个数据包，读懂网络的运行轨迹。" },
  history: { eyebrow: "CAPTURE ARCHIVE", title: "历史批次", description: "回看每次采集，随时继续分析。" },
  tasks: { eyebrow: "IMPORT PIPELINE", title: "导入任务", description: "追踪本地文件导入进度，查看解析结果。" },
  nodes: { eyebrow: "EDGE NODES", title: "节点管理", description: "连接采集节点，统一管理网络观测。" },
  rules: { eyebrow: "ALERT POLICIES", title: "告警规则", description: "用明确的阈值，定位流量变化。" },
  monitor: { eyebrow: "LIVE OBSERVABILITY", title: "持续监控", description: "连续观察节点流量，追踪分段、延迟与采集缺口。" },
  appearance: { eyebrow: "APPEARANCE", title: "主题与外观", description: "调整主题、背景和首页卡片的显示方式。" },
  storage: { eyebrow: "RETENTION", title: "存储策略", description: "查看容量、保留目标和磁盘水位。" },
};

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: "/", name: "home", component: StatusView, meta: { title: "节点状态" } },
    { path: "/node/:nodeId", name: "detail", component: StatusView, meta: { title: "节点详情" } },
    {
      path: "/admin",
      component: () => import("../App.vue"),
      redirect: { name: "nodes" },
      children: viewNames.map((name) => ({
        path: name,
        alias: `/${name}`,
        name,
        component: () => import(`../views/${name.charAt(0).toUpperCase()}${name.slice(1)}View.vue`),
        meta: pageMeta[name],
      })),
    },
    { path: "/:pathMatch(.*)*", redirect: { name: "home" } },
  ],
  scrollBehavior(_to, _from, saved) {
    return saved ?? { top: 0 };
  },
});

router.afterEach((to) => {
  document.title = `${to.meta.title} · 流量观测台`;
});

export default router;
