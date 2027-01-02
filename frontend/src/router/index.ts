import { createRouter, createWebHistory } from "vue-router";
import { viewNames, type ViewName } from "./names";
const StatusView = () => import("../views/StatusView.vue");

const pageTitles: Record<ViewName, string> = {
  analysis: "流量分析",
  history: "历史批次",
  tasks: "导入任务",
  nodes: "节点管理",
  rules: "告警规则",
  monitor: "持续监控",
  appearance: "主题与外观",
  storage: "存储策略",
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
        meta: { title: pageTitles[name] },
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
