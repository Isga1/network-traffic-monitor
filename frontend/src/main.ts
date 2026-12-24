import "./assets/tailwind.css";
import "./assets/main.css";
import "./assets/p20.css";
import "./assets/p201.css";
import "./assets/p21.css";
import "./assets/glass.css";

import { createApp } from "vue";
import { createPinia } from "pinia";
import router from "./router/index";
import App from "./components/layout/AuthShell.vue";
import { useThemeStore } from "./stores/theme";

const app = createApp(App);
app.use(createPinia());
useThemeStore();
app.use(router);
router.isReady().then(() => app.mount("#app"));
