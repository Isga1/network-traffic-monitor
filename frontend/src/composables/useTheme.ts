import { computed } from "vue";
import { useThemeStore } from "@/stores/theme";

export function useTheme() {
  const theme = useThemeStore();
  return computed<"light" | "dark">({
    get: () => theme.isDark ? "dark" : "light",
    set: mode => { theme.themeMode = mode; },
  });
}
