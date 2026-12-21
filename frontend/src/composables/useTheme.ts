import { createGlobalState, useColorMode } from "@vueuse/core";
import { watchEffect } from "vue";

export const useTheme = createGlobalState(() => {
  const theme = useColorMode({
    attribute: "data-theme",
    storageKey: "monitor-theme",
  });
  watchEffect(() => {
    document.querySelector('meta[name="theme-color"]')
      ?.setAttribute("content", theme.value === "dark" ? "#0d1830" : "#d8eaff");
  });
  return theme;
});
