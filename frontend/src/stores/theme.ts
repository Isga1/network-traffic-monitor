import { defineStore } from "pinia";
import { computed, ref, watchEffect } from "vue";
import { usePreferredDark } from "@vueuse/core";
import {
  getGlassThemeTokens,
  type GlassColorPreset,
  type NodeCardSize,
  type ThemeMode,
} from "@/utils/glassTheme";

const STORAGE_KEYS = {
  themeMode: "ntm.themeMode",
  glassPreset: "ntm.glassPreset",
  cardSize: "ntm.cardSize",
  favorites: "ntm.favoriteNodes",
  lakeBackground: "ntm.lakeBackground",
  showLocalNode: "ntm.showLocalNode",
  disableAnimation: "ntm.disableAnimation",
} as const;

function readStorage<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  try {
    const val = localStorage.getItem(key);
    if (val && (allowed as readonly string[]).includes(val)) return val as T;
  } catch {
    /* ignore storage failures */
  }
  return fallback;
}

function readBool(key: string, fallback: boolean): boolean {
  try {
    const val = localStorage.getItem(key);
    if (val === "true") return true;
    if (val === "false") return false;
  } catch {
    /* ignore */
  }
  return fallback;
}

function readStringArray(key: string): string[] {
  try {
    const raw = localStorage.getItem(key);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

export const useThemeStore = defineStore("theme", () => {
  const themeMode = ref<ThemeMode>(
    readStorage(STORAGE_KEYS.themeMode, ["auto", "light", "dark"],
      readStorage("monitor-theme", ["auto", "light", "dark"], "auto")),
  );
  const glassPreset = ref<GlassColorPreset>(
    readStorage(
      STORAGE_KEYS.glassPreset,
      ["emerald", "soft", "contrast", "midnight"] as const,
      "emerald",
    ),
  );
  const cardSize = ref<NodeCardSize>(
    readStorage(STORAGE_KEYS.cardSize, ["compact", "comfortable", "large"] as const, "comfortable"),
  );
  const showLocalNode = ref<boolean>(readBool(STORAGE_KEYS.showLocalNode, true));
  const disableAnimation = ref<boolean>(readBool(STORAGE_KEYS.disableAnimation, false));
  const favoriteNodes = ref<string[]>(readStringArray(STORAGE_KEYS.favorites));

  const lakeBackground = ref(readBool(STORAGE_KEYS.lakeBackground, false));
  const systemDark = usePreferredDark();
  const isDark = computed(() =>
    themeMode.value === "auto" ? systemDark.value : themeMode.value === "dark",
  );

  function isFavorite(id: string) {
    return favoriteNodes.value.includes(id);
  }

  function toggleFavorite(id: string) {
    if (favoriteNodes.value.includes(id)) {
      favoriteNodes.value = favoriteNodes.value.filter((x) => x !== id);
    } else {
      favoriteNodes.value = [...favoriteNodes.value, id];
    }
    try {
      localStorage.setItem(STORAGE_KEYS.favorites, JSON.stringify(favoriteNodes.value));
    } catch {
      /* ignore */
    }
  }

  watchEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.themeMode, themeMode.value);
      localStorage.setItem(STORAGE_KEYS.glassPreset, glassPreset.value);
      localStorage.setItem(STORAGE_KEYS.cardSize, cardSize.value);
      localStorage.setItem(STORAGE_KEYS.lakeBackground, String(lakeBackground.value));
      localStorage.setItem(STORAGE_KEYS.showLocalNode, String(showLocalNode.value));
      localStorage.setItem(STORAGE_KEYS.disableAnimation, String(disableAnimation.value));
    } catch {
      /* ignore */
    }

    if (typeof document === "undefined") return;
    const root = document.documentElement;
    root.dataset.theme = isDark.value ? "dark" : "light";
    root.classList.toggle("dark", isDark.value);
    root.classList.toggle("reduce-motion", disableAnimation.value);
    root.style.colorScheme = isDark.value ? "dark" : "light";

    const tokens = getGlassThemeTokens(glassPreset.value);
    root.style.setProperty("--glass-light-card", tokens.lightCard);
    root.style.setProperty("--glass-light-card-hover", tokens.lightCardHover);
    root.style.setProperty("--glass-light-control", tokens.lightControl);
    root.style.setProperty("--glass-light-header", tokens.lightHeader);
    root.style.setProperty("--glass-light-text", tokens.lightText);
    root.style.setProperty("--glass-light-muted-text", tokens.lightMutedText);
    root.style.setProperty("--glass-light-border", tokens.lightBorder);
    root.style.setProperty("--glass-light-shadow", tokens.lightShadow);

    root.style.setProperty("--glass-dark-card", tokens.darkCard);
    root.style.setProperty("--glass-dark-card-hover", tokens.darkCardHover);
    root.style.setProperty("--glass-dark-control", tokens.darkControl);
    root.style.setProperty("--glass-dark-header", tokens.darkHeader);
    root.style.setProperty("--glass-dark-text", tokens.darkText);
    root.style.setProperty("--glass-dark-muted-text", tokens.darkMutedText);
    root.style.setProperty("--glass-dark-border", tokens.darkBorder);
    root.style.setProperty("--glass-dark-shadow", tokens.darkShadow);

    root.style.setProperty("--glass-accent", tokens.accent);
    root.style.setProperty("--glass-accent-soft", tokens.accentSoft);

    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute("content", isDark.value ? "#0b101b" : "#e8f1f8");
    }
  });

  return {
    themeMode,
    glassPreset,
    cardSize,
    showLocalNode,
    disableAnimation,
    favoriteNodes,
    isDark,
    lakeBackground,
    isFavorite,
    toggleFavorite,
  };
});
