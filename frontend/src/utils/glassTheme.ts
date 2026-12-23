export type GlassColorPreset = "emerald" | "soft" | "contrast" | "midnight";
export type ThemeMode = "auto" | "light" | "dark";
export type NodeCardSize = "compact" | "comfortable" | "large";

export interface GlassThemeTokens {
  lightCard: string;
  lightCardHover: string;
  lightControl: string;
  lightHeader: string;
  lightText: string;
  lightMutedText: string;
  lightBorder: string;
  lightShadow: string;
  darkCard: string;
  darkCardHover: string;
  darkControl: string;
  darkHeader: string;
  darkText: string;
  darkMutedText: string;
  darkBorder: string;
  darkShadow: string;
  accent: string;
  accentSoft: string;
}

export const GLASS_PRESET_LABELS: Record<GlassColorPreset, string> = {
  emerald: "翡翠玻璃 (默认)",
  soft: "柔光极简",
  contrast: "高对比度",
  midnight: "午夜极光",
};

const PRESET_TOKENS: Record<GlassColorPreset, GlassThemeTokens> = {
  emerald: {
    lightCard: "rgba(241, 247, 245, 0.72)",
    lightCardHover: "rgba(248, 252, 250, 0.84)",
    lightControl: "rgba(232, 242, 238, 0.76)",
    lightHeader: "rgba(241, 247, 245, 0.76)",
    lightText: "#101816",
    lightMutedText: "#3d524c",
    lightBorder: "rgba(255, 255, 255, 0.72)",
    lightShadow: "0 10px 32px -10px rgba(15, 45, 36, 0.16)",
    darkCard: "rgba(13, 19, 28, 0.76)",
    darkCardHover: "rgba(17, 26, 38, 0.88)",
    darkControl: "rgba(15, 22, 34, 0.78)",
    darkHeader: "rgba(11, 16, 28, 0.78)",
    darkText: "#f1f5f9",
    darkMutedText: "#b8c7d4",
    darkBorder: "rgba(255, 255, 255, 0.14)",
    darkShadow: "0 12px 36px -8px rgba(0, 0, 0, 0.52)",
    accent: "#10b981",
    accentSoft: "rgba(16, 185, 129, 0.16)",
  },
  soft: {
    lightCard: "rgba(248, 250, 252, 0.82)",
    lightCardHover: "rgba(255, 255, 255, 0.92)",
    lightControl: "rgba(241, 245, 249, 0.85)",
    lightHeader: "rgba(241, 245, 249, 0.82)",
    lightText: "#14151a",
    lightMutedText: "#4b5563",
    lightBorder: "rgba(203, 213, 225, 0.65)",
    lightShadow: "0 8px 24px rgba(15, 23, 42, 0.10)",
    darkCard: "rgba(17, 24, 39, 0.84)",
    darkCardHover: "rgba(23, 32, 50, 0.92)",
    darkControl: "rgba(17, 24, 39, 0.82)",
    darkHeader: "rgba(15, 23, 42, 0.84)",
    darkText: "#f8fafc",
    darkMutedText: "#cbd5e1",
    darkBorder: "rgba(255, 255, 255, 0.12)",
    darkShadow: "0 8px 26px rgba(0, 0, 0, 0.44)",
    accent: "#14b8a6",
    accentSoft: "rgba(20, 184, 166, 0.16)",
  },
  contrast: {
    lightCard: "rgba(248, 250, 252, 0.92)",
    lightCardHover: "rgba(255, 255, 255, 0.98)",
    lightControl: "rgba(241, 245, 249, 0.92)",
    lightHeader: "rgba(241, 245, 249, 0.92)",
    lightText: "#080b12",
    lightMutedText: "#1f2937",
    lightBorder: "rgba(148, 163, 184, 0.55)",
    lightShadow: "0 10px 30px rgba(2, 6, 23, 0.18)",
    darkCard: "rgba(6, 10, 20, 0.90)",
    darkCardHover: "rgba(10, 16, 30, 0.96)",
    darkControl: "rgba(6, 10, 20, 0.90)",
    darkHeader: "rgba(6, 10, 20, 0.92)",
    darkText: "#ffffff",
    darkMutedText: "#e5e7eb",
    darkBorder: "rgba(255, 255, 255, 0.22)",
    darkShadow: "0 10px 34px rgba(0, 0, 0, 0.60)",
    accent: "#059669",
    accentSoft: "rgba(5, 150, 105, 0.20)",
  },
  midnight: {
    lightCard: "rgba(234, 244, 255, 0.78)",
    lightCardHover: "rgba(243, 248, 255, 0.90)",
    lightControl: "rgba(234, 244, 255, 0.84)",
    lightHeader: "rgba(234, 244, 255, 0.82)",
    lightText: "#0f172a",
    lightMutedText: "#334155",
    lightBorder: "rgba(199, 221, 255, 0.70)",
    lightShadow: "0 8px 30px rgba(30, 64, 175, 0.16)",
    darkCard: "rgba(7, 17, 31, 0.80)",
    darkCardHover: "rgba(11, 22, 40, 0.90)",
    darkControl: "rgba(7, 17, 31, 0.82)",
    darkHeader: "rgba(7, 17, 31, 0.84)",
    darkText: "#eaf2ff",
    darkMutedText: "#c7d2fe",
    darkBorder: "rgba(96, 165, 250, 0.24)",
    darkShadow: "0 8px 34px rgba(0, 0, 0, 0.54)",
    accent: "#38bdf8",
    accentSoft: "rgba(56, 189, 248, 0.18)",
  },
};

export function getGlassThemeTokens(preset: GlassColorPreset): GlassThemeTokens {
  return PRESET_TOKENS[preset] || PRESET_TOKENS.emerald;
}
