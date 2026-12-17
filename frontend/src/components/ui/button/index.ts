import { cva, type VariantProps } from "class-variance-authority";

export { default as Button } from "./Button.vue";

export const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-xl text-xs font-medium transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400/60 disabled:pointer-events-none disabled:opacity-50",
  {
    variants: {
      variant: {
        default: "bg-white/75 text-ink-700 border border-white/70 shadow-sm hover:bg-white/95",
        primary: "bg-gradient-to-br from-brand-500 to-brand-700 text-white shadow-[0_10px_22px_-14px_rgba(15,106,81,.9)] hover:brightness-105",
        ghost: "text-brand-700 hover:bg-white/65",
        destructive: "bg-red-500/90 text-white hover:bg-red-600",
      },
      size: {
        default: "h-10 px-4",
        sm: "h-8 px-3 text-[11px]",
        icon: "h-8 w-8 p-0",
      },
    },
    defaultVariants: { variant: "default", size: "default" },
  },
);
export type ButtonVariants = VariantProps<typeof buttonVariants>;
