<script setup lang="ts">
import {
  Activity,
  LayoutDashboard,
  History,
  ClipboardList,
  Upload,
  ChevronRight,
  ChevronDown,
  ArrowRight,
  FileText,
  X,
  Check,
  RefreshCw,
  Search,
  Network,
  Clock,
  Info,
  Filter,
  Trash2,
  Eraser,
  ChartNoAxesCombined,
  Download,
  GripHorizontal,
} from "@lucide/vue";
defineProps<{ name: string; size?: number }>();
const icons = {
  pulse: Activity,
  dashboard: LayoutDashboard,
  history: History,
  tasks: ClipboardList,
  upload: Upload,
  chevron: ChevronRight,
  down: ChevronDown,
  arrow: ArrowRight,
  file: FileText,
  close: X,
  check: Check,
  refresh: RefreshCw,
  search: Search,
  network: Network,
  clock: Clock,
  info: Info,
  filter: Filter,
  trash: Trash2,
  eraser: Eraser,
  chart: ChartNoAxesCombined,
  download: Download,
  grip: GripHorizontal,
};
</script>
<template>
  <component
    :is="icons[name as keyof typeof icons] || Activity"
    :size="size || 20"
    :stroke-width="1.65"
    aria-hidden="true"
  />
</template>
