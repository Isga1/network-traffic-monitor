<script setup lang="ts">
import InfoHint from "@/components/common/InfoHint.vue";
import { computed, onMounted, ref } from "vue";
import { updatePacketColors } from "@/api/packets";
import type { PacketSummary } from "@/types";
import type { PacketColorSettings } from "@/types/coloring";
import { directions } from "@/utils/labels";
import { maxColorRules, newColorRule, packetColorMatcher, tcpFlagNames } from "@/utils/packets/coloring";

const props = defineProps<{ settings: PacketColorSettings; sample: PacketSummary | null }>();
const emit = defineEmits<{ close: []; saved: [settings: PacketColorSettings] }>();
const dialog = ref<HTMLDialogElement | null>(null);
const draft = ref<PacketColorSettings>({ ...props.settings, rules: props.settings.rules.map((rule) => ({
  ...rule, conditions: { ...rule.conditions, tcp_flags: [...rule.conditions.tcp_flags] },
})) });
const selected = ref(0);
const rule = computed(() => draft.value.rules[selected.value]);
const busy = ref(false);
const error = ref("");

const numberOrNull = (value: unknown) => typeof value === "number" ? value : null;
const textOrNull = (value: string | null) => value?.trim() || null;
const payload = computed<PacketColorSettings>(() => ({ ...draft.value, rules: draft.value.rules.map((entry) => {
  const c = entry.conditions;
  return { ...entry, name: entry.name.trim(), conditions: { ...c,
    protocol: textOrNull(c.protocol), source_ip: textOrNull(c.source_ip), destination_ip: textOrNull(c.destination_ip),
    source_port: numberOrNull(c.source_port), destination_port: numberOrNull(c.destination_port),
    min_length: numberOrNull(c.min_length), max_length: numberOrNull(c.max_length),
  } };
}) }));
const preview = computed(() => props.sample ? packetColorMatcher(payload.value)(props.sample) : undefined);

function addRule() {
  draft.value.rules.push(newColorRule());
  selected.value = draft.value.rules.length - 1;
}
function moveRule(delta: number) {
  const index = selected.value;
  const target = index + delta;
  const entries = draft.value.rules;
  const current = entries[index], next = entries[target];
  if (!current || !next) return;
  entries[index] = next;
  entries[target] = current;
  selected.value = target;
}
function deleteRule() {
  draft.value.rules.splice(selected.value, 1);
  selected.value = Math.max(0, Math.min(selected.value, draft.value.rules.length - 1));
}
function reset() {
  draft.value.enabled = true;
  draft.value.rules = [];
  selected.value = 0;
  error.value = "";
}
async function save() {
  busy.value = true;
  error.value = "";
  try {
    const saved = await updatePacketColors(payload.value);
    emit("saved", saved);
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : "保存规则失败";
  } finally {
    busy.value = false;
  }
}
onMounted(() => dialog.value?.showModal());
</script>

<template>
  <dialog ref="dialog" class="removal-dialog coloring-dialog" aria-labelledby="coloring-title" @cancel.prevent="!busy && emit('close')">
    <form @submit.prevent="save">
      <div class="panel-header">
        <h2 id="coloring-title">报文着色规则<InfoHint label="着色顺序说明">按顺序使用第一个满足全部条件的启用规则，其余报文使用默认着色。</InfoHint></h2>
        <button type="button" class="text-button" :disabled="busy" @click="emit('close')">关闭</button>
      </div>
      <div class="coloring-body">
        <label class="coloring-enable"><input v-model="draft.enabled" :disabled="busy" type="checkbox" /> 启用自定义规则</label>
        <div class="coloring-grid">
          <div class="coloring-rule-list">
            <ol aria-label="着色顺序">
              <li v-for="(entry, index) in draft.rules" :key="index">
                <button type="button" class="coloring-rule-item" :class="{ active: selected === index }"
                  :aria-current="selected === index ? 'true' : undefined" @click="selected = index">
                  <i aria-hidden="true" :style="{ background: entry.color }" />
                  <span>{{ entry.name || "未命名规则" }}</span><small v-if="!entry.enabled">停用</small>
                </button>
              </li>
            </ol>
            <button type="button" class="button small" :disabled="busy || draft.rules.length >= maxColorRules" @click="addRule">添加着色规则</button>
          </div>
          <fieldset v-if="rule" class="coloring-fields" :disabled="busy">
            <label>规则名称<input v-model="rule.name" required maxlength="60" name="rule-name" /></label>
            <label>颜色<input v-model="rule.color" type="color" name="rule-color" /></label>
            <label class="coloring-enable"><input v-model="rule.enabled" type="checkbox" /> 启用此规则</label>
            <label>协议<input v-model="rule.conditions.protocol" placeholder="例如 tcp" maxlength="64" /></label>
            <label>源 IP<input v-model="rule.conditions.source_ip" maxlength="45" /></label>
            <label>目的 IP<input v-model="rule.conditions.destination_ip" maxlength="45" /></label>
            <label>源端口<input v-model.number="rule.conditions.source_port" type="number" min="0" max="65535" step="1" /></label>
            <label>目的端口<input v-model.number="rule.conditions.destination_port" type="number" min="0" max="65535" step="1" /></label>
            <label>方向<select v-model="rule.conditions.direction">
              <option :value="null">任意</option><option v-for="(label, direction) in directions" :key="direction" :value="direction">{{ label }}</option>
            </select></label>
            <label>最小帧长<input v-model.number="rule.conditions.min_length" type="number" min="0" max="4294967295" step="1" /></label>
            <label>最大帧长<input v-model.number="rule.conditions.max_length" type="number" min="0" max="4294967295" step="1" /></label>
            <fieldset class="coloring-flags">
              <legend>TCP Flags（须全部出现）</legend>
              <label v-for="flag in tcpFlagNames" :key="flag"><input v-model="rule.conditions.tcp_flags" type="checkbox" :value="flag" />{{ flag }}</label>
            </fieldset>
            <div class="coloring-order">
              <button type="button" class="button small" :disabled="selected === 0" @click="moveRule(-1)">上移</button>
              <button type="button" class="button small" :disabled="selected >= draft.rules.length - 1" @click="moveRule(1)">下移</button>
              <button type="button" class="text-button danger-text" @click="deleteRule">删除此规则</button>
            </div>
          </fieldset>
        </div>
        <p class="coloring-preview" :style="{ backgroundColor: preview?.color }" role="status">
          预览<template v-if="sample"> · #{{ sample.packet_id }} {{ sample.protocol }} · {{ preview?.label || "无着色匹配" }}</template>
          <template v-else> · 选中报文后显示规则命中结果</template>
        </p>
        <p v-if="error" class="notice error" role="alert">{{ error }}</p>
      </div>
      <div class="dialog-actions">
        <button type="button" class="button" :disabled="busy || (draft.enabled && !draft.rules.length)" @click="reset">恢复默认着色</button>
        <button type="submit" class="button primary" :disabled="busy">{{ busy ? "正在保存…" : "保存着色规则" }}</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.coloring-dialog { width: min(720px, calc(100vw - 32px)); max-height: calc(100dvh - 32px); }
.coloring-body { padding: 0 22px 14px; font-size: 12px; }
.coloring-help { margin: 7px 0 14px; }
.coloring-grid { display: grid; grid-template-columns: minmax(140px, 175px) 1fr; align-items: start; gap: 12px; }
.coloring-rule-list ol { margin: 0 0 12px; padding-left: 22px; max-height: 250px; overflow: auto; }
.coloring-rule-item { width: 100%; display: flex; align-items: center; gap: 5px; padding: 5px; text-align: left; border-radius: 4px; }
.coloring-rule-item.active { background: var(--selected); }
.coloring-rule-item span { flex: 1; min-width: 0; overflow-wrap: anywhere; }
.coloring-rule-item i { width: 10px; height: 10px; border-radius: 2px; flex: 0 0 auto; }
.coloring-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px 12px; margin: 0; padding: 10px; border: 1px solid var(--line); }
.coloring-fields > label { display: grid; gap: 4px; min-width: 0; }
.coloring-fields input:not([type=checkbox]), .coloring-fields select { min-width: 0; width: 100%; }
.coloring-fields input[type=color] { height: 29px; padding: 2px; }
.coloring-fields .coloring-enable, .coloring-enable, .coloring-flags label { display: inline-flex; align-items: center; gap: 5px; }
.coloring-flags, .coloring-order { grid-column: 1 / -1; display: flex; flex-wrap: wrap; gap: 6px 9px; }
.coloring-flags { padding: 8px; border: 1px solid var(--line); }
.coloring-preview { margin: 12px 0 0; padding: 8px 10px; border: 1px solid var(--line); border-radius: 4px; background: #f5f9ff; color: #304c40; }
@media (max-width: 540px) { .coloring-grid { grid-template-columns: 1fr; } }
</style>
