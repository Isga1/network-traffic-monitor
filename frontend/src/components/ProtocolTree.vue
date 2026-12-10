<script setup lang="ts">
import type { ProtocolNode } from "../api";
const props = defineProps<{
  nodes: ProtocolNode[];
  selected?: ProtocolNode | null;
  depth?: number;
}>();
defineEmits<{ select: [node: ProtocolNode] }>();
function containsSelected(node: ProtocolNode): boolean {
  return props.selected === node || node.children.some(containsSelected);
}
</script>
<template>
  <ul class="protocol-tree" :class="{ nested: depth }">
    <li v-for="(node, index) in nodes" :key="`${node.name}-${index}`">
      <details
        v-if="node.children.length"
        :open="!depth || containsSelected(node)"
      >
        <summary
          :class="{ selected: selected === node }"
          @click="$emit('select', node)"
        >
          <span class="tree-label" :title="node.name">{{ node.label }}</span>
        </summary>
        <ProtocolTree
          :nodes="node.children"
          :depth="(depth || 0) + 1"
          :selected="selected"
          @select="$emit('select', $event)"
        />
      </details>
      <button
        v-else
        type="button"
        class="tree-leaf"
        :class="{ selected: selected === node }"
        :title="node.name"
        @click="$emit('select', node)"
      >
        {{ node.label }}
      </button>
    </li>
  </ul>
</template>
