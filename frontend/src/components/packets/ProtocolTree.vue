<script setup lang="ts">
import type { ProtocolNode } from "../../api/index";
defineProps<{
  nodes: ProtocolNode[];
  selected?: ProtocolNode | null;
  depth?: number;
  fieldIds: ReadonlyMap<ProtocolNode, string>;
  expanded: ReadonlySet<ProtocolNode>;
}>();
defineEmits<{ select: [node: ProtocolNode] }>();
</script>
<template>
  <ul class="protocol-tree" :class="{ nested: depth }">
    <li v-for="(node, index) in nodes" :key="`${node.name}-${index}`">
      <details v-if="node.children.length" :open="!depth || expanded.has(node)">
        <summary
          :class="{ selected: selected === node }"
          :data-field-id="fieldIds.get(node)"
          :data-field-name="node.name"
          @click="$emit('select', node)"
        >
          <span class="tree-label" :title="node.name">{{ node.label }}</span>
        </summary>
        <ProtocolTree
          :nodes="node.children"
          :depth="(depth || 0) + 1"
          :selected="selected"
          :field-ids="fieldIds"
          :expanded="expanded"
          @select="$emit('select', $event)"
        />
      </details>
      <button
        v-else
        type="button"
        class="tree-leaf"
        :class="{ selected: selected === node }"
        :data-field-id="fieldIds.get(node)"
        :data-field-name="node.name"
        :title="node.name"
        @click="$emit('select', node)"
      >
        {{ node.label }}
      </button>
    </li>
  </ul>
</template>
