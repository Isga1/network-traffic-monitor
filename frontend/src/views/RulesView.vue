<script setup lang="ts">
import { storeToRefs } from "pinia";
import { useWorkspaceStore } from "@/stores/workspace";
import DetectionRules from "@/components/rules/DetectionRules.vue";
import RuleManager from "@/components/rules/RuleManager.vue";
const store = useWorkspaceStore();
const { sourceName, apiPrefix } = storeToRefs(store);

</script>

<template>
          <RuleManager :key="'threshold' + apiPrefix" :api-prefix="apiPrefix" :source-name="sourceName" />
          <DetectionRules :key="'detection' + apiPrefix" :api-prefix="apiPrefix" />
</template>
