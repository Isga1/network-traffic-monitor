<script setup lang="ts">
import { storeToRefs } from "pinia";
import { useWorkspaceStore } from "@/stores/workspace";
import StoragePolicy from "@/components/storage/StoragePolicy.vue";

const store = useWorkspaceStore();
const { apiPrefix } = storeToRefs(store);
</script>

<template>
        <StoragePolicy
          :key="apiPrefix"
          :api-prefix="apiPrefix"
        />

</template>
