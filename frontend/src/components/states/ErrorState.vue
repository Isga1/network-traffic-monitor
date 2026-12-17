<script setup lang="ts">
import Icon from "@/components/common/AppIcon.vue";
import Alert from "@/components/ui/alert/Alert.vue";
withDefaults(defineProps<{ message?: string; retryLabel?: string; variant?: "destructive" | "warning"; dismissible?: boolean }>(), {
  message: "请求失败，请稍后重试",
  retryLabel: "重新连接",
  variant: "destructive",
});
defineEmits<{ retry: []; close: [] }>();
</script>
<template>
  <Alert :variant="variant" role="alert" class="notice error">
    <Icon name="info" :size="18" />
    <span class="flex-1">{{ message }}</span>
    <button type="button" class="text-button" @click="$emit('retry')">{{ retryLabel }}</button>
    <button v-if="dismissible" type="button" class="icon-button" aria-label="关闭提示" @click="$emit('close')">
      <Icon name="close" :size="16" />
    </button>
  </Alert>
</template>
