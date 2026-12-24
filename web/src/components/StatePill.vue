<script setup lang="ts">
import { Badge } from '@/components/ui/badge'
import { labels, type NodeState } from '@/lib/api'
defineProps<{ status: NodeState }>()
</script>
<template>
  <Badge variant="secondary" class="state-pill" :class="status"><i />{{ labels[status] }}</Badge>
</template>
