<script setup lang="ts">
import { ref } from 'vue'
import { Moon, Sun } from '@lucide/vue'
import { Button } from '@/components/ui/button'

const dark = ref(document.documentElement.classList.contains('dark'))
function toggleTheme() {
  dark.value = document.documentElement.classList.toggle('dark')
  try { localStorage.setItem('ssh-tg-theme', dark.value ? 'dark' : 'light') } catch { /* Session only. */ }
}
</script>

<template>
  <Button type="button" variant="ghost" size="icon-sm" :aria-label="dark ? '浅色模式' : '深色模式'"
    :title="dark ? '浅色模式' : '深色模式'" @click="toggleTheme">
    <Sun v-if="dark"/><Moon v-else/>
  </Button>
</template>
