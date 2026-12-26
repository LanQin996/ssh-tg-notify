<script setup lang="ts">
import { computed, ref } from 'vue'
import { Copy, FileClock, HeartPulse, PackageCheck } from '@lucide/vue'
import { Button } from '@/components/ui/button'
import { clock, type Server } from '@/lib/api'
import { certificateLabels, certificateState } from '@/lib/appScope'
import { compareVersion, healthIssues, unitLabel, versionLabels } from '@/lib/serverList'

const props = defineProps<{ node:Server; now:number; limit:number; target:string; cached:boolean }>()
defineEmits<{ logs:[] }>()
const health = computed(()=>props.node.health)
const issues = computed(()=>healthIssues(props.node))
const comparison = computed(()=>compareVersion(props.node.version,props.target))
const cert = computed(()=>props.node.cert)
const feedback = ref('')
const commands = ['sudo lanqin-node update ssh --check','sudo lanqin-node update ssh']
async function copy(command:string) {
  try {
    await navigator.clipboard.writeText(command)
    feedback.value = '已复制：'+command
  } catch { feedback.value = '请选中上方命令手动复制。' }
}
</script>

<template>
  <section class="grid min-w-0 gap-3 border-t pt-4 text-sm">
    <h3 class="flex items-center gap-2 font-semibold"><HeartPulse class="size-4"/>运行状态</h3>
    <p v-if="node.status==='offline'" class="text-xs text-muted-foreground">分机已离线，以下组件和队列数据来自最后一次心跳。</p>
    <p v-if="issues.length" class="rounded-md bg-muted px-3 py-2 text-xs text-[var(--warn)]">{{issues.join(' · ')}}</p>
    <dl class="detail-list">
      <dt>最近登录</dt><dd>{{node.last_login ? clock(node.last_login) : '保留期内无记录'}} <Button size="xs" variant="link" @click="$emit('logs')"><FileClock/>查看记录</Button></dd>
      <template v-if="health">
        <dt>本机待补报</dt><dd class="tabular-nums">{{health.queued}} / {{limit}} 条<span :class="{'text-destructive':health.evicted>0}"> · 累计溢出淘汰 {{health.evicted}} 条</span></dd>
        <dt>分机 CLI</dt><dd>{{health.cli===null?'未知':health.cli?'已安装':'未检测到'}}</dd>
        <dt>证书定时器</dt><dd>{{unitLabel(health.cert,health.timer)}}</dd>
        <dt>Helper 套接字</dt><dd>{{unitLabel(health.helper,health.socket)}}</dd>
        <dt>Fail2ban 服务</dt><dd>{{unitLabel(health.fail2ban,health.jail_service)}}</dd>
      </template>
      <dt>证书联动</dt>
      <dd>
        <template v-if="cert">{{certificateLabels[certificateState(cert,now)]}}<span v-if="cert.total!==null"> · {{cert.total}} 个站点 · {{cert.failed}} 异常 · {{cert.expiring}} 到期预警</span></template>
        <template v-else>{{node.cert_pending_until?'等待 DNS 确认':'未授权'}}</template>
        <small v-if="cert?.updated" class="cell-sub">摘要接收于 {{clock(cert.updated)}}</small>
        <small v-if="node.cert_pending_until && node.cert_pending_until>now" class="cell-sub">配对申请将在 {{Math.ceil((node.cert_pending_until-now)/60)}} 分钟内到期</small>
      </dd>
    </dl>
    <p v-if="!health" class="text-xs leading-5 text-muted-foreground">尚无组件和队列数据。请确认 SSH Agent 已升级到 v1.12.0 或更高版本，反代保留 X-Agent-Health 请求头。</p>
    <p v-else class="text-xs leading-5 text-muted-foreground">按标准路径和 systemd 状态检测。Fail2ban 服务运行不代表 SSH 规则已生效。累计淘汰数从支持统计的队列开始计算。</p>
    <div class="grid min-w-0 gap-2 rounded-lg border p-3">
      <h3 class="flex flex-wrap items-center gap-2 font-medium"><PackageCheck class="size-4"/>SSH Agent · {{versionLabels[comparison]}}</h3>
      <p class="text-xs text-muted-foreground">{{cached?'主控缓存':'主控版本参考'}} v{{target}}<span v-if="node.version_changed && node.previous_version"> · {{clock(node.version_changed)}} 从 v{{node.previous_version}} 变更</span></p>
      <p v-if="comparison==='newer'" class="text-xs">分机版本更高，无需降级。</p>
      <template v-else-if="comparison!=='same'">
        <p v-if="health?.cli===false" class="text-xs leading-5">未检测到 CLI。请先按证书分机指南验签并从本地发行包执行 sudo bash ./install.sh --cli，无需重新配对。</p>
        <template v-else>
          <p class="text-xs leading-5">在独立分机本机依次检查、确认后升级。{{!health?.cli?'先确认已安装 lanqin-node。':''}}实际版本以本机配置的下载源与验签结果为准。与原生 Hub 同机时请通过主控安装器更新。</p>
          <div v-for="cmd in commands" :key="cmd" class="flex items-center justify-between gap-1 rounded-md bg-muted py-1 pl-2">
            <code class="min-w-0 break-all text-xs select-all">{{cmd}}</code>
            <Button size="icon-sm" variant="ghost" :aria-label="'复制 '+cmd" @click="copy(cmd)"><Copy/></Button>
          </div>
          <p v-if="feedback" class="break-all text-xs text-muted-foreground" role="status">{{feedback}}</p>
        </template>
      </template>
    </div>
  </section>
</template>
