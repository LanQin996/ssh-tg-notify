<template>
  <svg viewBox="0 0 624 440" fill="none" aria-hidden="true" class="network-art">
    <defs>
      <linearGradient id="plate" x1="0" x2="0.85" y1="0" y2="1">
        <stop stop-color="#fff"/><stop offset="1" stop-color="#e4f5f1"/>
      </linearGradient>
      <linearGradient id="edge" x1="0" x2="1">
        <stop stop-color="#c2e3dc"/><stop offset=".5" stop-color="#ebf8f6"/><stop offset=".51" stop-color="#b4d9d2"/><stop offset="1" stop-color="#9fccc3"/>
      </linearGradient>
      <linearGradient id="darkplate" x1="0" x2="1" y1="0" y2="1">
        <stop stop-color="#164843"/><stop offset="1" stop-color="#071f21"/>
      </linearGradient>
      <linearGradient id="lamp" x1="0" x2="1" y1="0" y2="1">
        <stop stop-color="#99ffed"/><stop offset="1" stop-color="#20deb3"/>
      </linearGradient>
      <filter id="soft" x="-55%" y="-100%" width="210%" height="350%"><feGaussianBlur stdDeviation="12"/></filter>
      <path id="cap" d="M-63 5 Q-73 0-63-5 L-10-33 Q0-38 10-33 L63-5 Q73 0 63 5 L10 33 Q0 38-10 33Z"/>
      <g id="unit">
        <path d="M-68 0 V19 Q-68 22-63 25 L-10 53 Q0 58 10 53 L63 25 Q68 22 68 19V0" fill="url(#edge)" stroke="#9dc9c2"/>
        <use href="#cap" fill="url(#plate)" stroke="#aad2cb"/>
        <path d="M-56 16l18 9" stroke="#5d908c" stroke-width="3.4" stroke-linecap="round"/>
        <path d="M17 36l3-1.6 M26 31.5l3-1.6 M35 27l3-1.6" stroke="#fff" stroke-width="3" stroke-linecap="round"/>
        <ellipse cx="55" cy="17" rx="3.2" ry="4" fill="#04957d"/>
      </g>
      <g id="server">
        <use href="#cap" y="75" fill="#218f7c" opacity=".25" filter="url(#soft)"/>
        <use href="#unit" y="47"/><use href="#unit" y="23.5"/><use href="#unit"/>
        <g transform="matrix(1 .52 -1 .52 0 0)" stroke="#7eafa6" stroke-width="2.6" stroke-linecap="round">
          <path d="M-9 -6V8 M-3 -6V8 M3 -6V8 M9 -6V8"/>
        </g>
      </g>
      <path id="lines" d="M311 232 140 143 M313 232 484 143 M312 234 127 332 M312 234 497 332 M312 236V79"/>
    </defs>
    <g stroke="#72bcae" opacity=".22">
      <path v-for="n in 13" :key="n" :d="'M'+(n*50-270)+' 420l760-400 M'+(n*50-20)+' 420l-760-400'"/>
    </g>
    <use href="#lines" stroke="#e7fffa" stroke-width="7"/>
    <use href="#lines" stroke="#3ebba2" stroke-width="2.5" stroke-dasharray="5 6" class="pulse-wire"/>
    <g fill="#0eae91" stroke="#eafffa" stroke-width="3.5">
      <circle cx="192" cy="170" r="6"/><circle cx="394" cy="190" r="6"/>
      <circle cx="211" cy="288" r="6"/><circle cx="450" cy="307" r="6"/>
    </g>
    <use href="#server" transform="translate(312 37) scale(.73)"/>
    <use href="#server" transform="translate(108 93) scale(.86)"/>
    <use href="#server" transform="translate(516 93) scale(.86)"/>
    <use href="#server" transform="translate(127 313) scale(.9)"/>
    <use href="#server" transform="translate(497 313) scale(.9)"/>
    <g transform="translate(312 182) scale(1.68)">
      <use href="#cap" fill="#107966" opacity=".4" y="48" filter="url(#soft)"/>
      <use href="#unit" y="23"/>
      <path d="M-68 2 V16 Q-68 19-63 21 L-10 49 Q0 54 10 49 L63 21 Q68 19 68 16V2" fill="#12b99a"/>
      <path d="M-68 0 V11 Q-68 14-63 16 L-10 44 Q0 49 10 44 L63 16 Q68 14 68 11V0" fill="#073d39"/>
      <use href="#cap" fill="url(#darkplate)" stroke="#28665d"/>
      <use href="#cap" transform="scale(.89)" stroke="#43786f" stroke-width=".65"/>
      <path d="m-24-7 19 5-4 13m13-3 19-10" stroke="url(#lamp)" stroke-linecap="round" stroke-linejoin="round" stroke-width="5"/>
    </g>
  </svg>
</template>
<style scoped>
.network-art { width: 100%; mask-image: radial-gradient(ellipse at center, #000 61%, transparent 77%); }
@media (prefers-reduced-motion: no-preference) {
  .pulse-wire { animation: travel 8s linear infinite; }
  @keyframes travel { to { stroke-dashoffset: -66; } }
}
</style>
