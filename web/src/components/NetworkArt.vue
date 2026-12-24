<template>
  <svg class="absolute inset-0 size-full" viewBox="0 0 800 680" fill="none" aria-hidden="true">
    <defs>
      <radialGradient id="signal-halo">
        <stop stop-color="white" stop-opacity=".24"/>
        <stop offset="1" stop-color="white" stop-opacity="0"/>
      </radialGradient>
      <linearGradient id="rack-top" x2=".8" y2="1">
        <stop stop-color="#636367"/><stop offset=".48" stop-color="#343437"/><stop offset="1" stop-color="#17171a"/>
      </linearGradient>
      <linearGradient id="rack-front">
        <stop stop-color="#252528"/><stop offset=".49" stop-color="#111113"/>
        <stop offset=".5" stop-color="#38383b"/><stop offset="1" stop-color="#141416"/>
      </linearGradient>
      <linearGradient id="wing" x1="0" y1=".8" x2=".9" y2="0">
        <stop stop-color="#a1a1aa"/><stop offset=".45" stop-color="#fafafa"/><stop offset="1" stop-color="#d4d4d8"/>
      </linearGradient>
      <linearGradient id="fold" x1=".25" y1="1" x2=".75" y2="0">
        <stop stop-color="#52525b"/><stop offset="1" stop-color="#e4e4e7"/>
      </linearGradient>
      <pattern id="floor" width="100" height="50" patternUnits="userSpaceOnUse">
        <path d="M0 0 100 50 M100 0 0 50" stroke="#fff" stroke-opacity=".16"/>
        <circle cx="50" cy="25" r="1.7" fill="#fff" fill-opacity=".55"/>
      </pattern>
      <radialGradient id="fade"><stop stop-color="white"/><stop offset="1" stop-color="white" stop-opacity="0"/></radialGradient>
      <mask id="floor-mask"><ellipse cx="400" cy="432" rx="540" ry="247" fill="url(#fade)"/></mask>
      <path id="lid" d="M-66 5Q-76 0-66-5L-10-33Q0-38 10-33L66-5Q76 0 66 5L10 33Q0 38-10 33Z"/>
      <g id="rack">
        <path d="M-71 0V22Q-71 25-66 27L-10 55Q0 60 10 55L66 27Q71 25 71 22V0" fill="url(#rack-front)" stroke="#71717a"/>
        <use href="#lid" fill="url(#rack-top)" stroke="#a1a1aa"/>
        <path d="M-57 17l27 13.5" stroke="#09090b" stroke-width="4" stroke-linecap="round"/>
        <path d="M20 39l3-1.5m6-3 3-1.5m6-3 3-1.5" stroke="white" stroke-width="3" stroke-linecap="round"/>
        <circle cx="56" cy="21" r="3.1" fill="white"/>
        <circle cx="56" cy="21" r="14" fill="url(#signal-halo)"/>
      </g>
      <g id="agent">
        <use href="#rack" y="27"/><use href="#rack"/>
        <path d="M-17-1l16 8M-10-5 6 3M-3-9l16 8" stroke="#18181b" stroke-width="3" stroke-linecap="round"/>
      </g>
      <path id="routes" d="M132 313l268 134 268-134M144 575l256-128 256 128"/>
    </defs>

    <!-- The four agents report to a central SSH hub. -->
    <ellipse cx="400" cy="354" rx="377" ry="303" fill="url(#signal-halo)" opacity=".52"/>
    <path d="M0 150H800V680H0Z" fill="url(#floor)" mask="url(#floor-mask)"/>
    <use href="#routes" stroke="#52525b" stroke-width="5"/>
    <use href="#routes" stroke="#d4d4d8" stroke-width="1.5"/>
    <use href="#routes" stroke="white" stroke-width="3" stroke-dasharray="16 120" stroke-linecap="round"/>
    <use href="#agent" transform="translate(132 266) scale(.85)"/>
    <use href="#agent" transform="translate(668 266) scale(.85)"/>
    <use href="#agent" transform="translate(144 513)"/>
    <use href="#agent" transform="translate(656 513)"/>
    <g transform="translate(400 360) scale(1.85)">
      <ellipse cy="47" rx="112" ry="57" fill="url(#signal-halo)"/>
      <use href="#lid" y="62" stroke="white" stroke-opacity=".23" stroke-dasharray="1 3"/>
      <use href="#rack" y="28"/>
      <use href="#lid" y="25" fill="white"/>
      <use href="#rack"/>
      <use href="#lid" transform="scale(.89)" fill="#18181b" stroke="#71717a" stroke-width=".6"/>
      <path d="m-24-7 19 4-6 11m12 1 19-9" stroke="white" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>
    </g>

    <!-- A folded notification lifts off from the terminal prompt. -->
    <path d="M400 322C257 291 230 233 279 214S359 244 312 257 276 193 352 169" stroke="white" stroke-opacity=".75" stroke-width="2" stroke-dasharray="5 7" stroke-linecap="round"/>
    <circle cx="400" cy="322" r="4" fill="white"/>
    <circle cx="400" cy="322" r="29" fill="url(#signal-halo)"/>
    <g stroke-linejoin="round">
      <ellipse cx="415" cy="164" rx="211" ry="146" fill="url(#signal-halo)" opacity=".55"/>
      <path d="M243 115 561 54 350 166Z" fill="url(#wing)" stroke="white"/>
      <path d="M350 166 561 54 372 229Z" fill="url(#fold)"/>
      <path d="M372 229 389 175 561 54Z" fill="#52525b"/>
      <path d="M389 175 561 54 478 254Z" fill="url(#wing)" stroke="white"/>
    </g>
  </svg>
</template>
