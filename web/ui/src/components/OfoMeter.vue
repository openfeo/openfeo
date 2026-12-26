<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 Andrew Newton -->
<script setup lang="ts">
import { computed } from 'vue'

// A number over a thin bar, for a table's cell: how much, and what share of a whole that is
// (a device's rate, and its share of the line). The bar is a picture whose fill is as wide as
// the share, said in an attribute: the page's content security policy allows no `style`
// attribute. With no share there is no bar, only the number: the whole is not known.
const props = defineProps<{
  /** The number, as text. */
  value: string
  /** From 0 to 1; more is drawn as the whole. Absent for no bar. */
  share?: number
  /** What the bar says, for a reader who cannot see it. */
  label: string
}>()

/** The fill's width in a track 100 wide. */
const filled = computed(() => {
  const share = props.share ?? 0
  return Number.isFinite(share) && share > 0 ? Math.round(Math.min(share, 1) * 1000) / 10 : 0
})
</script>

<template>
  <span class="ofo-meter">
    <span class="ofo-meter__value">{{ value }}</span>
    <svg v-if="share !== undefined" class="ofo-meter__bar" viewBox="0 0 100 4" preserveAspectRatio="none" role="img" :aria-label="label">
      <rect class="ofo-meter__track" x="0" y="0" width="100" height="4" />
      <rect class="ofo-meter__fill" x="0" y="0" :width="filled" height="4" />
    </svg>
  </span>
</template>
