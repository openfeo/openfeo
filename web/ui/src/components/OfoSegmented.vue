<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 Andrew Newton -->
<script setup lang="ts">
// Two to five views of the same data (Segmented.md): a chart's range, one LAN or all of them.
// It filters or rescales what is already on screen; a setting that needs Apply is a Choice,
// and whole pages are Tabs. An option may carry a count beside its label.
//
// In a table's row it is also a set of things to do to that row (hold a device to one of four
// shares): every click is said, the pressed option's too, since doing the same again is
// something a person may mean; and with `modelValue` '' nothing is pressed.
defineProps<{
  /** What the choice is of, for assistive tech. */
  label: string
  options: { value: string; label: string; count?: number }[]
  modelValue: string
  /** A size that fits a table's row. */
  small?: boolean
  /** Shown, pressed as it is, and not clickable: while what a click asked for is under way. */
  disabled?: boolean
}>()
const emit = defineEmits<{ 'update:modelValue': [value: string] }>()
</script>

<template>
  <div class="ofo-seg" :class="{ 'ofo-seg--sm': small }" role="group" :aria-label="label">
    <button
      v-for="option in options"
      :key="option.value"
      type="button"
      :disabled="disabled"
      :aria-pressed="option.value === modelValue ? 'true' : 'false'"
      @click="emit('update:modelValue', option.value)"
    >
      {{ option.label }}<span v-if="option.count !== undefined" class="ofo-tabs__count">{{ option.count }}</span>
    </button>
  </div>
</template>
