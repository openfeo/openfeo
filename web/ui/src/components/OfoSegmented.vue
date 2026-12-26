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
const props = defineProps<{
  /** What the choice is of, for assistive tech. */
  label: string
  options: { value: string; label: string; count?: number }[]
  modelValue: string
  /** A size that fits a table's row. */
  small?: boolean
  /** Shown, pressed as it is, and not clickable: there is nothing to choose for now. */
  disabled?: boolean
  /**
   * What a click asked for is under way: shown as `disabled` is, and a click says nothing. The
   * buttons are not `disabled`, which would drop the focus of whoever pressed one with a key.
   */
  busy?: boolean
}>()
const emit = defineEmits<{ 'update:modelValue': [value: string] }>()
function choose(value: string): void {
  if (!props.busy) {
    emit('update:modelValue', value)
  }
}
</script>

<template>
  <div class="ofo-seg" :class="{ 'ofo-seg--sm': small }" role="group" :aria-label="label">
    <button
      v-for="option in options"
      :key="option.value"
      type="button"
      :disabled="disabled"
      :aria-disabled="busy ? 'true' : undefined"
      :aria-pressed="option.value === modelValue ? 'true' : 'false'"
      @click="choose(option.value)"
    >
      {{ option.label }}<span v-if="option.count !== undefined" class="ofo-tabs__count">{{ option.count }}</span>
    </button>
  </div>
</template>
