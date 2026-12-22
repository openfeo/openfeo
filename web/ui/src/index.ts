// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

// The OpenFeO design system in code (SPEC §8.4). Nothing here knows the API: every
// component takes plain props and emits plain events.
//
// The styles are three files a page loads in this order: `@openfeo/ui/tokens.css` (the custom
// properties and the two fonts), `@openfeo/ui/ofo.css` (the design system's own stylesheet)
// and `@openfeo/ui/additions.css` (what building the panel showed it lacked).

export { default as OfoAdvanced } from './components/OfoAdvanced.vue'
export { default as OfoBanner } from './components/OfoBanner.vue'
export { default as OfoButton } from './components/OfoButton.vue'
export { default as OfoCard } from './components/OfoCard.vue'
export { default as OfoChart } from './components/OfoChart.vue'
export { default as OfoChangeList } from './components/OfoChangeList.vue'
export { default as OfoChoice } from './components/OfoChoice.vue'
export { default as OfoCode } from './components/OfoCode.vue'
export { default as OfoChoiceGroup } from './components/OfoChoiceGroup.vue'
export { default as OfoDataTable } from './components/OfoDataTable.vue'
export { default as OfoDialog } from './components/OfoDialog.vue'
export { default as OfoEmpty } from './components/OfoEmpty.vue'
export { default as OfoField } from './components/OfoField.vue'
export { default as OfoFormSection } from './components/OfoFormSection.vue'
export { default as OfoIcon } from './components/OfoIcon.vue'
export { default as OfoInput } from './components/OfoInput.vue'
export { default as OfoInterfaceCard } from './components/OfoInterfaceCard.vue'
export { default as OfoMeter } from './components/OfoMeter.vue'
export { default as OfoNav } from './components/OfoNav.vue'
export { default as OfoPageHeader } from './components/OfoPageHeader.vue'
export { default as OfoPortStrip } from './components/OfoPortStrip.vue'
export { default as OfoSaveBar } from './components/OfoSaveBar.vue'
export { default as OfoSegmented } from './components/OfoSegmented.vue'
export { default as OfoSelect } from './components/OfoSelect.vue'
export { default as OfoShell } from './components/OfoShell.vue'
export { default as OfoSkeleton } from './components/OfoSkeleton.vue'
export { default as OfoStatTile } from './components/OfoStatTile.vue'
export { default as OfoStatusPill } from './components/OfoStatusPill.vue'
export { default as OfoTabs } from './components/OfoTabs.vue'
export { default as OfoThemeSwitch } from './components/OfoThemeSwitch.vue'
export { default as OfoToggle } from './components/OfoToggle.vue'
export { default as OfoWordmark } from './components/OfoWordmark.vue'
export type { NavEntry } from './components/OfoNav.vue'
export type { TabEntry } from './components/OfoTabs.vue'
export type { ChartMark, ChartPoint, ChartRule, ChartTick } from './chart'
export { ICONS } from './icons'
export type { IconName } from './icons'
export { sparkPath } from './spark'
export { applyTheme, chooseTheme, storedTheme, systemTheme, THEME_KEY } from './theme'
export type { Theme } from './theme'
export type { Tone } from './tone'
