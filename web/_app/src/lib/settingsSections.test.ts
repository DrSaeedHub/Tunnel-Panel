import { describe, expect, it } from 'vitest'

import { settingsPages } from './settingsSections'

describe('settings navigation groups', () => {
  it('organizes settings into three primary groups and keeps unknown categories discoverable', () => {
    const pages = settingsPages(['tunnel', 'routes', 'monitor', 'security', 'future'])
    const groupOf = (key: string) => pages.find((page) => page.key === key)?.group

    expect(groupOf('tunnel')).toBe('network')
    expect(groupOf('routes')).toBe('network')
    expect(groupOf('monitoring')).toBe('monitoring')
    expect(groupOf('appearance')).toBe('system')
    expect(groupOf('security')).toBe('system')
    expect(groupOf('account')).toBe('system')
    expect(new Set(pages.filter((page) => page.group !== 'other').map((page) => page.group))).toEqual(
      new Set(['network', 'monitoring', 'system']),
    )
    expect(groupOf('category-future')).toBe('other')
  })
})
