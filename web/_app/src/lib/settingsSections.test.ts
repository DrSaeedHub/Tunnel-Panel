import { describe, expect, it } from 'vitest'

import { settingsPages } from './settingsSections'

describe('settings navigation groups', () => {
  it('keeps network, observability, panel and security options in distinct groups', () => {
    const pages = settingsPages(['tunnel', 'routes', 'monitor', 'security', 'future'])
    const groupOf = (key: string) => pages.find((page) => page.key === key)?.group

    expect(groupOf('tunnel')).toBe('network')
    expect(groupOf('routes')).toBe('network')
    expect(groupOf('monitoring')).toBe('monitoring')
    expect(groupOf('appearance')).toBe('panel')
    expect(groupOf('security')).toBe('security')
    expect(groupOf('category-future')).toBe('other')
  })
})
