import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import CompactResultsTable from './CompactResultsTable.vue'
import type { ScanResult } from '../../lib/ws/protocol'

/** 精简命中夹具。 */
function hit(part: Partial<ScanResult> = {}): ScanResult {
  return {
    ip: '104.16.9.1',
    port: 80,
    dc: '',
    dcCountry: '',
    region: '',
    city: '',
    latencyStr: '',
    ...part,
  }
}

describe('CompactResultsTable IP 复制', () => {
  it('点击 IP 复制 ip:port / [ip]:port 并同步 title', async () => {
    const wrapper = mount(CompactResultsTable, {
      props: {
        results: [hit(), hit({ ip: '2001:db8::1', port: 8443 })],
      },
    })
    const buttons = wrapper.findAll('.compact-results__ip')
    expect(buttons[0].attributes('title')).toBe('复制 104.16.9.1:80')
    expect(buttons[1].attributes('title')).toBe('复制 [2001:db8::1]:8443')

    await buttons[0].trigger('click')
    await buttons[1].trigger('click')
    expect(wrapper.emitted('copy')).toEqual([['104.16.9.1:80'], ['[2001:db8::1]:8443']])
  })
})
