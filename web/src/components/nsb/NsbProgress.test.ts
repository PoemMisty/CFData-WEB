import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import NsbProgress from './NsbProgress.vue'
import type { TaskSnapshot } from '../../lib/ws/protocol'

/** 构造链路复验任务快照，默认处于运行中。 */
function reallinkSnapshot(overrides: Partial<TaskSnapshot> = {}): TaskSnapshot {
  return {
    label: '非标优选',
    mode: 'reallink',
    phase: '链路复验中',
    message: '',
    current: 1,
    total: 2,
    percent: 50,
    resultCount: 1,
    speedCount: 0,
    scanTotal: 0,
    scanSuccess: 1,
    scanFailed: 1,
    speedTotal: 0,
    speedSuccess: 0,
    speedFailed: 0,
    speedQualified: 0,
    testCount: 0,
    dcCount: 0,
    running: true,
    startedAt: 'r',
    updatedAt: 'r',
    ...overrides,
  }
}

describe('NsbProgress 链路复验占位符', () => {
  it('运行中保留/剔除显示“—”，已复验/总数照常显示', () => {
    const view = mount(NsbProgress, {
      props: { snapshot: reallinkSnapshot() },
    })

    expect(view.get('[role="progressbar"]').attributes('aria-valuetext')).toBe(
      '链路复验中 50%：已复验 1/2，保留 —',
    )
    expect(view.findAll('.nsb-progress__stats dd').map((item) => item.text())).toEqual([
      '1/2',
      '—',
      '—',
    ])
  })

  it('链路复验失败虽已结束但仍显示“—”', () => {
    const view = mount(NsbProgress, {
      props: {
        snapshot: reallinkSnapshot({
          phase: '链路复验失败',
          running: false,
          percent: 100,
          current: 2,
          total: 2,
        }),
      },
    })

    expect(view.get('[role="progressbar"]').attributes('aria-valuetext')).toBe(
      '链路复验失败 100%：已复验 2/2，保留 —',
    )
    expect(view.findAll('.nsb-progress__stats dd').map((item) => item.text())).toEqual([
      '2/2',
      '—',
      '—',
    ])
  })

  it('phase=链路复验完成 且已应用时显示真实保留/剔除数字', () => {
    const view = mount(NsbProgress, {
      props: {
        snapshot: reallinkSnapshot({
          phase: '链路复验完成',
          running: false,
          percent: 100,
          current: 2,
          total: 2,
          resultCount: 1,
          scanSuccess: 1,
          scanFailed: 1,
        }),
        reallinkApplied: true,
      },
    })

    expect(view.get('[role="progressbar"]').attributes('aria-valuetext')).toBe(
      '链路复验完成 100%：已复验 2/2，保留 1',
    )
    expect(view.findAll('.nsb-progress__stats dd').map((item) => item.text())).toEqual([
      '2/2',
      '1',
      '1',
    ])
  })

  it('phase=链路复验完成 但完整性守卫失败未应用时显示保留原表语义与“—”', () => {
    const view = mount(NsbProgress, {
      props: {
        snapshot: reallinkSnapshot({
          phase: '链路复验完成',
          running: false,
          percent: 100,
          current: 2,
          total: 2,
          resultCount: 1,
          scanSuccess: 1,
          scanFailed: 1,
        }),
        reallinkApplied: false,
      },
    })

    expect(view.get('.nsb-progress__phase').text()).toBe('复验结果未应用')
    expect(view.get('[role="progressbar"]').attributes('aria-valuetext')).toBe(
      '复验结果未应用 100%：已复验 2/2，保留 —，已保留原结果表',
    )
    expect(view.findAll('.nsb-progress__stats dd').map((item) => item.text())).toEqual([
      '2/2',
      '—',
      '—',
    ])
    expect(view.get('.nsb-progress__guard').text()).toContain('复验结果未应用，已保留原结果表')
    expect(view.text()).not.toContain('链路复验完成')
  })
})
