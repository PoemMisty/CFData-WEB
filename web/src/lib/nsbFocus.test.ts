import { afterEach, describe, expect, it } from 'vitest'
import { focusNsbField } from './nsbFocus'

/** 清空测试 DOM。 */
afterEach(() => {
  document.body.innerHTML = ''
})

describe('focusNsbField', () => {
  it('混合输入首错聚焦 data-path 内的 textarea', () => {
    document.body.innerHTML = `
      <div data-path="nsb.mixed"><textarea id="mixed"></textarea></div>
      <button id="submit">开始</button>
    `
    focusNsbField('nsb.mixed')
    expect(document.activeElement?.id).toBe('mixed')
  })

  it('优先聚焦 input/select 且只在对应 data-path 内查找', () => {
    document.body.innerHTML = `
      <div data-path="nsb.sourceURL"><input id="url" /></div>
      <input id="outside" />
    `
    focusNsbField('nsb.sourceURL')
    expect(document.activeElement?.id).toBe('url')
  })

  it('空路径或节点缺失时静默', () => {
    document.body.innerHTML = '<button id="submit">开始</button>'
    focusNsbField(null)
    expect(document.activeElement).toBe(document.body)
    focusNsbField('nsb.threads')
    expect(document.activeElement).toBe(document.body)
  })
})
