import { afterEach, describe, expect, it } from 'vitest'
import { getFocusableElements } from './focus'

afterEach(() => {
  document.body.innerHTML = ''
})

describe('getFocusableElements', () => {
  it('按 DOM 顺序返回可聚焦元素并排除禁用控件与 tabindex=-1', () => {
    const root = document.createElement('div')
    root.innerHTML = `
      <a href="/a">a</a>
      <button>b</button>
      <button disabled>c</button>
      <input />
      <div tabindex="-1">d</div>
      <div tabindex="0">e</div>
    `

    const elements = getFocusableElements(root)
    expect(elements.map((element) => element.textContent || element.tagName)).toEqual([
      'a',
      'b',
      'INPUT',
      'e',
    ])
  })
})
