import { nextTick } from 'vue'
import { defineComponent, h, ref } from 'vue'
import { mount } from '@vue/test-utils'
import { afterEach, describe, expect, it } from 'vitest'
import UiNoticeBanner from './UiNoticeBanner.vue'

afterEach(() => {
  document.body.innerHTML = ''
})

describe('UiNoticeBanner', () => {
  it('触发 close 并在下一 tick 聚焦指定结果区目标', async () => {
    const Host = defineComponent({
      setup() {
        const shown = ref(true)
        return () =>
          h('div', [
            shown.value
              ? h(
                  UiNoticeBanner,
                  {
                    closeFocusTarget: '#focus-target',
                    onClose: () => {
                      shown.value = false
                    },
                  },
                  { default: () => '测速结束清空提示' },
                )
              : null,
            h(
              'div',
              { id: 'focus-target', tabindex: '-1', role: 'region' },
              '结果区域',
            ),
          ])
      },
    })
    const wrapper = mount(Host, { attachTo: document.body })
    const close = wrapper.get('.ui-notice-banner__close')
    await close.trigger('click')
    await nextTick()

    expect(wrapper.find('.ui-notice-banner').exists()).toBe(false)
    expect(document.activeElement).toBe(
      document.body.querySelector('#focus-target'),
    )
    wrapper.unmount()
  })

  it('目标缺失或未提供 closeFocusTarget 时不抛错也不移动焦点', async () => {
    const wrapper = mount(UiNoticeBanner, {
      props: { closeFocusTarget: '#missing' },
      slots: { default: '提示' },
      attachTo: document.body,
    })
    const button = wrapper.get('.ui-notice-banner__close').element as HTMLButtonElement
    button.focus()
    await wrapper.get('.ui-notice-banner__close').trigger('click')
    await nextTick()

    expect(wrapper.emitted('close')).toHaveLength(1)
    expect(document.activeElement).toBe(button)
    wrapper.unmount()
  })
})
