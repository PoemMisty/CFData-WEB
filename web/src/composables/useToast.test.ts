import { beforeEach, describe, expect, it } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { useToast } from './useToast'
import { useToastStore } from '../stores/toast'

beforeEach(() => {
  setActivePinia(createPinia())
})

describe('useToast', () => {
  it('success 推入成功提示并可手动关闭', () => {
    const toast = useToast()
    const store = useToastStore()

    const id = toast.success('扫描完成', 0)
    expect(store.items).toHaveLength(1)
    expect(store.items[0]).toMatchObject({ tone: 'success', message: '扫描完成' })

    toast.dismiss(id)
    expect(store.items).toHaveLength(0)
  })

  it('error 与 info 使用对应语气', () => {
    const toast = useToast()
    const store = useToastStore()

    toast.error('连接失败', 0)
    toast.info('正在重连', 0)
    expect(store.items.map((item) => item.tone)).toEqual(['error', 'info'])
  })

  it('clear 清空全部提示', () => {
    const toast = useToast()
    const store = useToastStore()

    toast.info('一', 0)
    toast.info('二', 0)
    toast.clear()
    expect(store.items).toHaveLength(0)
  })
})
