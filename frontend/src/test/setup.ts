import '@testing-library/jest-dom/vitest'
import { cleanup } from '@testing-library/react'
import { afterEach, beforeEach } from 'vitest'
import { setLocale } from '@/i18n/locale'

// Most page tests assert the Portuguese texts; tests of the English default switch back.
beforeEach(() => setLocale('pt-BR'))
afterEach(() => cleanup())
