import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render } from '@testing-library/react'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { getGetCurrentUserQueryKey } from '@/api/generated'
import type { CurrentUserResponse } from '@/api/generated/model'
import { routes } from '@/routes/router'

/**
 * Renders the app's routes at `path` with a fresh QueryClient (no retries). The current user is
 * seeded (anonymous by default) so tests only see the fetch calls of the page under test.
 */
export function renderRoute(path: string, user: CurrentUserResponse | null = null) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  queryClient.setQueryData(getGetCurrentUserQueryKey(), user)
  const router = createMemoryRouter(routes, { initialEntries: [path] })
  const result = render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  )
  return { ...result, router, queryClient }
}

export function jsonResponse(status: number, body: unknown) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': status >= 400 ? 'application/problem+json' : 'application/json' },
  })
}
