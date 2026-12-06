import { useMutation, useQueryClient } from '@tanstack/react-query'
import { getGetCurrentUserQueryKey, useGetCurrentUser } from '@/api/generated'
import type { CurrentUserResponse } from '@/api/generated/model'
import { apiFetch } from '@/lib/api-fetch'

/** The logged-in user, or null. GET /api/me answers 204 (empty body) when nobody is logged in. */
export function useCurrentUser() {
  const query = useGetCurrentUser({ query: { staleTime: 60_000 } })
  const user = (query.data as CurrentUserResponse | null | undefined) ?? null
  return { user, isPending: query.isPending }
}

/** Spring Security's logout filter (not part of the OpenAPI contract). */
export function useLogout() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: () => apiFetch<null>('/api/auth/logout', { method: 'POST' }),
    onSuccess: () => {
      queryClient.setQueryData(getGetCurrentUserQueryKey(), null)
      void queryClient.invalidateQueries()
    },
  })
}
