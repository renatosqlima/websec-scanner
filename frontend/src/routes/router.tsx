import { createBrowserRouter, type RouteObject } from 'react-router'
import { RootLayout } from './RootLayout'
import { NotFoundPage } from './NotFoundPage'
import { HomePage } from '@/features/scan/HomePage'
import { ScanPage } from '@/features/scan/ScanPage'
import { HistoryPage } from '@/features/scan/HistoryPage'
import { LoginPage } from '@/features/auth/LoginPage'
import { RequireAuth } from '@/features/auth/RequireAuth'
import { TargetsPage } from '@/features/targets/TargetsPage'

export const routes: RouteObject[] = [
  {
    path: '/',
    element: <RootLayout />,
    children: [
      { index: true, element: <HomePage /> },
      { path: 'scans/:scanId', element: <ScanPage /> },
      { path: 'entrar', element: <LoginPage /> },
      {
        path: 'historico',
        element: (
          <RequireAuth>
            <HistoryPage />
          </RequireAuth>
        ),
      },
      {
        path: 'sites',
        element: (
          <RequireAuth>
            <TargetsPage />
          </RequireAuth>
        ),
      },
      { path: '*', element: <NotFoundPage /> },
    ],
  },
]

export const router = createBrowserRouter(routes)
