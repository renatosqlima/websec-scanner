import { createBrowserRouter, type RouteObject } from 'react-router'
import { RootLayout } from './RootLayout'
import { NotFoundPage } from './NotFoundPage'
import { HomePage } from '@/features/scan/HomePage'
import { ScanPage } from '@/features/scan/ScanPage'
import { LoginPage } from '@/features/auth/LoginPage'

export const routes: RouteObject[] = [
  {
    path: '/',
    element: <RootLayout />,
    children: [
      { index: true, element: <HomePage /> },
      { path: 'scans/:scanId', element: <ScanPage /> },
      { path: 'entrar', element: <LoginPage /> },
      { path: '*', element: <NotFoundPage /> },
    ],
  },
]

export const router = createBrowserRouter(routes)
