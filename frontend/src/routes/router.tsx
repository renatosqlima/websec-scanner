import { createBrowserRouter, type RouteObject } from 'react-router'
import { RootLayout } from './RootLayout'
import { NotFoundPage } from './NotFoundPage'
import { HomePage } from '@/features/scan/HomePage'
import { ScanPage } from '@/features/scan/ScanPage'

export const routes: RouteObject[] = [
  {
    path: '/',
    element: <RootLayout />,
    children: [
      { index: true, element: <HomePage /> },
      { path: 'scans/:scanId', element: <ScanPage /> },
      { path: '*', element: <NotFoundPage /> },
    ],
  },
]

export const router = createBrowserRouter(routes)
