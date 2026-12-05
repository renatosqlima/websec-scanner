import { defineConfig } from 'orval'

// Generates the typed API client + TanStack Query hooks from the backend OpenAPI contract.
// The backend must be running with the `api` profile on :8080.
export default defineConfig({
  websec: {
    input: { target: process.env.OPENAPI_URL ?? 'http://localhost:8080/v3/api-docs' },
    output: {
      mode: 'tags-split',
      target: 'src/api/generated',
      schemas: 'src/api/generated/model',
      client: 'react-query',
      httpClient: 'fetch',
      baseUrl: '',
      clean: true,
      prettier: true,
      // Throws ApiError on non-2xx, so TanStack Query sees failures as errors.
      override: {
        mutator: { path: 'src/lib/api-fetch.ts', name: 'apiFetch' },
        fetch: { includeHttpResponseReturnType: false },
      },
    },
  },
})
