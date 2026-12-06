/** Which occurrence this is, when a check can repeat (e.g. one finding per JS library). */
export function evidenceSubject(evidence: Record<string, unknown>): string | null {
  if (typeof evidence.library === 'string') {
    const versions = Array.isArray(evidence.versions) ? evidence.versions.join(', ') : ''
    return versions ? `${evidence.library} ${versions}` : evidence.library
  }
  // Nuclei templates and ZAP rules: the name of the test that matched.
  if (typeof evidence.name === 'string') return evidence.name
  return null
}
