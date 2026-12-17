/**
 * Pure route detection shared by the tiny entry in main.ts. Kept dependency-free
 * so demo-only code stays lazy and production startup only evaluates this check.
 */
export function isDemoPath(pathname: string): boolean {
  const clean = pathname.replace(/\/+$/, '') || '/';
  return clean === '/demo';
}
