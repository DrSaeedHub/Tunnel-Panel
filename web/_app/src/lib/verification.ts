import type { VerifyReport, RouteVerifyReport } from '@/lib/types'

/**
 * Whether an apply actually succeeded.
 *
 * A skipped check is neither a pass nor a failure and must not be counted as
 * either, and a non-fatal check that failed — peer reachability, which depends
 * on the far end existing yet — is reported without failing the operation.
 */
export function verificationPassed(report: VerifyReport | RouteVerifyReport | undefined): boolean {
  if (!report) return true
  if (report.ok) return true
  return !(report.checks ?? []).some((check) => check.fatal && !check.ok && !check.skipped)
}

export function verificationFailures(report: VerifyReport | RouteVerifyReport | undefined): string[] {
  if (!report) return []
  if (report.failures?.length) return report.failures
  return report.checks
    .filter((check) => check.fatal && !check.ok && !check.skipped)
    .map((check) => check.detail || check.name)
}