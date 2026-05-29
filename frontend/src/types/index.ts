export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export type FindingCategory = 'sast' | 'secrets' | 'dependencies' | 'dast'

export type FindingStatus =
  | 'open'
  | 'in_remediation'
  | 'remediated'
  | 'false_positive'
  | 'accepted_risk'
  | 'closed'

export type ScanStatus = 'pending' | 'running' | 'completed' | 'failed' | 'cancelled'

export type PRStatus = 'open' | 'closed' | 'merged'

export interface Organization {
  id: number
  name: string
  slug: string
  github_org_id: number
  is_active: boolean
}

export interface Repository {
  id: number
  org_id: number
  name: string
  full_name: string
  default_branch: string
  last_scan_at: string | null
  is_allowed: boolean
  languages: string[]
}

export interface Scan {
  id: number
  repo_id: number
  status: ScanStatus
  scan_type: string
  started_at: string
  completed_at: string | null
  findings_count: Record<Severity, number>
  branch: string
}

export interface Finding {
  id: number
  scan_id: number
  repo_id: number
  title: string
  description: string
  severity: Severity
  category: FindingCategory
  status: FindingStatus
  file_path: string
  line_start: number
  line_end: number
  code_snippet: string | null
  rule_id: string | null
  cwe: string | null
  cvss_score: number | null
  created_at: string
}

export interface RemediationTask {
  id: number
  finding_id: number
  status: string
  approach: string | null
  branch_name: string | null
  risk_level: string | null
  auto_approved: boolean
}

export interface PullRequest {
  id: number
  remediation_task_id: number
  repo_id: number
  github_pr_number: number
  github_pr_url: string
  title: string
  status: PRStatus
  retest_passed: boolean | null
  created_at: string
}

export interface AuditLog {
  id: number
  agent_name: string
  user_id: number | null
  action: string
  resource_type: string
  resource_id: number | null
  result: 'success' | 'failure' | 'blocked'
  timestamp: string
}

export interface FindingsCount {
  critical: number
  high: number
  medium: number
  low: number
  info: number
}

export interface Policy {
  id: number
  name: string
  description: string
  is_active: boolean
  auto_approve_severities: Severity[]
  require_human_approval_for: Severity[]
  max_files_per_pr: number
  notify_on_severity: Severity[]
  scan_schedule_cron: string | null
}

export interface SlackConfig {
  id: number
  default_channel: string
  notify_on_severities: Severity[]
  is_connected: boolean
  webhook_url: string | null
}

export interface PaginatedResponse<T> {
  items: T[]
  total: number
  page: number
  per_page: number
  pages: number
}
