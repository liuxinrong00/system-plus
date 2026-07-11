# Operator Console Design Research

## Direction

Desktop-first “quiet industrial ledger”: dense, calm, evidence-oriented, semantic HTML, tinted light canvas, graphite navigation, deep-teal actions, compact tables, small radii, monospaced identifiers. No third-party scripts/fonts, decorative gradients, glass, oversized KPI cards, or mutation command palette.

## Information architecture

- Overview: action queue, critical alerts, quarantined members, drift, reconciliation required, approvals, active operations, recent audit.
- Fleet: Instances, Pools, Members.
- Observe: Health, Drift, Alerts, Jobs.
- Change: Operations and “Needs my approval”.
- Governance: Audit and chain verification.
- Detail pages preserve independent lifecycle, health, drift, and operation badges; unknown/stale never counts as healthy or in sync.

## Core interaction contract

- Resource pages expose `Plan…`, never direct mutation toggles.
- Dedicated operation review/apply views show target alias, exact safe diff, requester, approver, plan hash, expiry, preconditions, and impact.
- Requester sees self-approval disabled with a reason. The backend remains authoritative.
- Provider key input exists only on the approved apply view: password field, no reveal/copy/prefill/autofill, cleared after request handoff and on every refresh/error.
- `OUTCOME_UNKNOWN` shows reconciliation and no retry. HTTP 429 states “Backing off; key unchanged” and never offers switching.
- Drift is report-only in this release: investigation, snapshot, alert, and audit links only; no automatic overwrite/reconciliation action.
- Root, user/log deletion, bulk channel delete, arbitrary URL, Admin token, raw payload/header, database, and API-console surfaces are absent.

## Required screens and data

- Instance table: alias, lifecycle, health, drift, pool/channel counts, current operation, freshness.
- Pool table: owner, instance alias, target group, policy version, lifecycle, member/channel counts, health, drift, operation, freshness.
- Member table: pool/instance, provider, weight, allowed models, safe channel ID, lifecycle, desired/observed enabled state, health, drift, operation, freshness.
- Channel snapshot: safe ID/name, models, balance, sync time, config digest. Never display key fingerprint or masked suffix.
- Health table: resource, check class, health, last success/attempt, latency, consecutive failures, alert. Classes include NewAPI down, invalid channel, low balance, 429, and drift.
- Operation table/detail: immutable plan hash, requester/approver, stages, exact safe diff, attempt timeline, audit links.
- Alerts: severity and status are separate; acknowledgment is audited and is not resolution.
- Audit: safe identifiers, actor, action, outcome, operation, plan hash, correlation ID, hash-chain state; never a raw log viewer.

## Lifecycle presentation

Member lifecycle: Draft → Pending approval → Provisioning → Verifying → Active; failure/ambiguity → Quarantined; rotation uses successor create-disabled → verify → enable, then predecessor Active → Draining → Disabled. Deletion is excluded/manual. Operation lifecycle includes Planned, Awaiting approval, Approved/Awaiting secret, Applying, Succeeded, Failed safe, Outcome unknown, Reconciling, Stale, Expired, Rejected, Cancelled, and Manual intervention.

## Accessibility and states

- WCAG 2.2 AA; skip link, semantic landmarks/table/headings, visible focus, keyboard-complete flows, text+icon state, `aria-sort`, `aria-current`, exact UTC times, throttled live region, reduced-motion support, 200% zoom/reflow.
- First load retains table headers with nonanimated hidden skeletons; background refresh preserves stale rows.
- Distinct true-empty, filtered-empty, stale, partial error, unauthenticated, forbidden, missing, conflict, rate-limited, unavailable, expired-plan, and reconciliation-required states.
- Unknown/stale/failed health or drift never appears as green or as a zero-action count.
