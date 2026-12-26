/**
 * Copyright IBM Corp. 2015, 2026
 * SPDX-License-Identifier: BUSL-1.1
 */

// Helpers shared by the alert history and webhook pages. These pages talk to
// the /v1/alerts endpoints directly rather than through ember-data.

export const ALERT_TYPES = [
  { key: 'alloc-failed', label: 'Allocation failed' },
  { key: 'node-down', label: 'Node down' },
  { key: 'job-dead', label: 'Job dead' },
  { key: 'honeytoken', label: 'Honeypot' },
];

export const HONEYTOKEN = 'honeytoken';

export function alertTypeLabel(type) {
  return ALERT_TYPES.find((t) => t.key === type)?.label || type;
}

// Turns an API alert into the shape the templates use.
// Periodic and parameterized children are named "<parent>/periodic-<time>"
// and "<parent>/dispatch-<time>-<id>".
const CHILD_JOB = /^(.+)\/((?:periodic|dispatch)-[^/]+)$/;

// alertResource lists what an alert is about from the outside in (parent job,
// child job, allocation; or node), one entry per line in the history table.
export function alertResource(alert) {
  const levels = [];
  const ns = alert.Namespace || 'default';
  if (alert.JobID) {
    const child = alert.JobID.match(CHILD_JOB);
    if (child) {
      levels.push({
        label: child[1],
        route: 'jobs.job',
        model: `${child[1]}@${ns}`,
      });
      levels.push({
        label: child[2],
        route: 'jobs.job',
        model: `${alert.JobID}@${ns}`,
      });
    } else {
      levels.push({
        label: alert.JobID,
        route: 'jobs.job',
        model: `${alert.JobID}@${ns}`,
      });
    }
    if (alert.AllocID) {
      // Allocation names repeat the job ID; keep only "<group>[<index>]".
      const name = alert.AllocName || '';
      const prefix = `${alert.JobID}.`;
      levels.push({
        label: name.startsWith(prefix) ? name.slice(prefix.length) : name,
        route: 'allocations.allocation',
        model: alert.AllocID,
        hint: alert.AllocID.split('-')[0],
      });
    }
  } else if (alert.NodeID) {
    levels.push({
      label: alert.NodeName || alert.NodeID.split('-')[0],
      route: 'clients.client',
      model: alert.NodeID,
    });
  }
  return levels.map((level, depth) => ({ ...level, depth }));
}

export function decorateAlert(alert) {
  const deliveries = alert.Deliveries || [];
  const delivered = deliveries.filter((d) => d.Success).length;
  const details = Object.keys(alert.Details || {})
    .sort()
    .map((key) => ({ key, value: alert.Details[key] }));
  return {
    ...alert,
    shortId: alert.ID.split('-')[0],
    typeLabel: alertTypeLabel(alert.Type),
    createTime: new Date(Math.floor(alert.CreateTime / 1000000)),
    jobRef: alert.JobID
      ? `${alert.JobID}@${alert.Namespace || 'default'}`
      : null,
    resource: alertResource(alert),
    detail: alert.Details || {},
    details,
    deliveries: deliveries.map((d) => ({
      ...d,
      time: d.Time ? new Date(Math.floor(d.Time / 1000000)) : null,
    })),
    deliverySummary: deliveries.length
      ? `${delivered}/${deliveries.length}`
      : '-',
    deliveryFailed: deliveries.length > 0 && delivered < deliveries.length,
  };
}

export async function readError(response) {
  const text = await response.text();
  return text || `${response.status} ${response.statusText}`;
}
