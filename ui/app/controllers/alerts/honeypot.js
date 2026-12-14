/**
 * Copyright IBM Corp. 2015, 2026
 * SPDX-License-Identifier: BUSL-1.1
 */

import AlertsIndexController from './index';

const EVENT_LABELS = {
  detection: 'Token used',
  'self-report': 'Attacker self-report',
  'activity-summary': 'Activity summary',
};

// Details shown in their own section of the detail panel rather than in the
// key/value table.
const LONG_DETAILS = ['payload', 'activity'];

export default class AlertsHoneypotController extends AlertsIndexController {
  queryParams = ['pageSize', 'nextToken', 'searchTerm', 'currentAlert'];
  routeName = 'route:alerts.honeypot';

  get events() {
    return (this.model.alerts || []).map((alert) => {
      const d = alert.detail;
      const service = [alert.Namespace, alert.JobID, alert.TaskGroup, d.task]
        .filter(Boolean)
        .join('/');
      return {
        alert,
        eventLabel: EVENT_LABELS[d.event] || d.event || 'Event',
        eventClass: d.event || 'detection',
        tokenKind: d.token_kind || '-',
        service: service || 'unknown service',
        source: d.remote_addr || '-',
        reverseDns: d.reverse_dns,
        request: [d.method, d.path].filter(Boolean).join(' '),
        action: d.action,
        actionError: d.action_error,
      };
    });
  }

  get selectedEvent() {
    if (!this.currentAlert) return null;
    return this.events.find((e) => e.alert.ID === this.currentAlert) || null;
  }

  get selectedDetails() {
    const ev = this.selectedEvent;
    if (!ev) return [];
    return ev.alert.details.filter((d) => !LONG_DETAILS.includes(d.key));
  }
}
