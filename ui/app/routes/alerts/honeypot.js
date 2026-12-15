/**
 * Copyright IBM Corp. 2015, 2026
 * SPDX-License-Identifier: BUSL-1.1
 */

import AlertsIndexRoute from './index';
import { HONEYTOKEN } from '../../utils/alerts';

// Honey token events, with the same paging and search as the history tab,
// plus the webhooks they are sent to.
export default class AlertsHoneypotRoute extends AlertsIndexRoute {
  fixedType = HONEYTOKEN;

  async model(params) {
    const [events, webhooks] = await Promise.all([
      super.model(params),
      this.honeypotWebhooks(),
    ]);
    return { ...events, webhooks };
  }

  // Webhooks need a management token; without it the destinations box is hidden.
  async honeypotWebhooks() {
    try {
      const response = await this.token.authorizedRequest(
        '/v1/alerts/webhooks',
      );
      if (!response.ok) return null;
      const hooks = (await response.json()) || [];
      return hooks.filter((h) => (h.Types || []).includes(HONEYTOKEN));
    } catch {
      return null;
    }
  }
}
