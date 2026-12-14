/**
 * Copyright IBM Corp. 2015, 2026
 * SPDX-License-Identifier: BUSL-1.1
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';
import { readError } from '../../utils/alerts';

export default class AlertsWebhooksRoute extends Route {
  @service token;

  async model() {
    const response = await this.token.authorizedRequest('/v1/alerts/webhooks');
    if (!response.ok) {
      return { webhooks: [], error: await readError(response) };
    }
    return { webhooks: (await response.json()) || [], error: null };
  }

  // ?preset=honeytoken opens the form for a webhook that receives honeypot
  // events, from the Honeypot tab.
  setupController(controller, model) {
    super.setupController(controller, model);
    if (controller.preset) {
      controller.newWebhook([controller.preset]);
      controller.preset = null;
    }
  }

  resetController(controller, isExiting) {
    if (isExiting) {
      controller.cancelEdit();
    }
  }
}
