/**
 * Copyright IBM Corp. 2015, 2026
 * SPDX-License-Identifier: BUSL-1.1
 */

import Controller from '@ember/controller';
import { action } from '@ember/object';
import { tracked } from '@glimmer/tracking';
import { service } from '@ember/service';
import { getOwner } from '@ember/owner';
import { ALERT_TYPES, readError } from '../../utils/alerts';

// WebhookForm holds the editable fields of one webhook.
class WebhookForm {
  @tracked id = '';
  @tracked name = '';
  @tracked url = '';
  @tracked format = 'json';
  @tracked headers = '';
  @tracked secret = '';
  @tracked types = [];
  @tracked namespaces = '';
  @tracked enabled = true;

  constructor(hook) {
    if (!hook) return;
    this.id = hook.ID;
    this.name = hook.Name;
    this.url = hook.URL;
    this.format = hook.Format || 'json';
    this.headers = Object.entries(hook.Headers || {})
      .map(([k, v]) => `${k}: ${v}`)
      .join('\n');
    this.secret = hook.Secret || '';
    this.types = [...(hook.Types || [])];
    this.namespaces = (hook.Namespaces || []).join(', ');
    this.enabled = hook.Enabled;
  }

  get isNew() {
    return !this.id;
  }

  toPayload() {
    const headers = {};
    for (const line of this.headers.split('\n')) {
      const idx = line.indexOf(':');
      if (idx <= 0) continue;
      headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
    const payload = {
      Name: this.name.trim(),
      URL: this.url.trim(),
      Format: this.format,
      Headers: headers,
      Secret: this.secret,
      Types: this.types,
      Namespaces: this.namespaces
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      Enabled: this.enabled,
    };
    if (this.id) payload.ID = this.id;
    return payload;
  }
}

export default class AlertsWebhooksController extends Controller {
  @service token;
  @service notifications;

  queryParams = ['preset'];
  @tracked preset = null;

  @tracked form = null;
  @tracked formError = null;
  @tracked isSaving = false;
  @tracked testResults = {};

  alertTypes = ALERT_TYPES;

  typeLabels(types) {
    if (!types || !types.length) return 'All except Honeypot';
    return types
      .map((t) => ALERT_TYPES.find((x) => x.key === t)?.label || t)
      .join(', ');
  }

  get rows() {
    return (this.model.webhooks || []).map((hook) => ({
      hook,
      types: this.typeLabels(hook.Types),
      namespaces: hook.Namespaces?.length ? hook.Namespaces.join(', ') : 'All',
      test: this.testResults[hook.ID],
    }));
  }

  refreshModel() {
    getOwner(this).lookup('route:alerts.webhooks').refresh();
  }

  @action
  newWebhook(types) {
    this.form = new WebhookForm();
    // Called with the click event from the Add button, or with a list of
    // types from a preset.
    if (Array.isArray(types)) this.form.types = types;
    this.formError = null;
  }

  @action
  editWebhook(hook) {
    this.form = new WebhookForm(hook);
    this.formError = null;
  }

  @action
  cancelEdit() {
    this.form = null;
    this.formError = null;
  }

  @action
  updateField(field, event) {
    const target = event.target;
    this.form[field] =
      target.type === 'checkbox' ? target.checked : target.value;
  }

  @action
  toggleType(key, event) {
    const types = this.form.types.filter((t) => t !== key);
    if (event.target.checked) types.push(key);
    this.form.types = types;
  }

  @action
  async saveWebhook(event) {
    event?.preventDefault();
    this.isSaving = true;
    this.formError = null;
    try {
      const payload = this.form.toPayload();
      const url = payload.ID
        ? `/v1/alerts/webhook/${encodeURIComponent(payload.ID)}`
        : '/v1/alerts/webhooks';
      const response = await this.token.authorizedRequest(url, {
        method: 'PUT',
        body: JSON.stringify(payload),
      });
      if (!response.ok) {
        this.formError = await readError(response);
        return;
      }
      this.notifications.add({
        title: `Webhook ${payload.Name} saved`,
        color: 'success',
      });
      this.form = null;
      this.refreshModel();
    } finally {
      this.isSaving = false;
    }
  }

  @action
  async deleteWebhook(hook) {
    const response = await this.token.authorizedRequest(
      `/v1/alerts/webhook/${encodeURIComponent(hook.ID)}`,
      { method: 'DELETE' },
    );
    if (!response.ok) {
      this.notifications.add({
        title: `Could not delete webhook ${hook.Name}`,
        message: await readError(response),
        color: 'critical',
      });
      return;
    }
    this.notifications.add({
      title: `Webhook ${hook.Name} deleted`,
      color: 'success',
    });
    this.refreshModel();
  }

  @action
  async testWebhook(hook) {
    this.testResults = { ...this.testResults, [hook.ID]: { pending: true } };
    const response = await this.token.authorizedRequest(
      `/v1/alerts/webhook/${encodeURIComponent(hook.ID)}/test`,
      { method: 'PUT' },
    );
    let result;
    if (!response.ok) {
      result = { success: false, message: await readError(response) };
    } else {
      const d = await response.json();
      result = d.Success
        ? { success: true, message: `Delivered (HTTP ${d.StatusCode})` }
        : {
            success: false,
            message: `Failed${d.StatusCode ? ` (HTTP ${d.StatusCode})` : ''}: ${d.Error}`,
          };
    }
    this.testResults = { ...this.testResults, [hook.ID]: result };
  }
}
