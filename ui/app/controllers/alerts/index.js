/**
 * Copyright IBM Corp. 2015, 2026
 * SPDX-License-Identifier: BUSL-1.1
 */

import Controller from '@ember/controller';
import { action } from '@ember/object';
import { tracked } from '@glimmer/tracking';
import { getOwner } from '@ember/owner';
import { ALERT_TYPES, HONEYTOKEN } from '../../utils/alerts';

export default class AlertsIndexController extends Controller {
  queryParams = ['type', 'pageSize', 'nextToken', 'searchTerm', 'currentAlert'];

  @tracked type = null;
  @tracked pageSize = 25;
  @tracked nextToken = null;
  @tracked searchTerm = '';
  @tracked currentAlert = null;

  // Tokens of the pages before this one, for the Previous button.
  @tracked previousTokens = [];

  get optionsType() {
    return [
      { key: null, label: 'All' },
      ...ALERT_TYPES.filter((t) => t.key !== HONEYTOKEN).map((t) => ({
        key: t.key,
        label: t.label,
      })),
    ];
  }

  get selectedAlert() {
    if (!this.currentAlert) return null;
    return this.model.alerts.find((a) => a.ID === this.currentAlert) || null;
  }

  @action
  setType(type) {
    this.type = type;
    this.resetPagination();
  }

  @action
  resetPagination() {
    this.nextToken = null;
    this.previousTokens = [];
  }

  @action
  onSearch() {
    this.resetPagination();
  }

  @action
  nextPage() {
    this.previousTokens = [...this.previousTokens, this.nextToken];
    this.nextToken = this.model.nextToken;
  }

  @action
  previousPage() {
    const tokens = [...this.previousTokens];
    this.nextToken = tokens.pop() || null;
    this.previousTokens = tokens;
  }

  @action
  selectAlert(alert) {
    this.currentAlert = this.currentAlert === alert.ID ? null : alert.ID;
  }

  @action
  closeAlert() {
    this.currentAlert = null;
  }

  routeName = 'route:alerts.index';

  @action
  refresh() {
    getOwner(this).lookup(this.routeName).refresh();
  }
}
