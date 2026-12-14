/**
 * Copyright IBM Corp. 2015, 2026
 * SPDX-License-Identifier: BUSL-1.1
 */

import Route from '@ember/routing/route';
import { service } from '@ember/service';
import { decorateAlert, readError } from '../../utils/alerts';

export default class AlertsIndexRoute extends Route {
  @service token;

  queryParams = {
    type: { refreshModel: true },
    pageSize: { refreshModel: true },
    nextToken: { refreshModel: true },
    searchTerm: { refreshModel: true },
  };

  async model({ type, pageSize, nextToken, searchTerm }) {
    const params = new URLSearchParams({ namespace: '*' });
    if (type) params.set('type', type);
    if (pageSize) params.set('per_page', pageSize);
    if (nextToken) params.set('next_token', nextToken);
    if (searchTerm) {
      const term = searchTerm.replace(/"/g, '\\"');
      params.set(
        'filter',
        `ID contains "${term}" or JobID contains "${term}" or NodeName contains "${term}" or Message contains "${term}"`,
      );
    }

    const response = await this.token.authorizedRequest(
      `/v1/alerts?${params.toString()}`,
    );
    if (!response.ok) {
      return { alerts: [], error: await readError(response), nextToken: null };
    }
    const alerts = (await response.json()) || [];
    return {
      alerts: alerts.map(decorateAlert),
      error: null,
      nextToken: response.headers.get('X-Nomad-NextToken'),
    };
  }
}
