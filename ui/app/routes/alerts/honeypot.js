/**
 * Copyright IBM Corp. 2015, 2026
 * SPDX-License-Identifier: BUSL-1.1
 */

import AlertsIndexRoute from './index';
import { HONEYTOKEN } from '../../utils/alerts';

// Honey token events, with the same paging and search as the history tab.
export default class AlertsHoneypotRoute extends AlertsIndexRoute {
  fixedType = HONEYTOKEN;
}
