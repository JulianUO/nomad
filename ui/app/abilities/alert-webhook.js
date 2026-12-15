/**
 * Copyright IBM Corp. 2015, 2026
 * SPDX-License-Identifier: BUSL-1.1
 */

import AbstractAbility from './abstract';
import { or } from '@ember/object/computed';
import classic from 'ember-classic-decorator';

// Alert webhooks carry credentials and decide where honey token alarms go,
// so only management tokens may see or change them.
@classic
export default class AlertWebhook extends AbstractAbility {
  @or('bypassAuthorization', 'selfTokenIsManagement') canList;
  @or('bypassAuthorization', 'selfTokenIsManagement') canWrite;
}
