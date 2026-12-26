/**
 * Copyright IBM Corp. 2015, 2026
 * SPDX-License-Identifier: BUSL-1.1
 */

import { module, test } from 'qunit';
import { alertResource } from 'nomad-ui/utils/alerts';

const labels = (levels) => levels.map((l) => `${l.depth}:${l.label}`);

module('Unit | Utility | alerts', function () {
  test('a periodic child allocation is split into parent, child and allocation', function (assert) {
    const levels = alertResource({
      Namespace: 'batch',
      JobID: 'report/periodic-1700000000',
      AllocID: 'abcd1234-0000-0000-0000-000000000000',
      AllocName: 'report/periodic-1700000000.work[0]',
    });
    assert.deepEqual(labels(levels), [
      '0:report',
      '1:periodic-1700000000',
      '2:work[0]',
    ]);
    assert.strictEqual(levels[0].model, 'report@batch');
    assert.strictEqual(levels[1].model, 'report/periodic-1700000000@batch');
    assert.strictEqual(levels[2].route, 'allocations.allocation');
    assert.strictEqual(levels[2].hint, 'abcd1234');
  });

  test('dispatched children and plain jobs', function (assert) {
    assert.deepEqual(
      labels(alertResource({ JobID: 'task/dispatch-1700000000-1a2b3c4d' })),
      ['0:task', '1:dispatch-1700000000-1a2b3c4d'],
    );
    const plain = alertResource({ JobID: 'web' });
    assert.deepEqual(labels(plain), ['0:web']);
    assert.strictEqual(plain[0].model, 'web@default');
  });

  test('node alerts', function (assert) {
    assert.deepEqual(
      labels(alertResource({ NodeID: 'ffff0000-1111', NodeName: 'node-1' })),
      ['0:node-1'],
    );
    assert.deepEqual(labels(alertResource({ NodeID: 'ffff0000-1111' })), [
      '0:ffff0000',
    ]);
  });
});
