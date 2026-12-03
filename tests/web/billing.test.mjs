// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import test from 'node:test';

import {
  MAX_BILLING_PLANS,
  buildCheckoutUrl,
  formatPrice,
  licenseSummary,
  normalizeBillingConfig,
  normalizeHistory,
} from '../../web/assets/billing.js';

test('normalizeBillingConfig: пустой конфиг безопасен', () => {
  const cfg = normalizeBillingConfig(null);
  assert.equal(cfg.provider.url, '');
  assert.deepEqual(cfg.plans, []);
});

test('normalizeBillingConfig: только https и валидные тарифы', () => {
  const cfg = normalizeBillingConfig({
    provider: { name: 'Pay', url: 'http://pay.example.com' },
    plans: [
      { months: 1, title: 'Месяц', price: 500, currency: 'eur' },
      { months: 0, price: 100 },
      { months: 3, price: -1 },
      { months: 12, price: 4800, currency: 'EUR' },
      'мусор',
    ],
  });
  assert.equal(cfg.provider.name, 'Pay');
  assert.equal(cfg.provider.url, '');
  assert.deepEqual(
    cfg.plans.map((plan) => plan.months),
    [1, 12],
  );
  assert.equal(cfg.plans[0].currency, 'EUR');
});

test('normalizeBillingConfig: ограничивает количество тарифов', () => {
  const plans = Array.from({ length: MAX_BILLING_PLANS + 4 }, (_, index) => ({
    months: index + 1,
    price: 100,
  }));
  assert.equal(normalizeBillingConfig({ plans }).plans.length, MAX_BILLING_PLANS);
});

test('buildCheckoutUrl: подставляет instance_id и months', () => {
  const url = buildCheckoutUrl(
    'https://pay.example.com/c?instance={instance_id}&months={months}',
    '5f0c-1234',
    3,
  );
  assert.equal(url, 'https://pay.example.com/c?instance=5f0c-1234&months=3');
  assert.equal(buildCheckoutUrl('http://pay.example.com', 'id', 1), '');
  assert.equal(buildCheckoutUrl('https://pay.example.com', '', 1), '');
  assert.equal(buildCheckoutUrl('https://pay.example.com', 'id', 0), '');
});

test('formatPrice: копейки и валюта', () => {
  assert.equal(formatPrice(500, 'eur'), '5.00 EUR');
  assert.equal(formatPrice(0, 'EUR'), '0 EUR');
  assert.equal(formatPrice(-1, 'EUR'), '');
  assert.equal(formatPrice('x', 'EUR'), '');
});

test('normalizeHistory: валидные платежи и ограничение 20', () => {
  const raw = {
    payments: [
      {
        payment_id: 'pay-1',
        amount: 1000,
        currency: 'usd',
        months: 1,
        status: 'paid',
        created_at: '2026-01-01T00:00:00Z',
        paid_at: '2026-01-01T00:00:01Z',
      },
      { payment_id: 'bad', amount: 1, months: 0 },
      'мусор',
    ],
  };
  const history = normalizeHistory(raw);
  assert.equal(history.length, 1);
  assert.deepEqual(history[0], {
    paymentId: 'pay-1',
    amount: 1000,
    currency: 'USD',
    months: 1,
    status: 'paid',
    createdAt: '2026-01-01T00:00:00Z',
    paidAt: '2026-01-01T00:00:01Z',
  });
  const many = { payments: Array.from({ length: 25 }, () => ({ months: 1, amount: 1 })) };
  assert.equal(normalizeHistory(many).length, 20);
  assert.deepEqual(normalizeHistory(null), []);
});

test('licenseSummary: приоритет paid_until, затем trial, затем grace', () => {
  assert.deepEqual(licenseSummary({ status: 'active', paid_until: '2027-01-01T00:00:00Z' }), {
    status: 'active',
    detail: 'Оплачено до 2027-01-01T00:00:00Z',
    paid: '2027-01-01T00:00:00Z',
    trial: '',
    grace: '',
  });
  assert.equal(
    licenseSummary({ status: 'trial', trial_ends_at: '2026-12-01T00:00:00Z' }).detail,
    'Пробный период до 2026-12-01T00:00:00Z',
  );
  assert.equal(
    licenseSummary({ status: 'grace', grace_until: '2026-12-20T00:00:00Z' }).detail,
    'Льготный период до 2026-12-20T00:00:00Z',
  );
});
