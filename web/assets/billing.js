// SPDX-License-Identifier: AGPL-3.0-only
// Экран оплаты PWA: разбор billing.json, ссылки провайдера и статус лицензии.
// Чистые функции без DOM — используются app.js и тестами Node.

export const BILLING_VERSION = 1;
export const MAX_BILLING_PLANS = 12;

function text(value, limit) {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  return trimmed.length > limit ? trimmed.slice(0, limit) : trimmed;
}

function normalizePlan(raw, index) {
  if (!raw || typeof raw !== 'object') return null;
  const months = Number(raw.months);
  if (!Number.isInteger(months) || months < 1 || months > 120) return null;
  const price = Number(raw.price);
  if (!Number.isFinite(price) || price < 0) return null;
  const currency = text(raw.currency, 8).toUpperCase();
  if (currency !== '' && !/^[A-Z]{3,8}$/.test(currency)) return null;
  const title = text(raw.title, 64) || `${months} мес.`;
  const id = text(raw.id, 32) || `plan-${index + 1}`;
  return { id, months, title, price, currency };
}

export function normalizeBillingConfig(raw) {
  const input = raw && typeof raw === 'object' ? raw : {};
  const provider = input.provider && typeof input.provider === 'object' ? input.provider : {};
  const url = text(provider.url, 512);
  const plans = [];
  const source = Array.isArray(input.plans) ? input.plans : [];
  for (let i = 0; i < source.length && plans.length < MAX_BILLING_PLANS; i++) {
    const plan = normalizePlan(source[i], i);
    if (plan !== null) plans.push(plan);
  }
  return {
    version: BILLING_VERSION,
    provider: {
      name: text(provider.name, 64),
      url: /^https:\/\//.test(url) ? url : '',
    },
    plans,
  };
}

export function buildCheckoutUrl(template, instanceId, months) {
  if (typeof template !== 'string' || !/^https:\/\//.test(template)) return '';
  if (typeof instanceId !== 'string' || instanceId === '') return '';
  const monthValue = Number(months);
  if (!Number.isInteger(monthValue) || monthValue < 1) return '';
  return template
    .replaceAll('{instance_id}', encodeURIComponent(instanceId))
    .replaceAll('{months}', String(monthValue));
}

export function formatPrice(price, currency) {
  const amount = Number(price);
  if (!Number.isFinite(amount) || amount < 0) return '';
  const code = typeof currency === 'string' ? currency.trim().toUpperCase() : '';
  if (amount === 0) return code ? `0 ${code}` : '0';
  return `${(amount / 100).toFixed(2)} ${code}`.trim();
}

export function normalizeHistory(raw) {
  const input = raw && typeof raw === 'object' ? raw : {};
  const source = Array.isArray(input.payments) ? input.payments : [];
  const out = [];
  for (const item of source) {
    if (!item || typeof item !== 'object') continue;
    const months = Number(item.months);
    const amount = Number(item.amount);
    if (!Number.isInteger(months) || months < 1) continue;
    if (!Number.isFinite(amount) || amount < 0) continue;
    out.push({
      paymentId: text(item.payment_id, 128),
      amount,
      currency: text(item.currency, 8).toUpperCase(),
      months,
      status: text(item.status, 16),
      createdAt: text(item.created_at, 32),
      paidAt: text(item.paid_at, 32),
    });
    if (out.length >= 20) break;
  }
  return out;
}

export function licenseSummary(license) {
  const data = license && typeof license === 'object' ? license : {};
  const status = text(data.status, 32) || 'unknown';
  const paid = text(data.paid_until, 32);
  const trial = text(data.trial_ends_at, 32);
  const grace = text(data.grace_until, 32);
  let detail = '';
  if (paid) {
    detail = `Оплачено до ${paid}`;
  } else if (trial) {
    detail = `Пробный период до ${trial}`;
  } else if (grace) {
    detail = `Льготный период до ${grace}`;
  }
  return { status, detail, paid, trial, grace };
}
