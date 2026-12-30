import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { getCookie, setCookie, deleteCookie } from 'hono/cookie';

const app = new Hono();
const SESSION_COOKIE = 'sgr_session';

app.use('/api/*', cors());

// Helper waktu WIB (YYYY-MM-DD)
function getTodayWIB() {
  return new Date(Date.now() + 7 * 60 * 60 * 1000).toISOString().slice(0, 10);
}

// Helper format waktu WIB untuk custom_expiry Midtrans
function formatMidtransTimeWIB(ms = Date.now()) {
  const d = new Date(ms + 7 * 60 * 60 * 1000);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} +0700`;
}

function generateOrderCode(dateStr) {
  const compact = dateStr.replaceAll('-', '');
  const rand = crypto.randomUUID().replaceAll('-', '').slice(0, 6).toUpperCase();
  return `SGR-${compact}-${rand}`;
}

function isValidImageUrl(url) {
  if (!url) return true;
  return url.startsWith('/') || /^https?:\/\//i.test(url);
}

async function sha512Hex(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest('SHA-512', data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function base64UrlEncode(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function base64UrlDecode(str) {
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  const bin = atob(str.replaceAll('-', '+').replaceAll('_', '/') + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false;

  const iterations = Number(parts[1]);
  const saltHex = parts[2];
  const expectedHex = parts[3];
  if (!Number.isInteger(iterations) || iterations < 10000 || iterations > 100000) return false;
  if (!/^[0-9a-f]+$/i.test(saltHex) || !/^[0-9a-f]+$/i.test(expectedHex)) return false;

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: hexToBytes(saltHex), iterations, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  return timingSafeEqual(bytesToHex(new Uint8Array(bits)), expectedHex.toLowerCase());
}

async function signSessionToken(payload, secret) {
  const payloadB64 = base64UrlEncode(new TextEncoder().encode(JSON.stringify(payload)));
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payloadB64))
  );
  return `${payloadB64}.${base64UrlEncode(sig)}`;
}

async function verifySessionToken(token, secret) {
  if (!token || !secret || !token.includes('.')) return null;
  const [payloadB64, sigB64] = token.split('.');
  if (!payloadB64 || !sigB64) return null;

  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const expectedSig = base64UrlEncode(
    new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payloadB64)))
  );
  if (!timingSafeEqual(expectedSig, sigB64)) return null;

  try {
    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(payloadB64)));
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

function requireRole(allowedRoles) {
  return async (c, next) => {
    const secret = c.env.SESSION_SECRET;
    if (!secret) {
      return c.json({ error: 'SESSION_SECRET belum dikonfigurasi di server.' }, 503);
    }
    const token = getCookie(c, SESSION_COOKIE);
    const admin = await verifySessionToken(token, secret);
    if (!admin) return c.json({ error: 'Silakan login terlebih dahulu.' }, 401);
    if (!allowedRoles.includes(admin.role)) {
      return c.json({ error: 'Akses ditolak untuk peran ini.' }, 403);
    }
    c.set('admin', admin);
    await next();
  };
}

async function expireOverdueOrders(db) {
  const nowIso = new Date().toISOString();
  await db.batch([
    db
      .prepare(
        `UPDATE payments SET status = 'expired'
         WHERE status = 'pending' AND order_id IN (
           SELECT id FROM orders WHERE status = 'pending_payment' AND expires_at IS NOT NULL AND expires_at < ?
         )`
      )
      .bind(nowIso),
    db
      .prepare(
        `UPDATE orders SET status = 'expired', updated_at = CURRENT_TIMESTAMP
         WHERE status = 'pending_payment' AND expires_at IS NOT NULL AND expires_at < ?`
      )
      .bind(nowIso),
  ]);
}

async function createOrderRecord(db, input) {
  const {
    customerName,
    customerWa,
    orderType,
    pickupTime,
    paymentMethod,
    source,
    notes,
    items,
  } = input;

  const { results: settingsRows } = await db.prepare('SELECT key, value FROM settings').all();
  const settings = {};
  for (const row of settingsRows) settings[row.key] = row.value;

  const taxEnabled = settings.tax_enabled === '1';
  const taxPercent = Number(settings.tax_percent || 0);
  const timeoutMinutes = Number(settings.payment_timeout_minutes || 15);

  let subtotal = 0;
  const resolvedItems = [];

  for (const item of items) {
    const productId = Number(item.product_id);
    const qty = Number(item.quantity);
    if (!Number.isInteger(productId) || !Number.isInteger(qty) || qty < 1) {
      return { error: 'Data produk atau jumlah item tidak valid.', status: 400 };
    }

    const product = await db
      .prepare('SELECT * FROM products WHERE id = ? AND is_active = 1')
      .bind(productId)
      .first();

    if (!product) return { error: `Produk dengan ID ${productId} tidak ditemukan.`, status: 404 };
    if (product.stock < qty) {
      return { error: `Stok ${product.name} tidak mencukupi (sisa ${product.stock}).`, status: 400 };
    }

    let extraPrice = 0;
    const selectedVariants = [];
    if (Array.isArray(item.variant_ids) && item.variant_ids.length > 0) {
      const uniqueIds = [...new Set(item.variant_ids.map(Number).filter(Number.isInteger))];
      for (const vid of uniqueIds) {
        const v = await db
          .prepare('SELECT * FROM product_variants WHERE id = ? AND product_id = ?')
          .bind(vid, product.id)
          .first();
        if (v) {
          extraPrice += v.extra_price;
          selectedVariants.push({ group: v.group_name, option: v.option_name, extra: v.extra_price });
        }
      }
    }

    const unitPrice = product.base_price + extraPrice;
    const lineTotal = unitPrice * qty;
    subtotal += lineTotal;

    resolvedItems.push({
      product_id: product.id,
      product_name: product.name,
      selected_variants: JSON.stringify(selectedVariants),
      notes: String(item.notes || '').trim().slice(0, 150),
      quantity: qty,
      unit_price: unitPrice,
      line_total: lineTotal,
    });
  }

  const taxAmount = taxEnabled ? Math.round((subtotal * taxPercent) / 100) : 0;
  const totalAmount = subtotal + taxAmount;

  if (source === 'cashier' && paymentMethod === 'cash') {
    const received = Number(input.cashReceived);
    if (!Number.isFinite(received) || received < totalAmount) {
      return { error: `Uang tunai kurang dari total (${totalAmount}).`, status: 400 };
    }
  }

  const orderDate = getTodayWIB();
  const orderCode = generateOrderCode(orderDate);
  const expiresAt = new Date(Date.now() + timeoutMinutes * 60 * 1000).toISOString();

  const insertOrder = await db
    .prepare(
      `INSERT INTO orders (
        order_code, order_date, customer_name, customer_wa,
        order_type, pickup_time, source,
        subtotal, tax_amount, total_amount, status, notes, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_payment', ?, ?)`
    )
    .bind(
      orderCode, orderDate, customerName, customerWa,
      orderType, pickupTime, source,
      subtotal, taxAmount, totalAmount, notes, expiresAt
    )
    .run();

  const orderId = insertOrder.meta.last_row_id;

  const stmts = resolvedItems.map((ri) =>
    db
      .prepare(
        `INSERT INTO order_items (
          order_id, product_id, product_name, selected_variants,
          notes, quantity, unit_price, line_total
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .bind(orderId, ri.product_id, ri.product_name, ri.selected_variants, ri.notes, ri.quantity, ri.unit_price, ri.line_total)
  );

  stmts.push(
    db
      .prepare(
        `INSERT INTO payments (order_id, method, status, gateway_order_id)
         VALUES (?, ?, 'pending', ?)`
      )
      .bind(orderId, paymentMethod, paymentMethod === 'qris' ? orderCode : null)
  );

  await db.batch(stmts);

  return {
    order_id: orderId,
    order_code: orderCode,
    order_date: orderDate,
    subtotal,
    tax_amount: taxAmount,
    total_amount: totalAmount,
    payment_method: paymentMethod,
    status: 'pending_payment',
    expires_at: expiresAt,
  };
}

async function markOrderPaid(db, orderId, options = {}) {
  const { cashReceived = null, changeAmount = null, forceMethod = null, allowFromExpired = false } = options;

  const payUpdate = await db
    .prepare(
      `UPDATE payments
       SET status = 'paid',
           method = COALESCE(?, method),
           paid_at = CURRENT_TIMESTAMP,
           cash_received = COALESCE(?, cash_received),
           change_amount = COALESCE(?, change_amount)
       WHERE order_id = ? AND status IN (${allowFromExpired ? "'pending', 'expired'" : "'pending'"})`
    )
    .bind(forceMethod, cashReceived, changeAmount, orderId)
    .run();

  const existingOrder = await db
    .prepare('SELECT id, order_code, order_date, queue_number, status FROM orders WHERE id = ?')
    .bind(orderId)
    .first();

  if (!existingOrder) return { notFound: true };

  if (payUpdate.meta.changes === 0 && existingOrder.queue_number) {
    return { alreadyPaid: true, queue_number: existingOrder.queue_number, order_code: existingOrder.order_code };
  }

  let assignedQueue = existingOrder.queue_number;
  const allowedStatuses = allowFromExpired
    ? "('pending_payment', 'expired')"
    : "('pending_payment')";

  if (!assignedQueue) {
    for (let attempt = 0; attempt < 6; attempt++) {
      const nextRow = await db
        .prepare('SELECT COALESCE(MAX(queue_number), 0) + 1 AS next_q FROM orders WHERE order_date = ?')
        .bind(existingOrder.order_date)
        .first();
      const nextQ = nextRow?.next_q || 1;

      try {
        const upd = await db
          .prepare(
            `UPDATE orders
             SET queue_number = ?, status = 'preparing', updated_at = CURRENT_TIMESTAMP
             WHERE id = ? AND queue_number IS NULL AND status IN ${allowedStatuses}`
          )
          .bind(nextQ, orderId)
          .run();

        if (upd.meta.changes === 1) {
          assignedQueue = nextQ;
          break;
        }
        const latest = await db.prepare('SELECT queue_number FROM orders WHERE id = ?').bind(orderId).first();
        assignedQueue = latest?.queue_number ?? null;
        return { alreadyPaid: true, queue_number: assignedQueue, order_code: existingOrder.order_code };
      } catch (err) {
        if (String(err?.message || err).includes('UNIQUE')) continue;
        throw err;
      }
    }
  }

  const { results: items } = await db
    .prepare('SELECT product_id, quantity FROM order_items WHERE order_id = ?')
    .bind(orderId)
    .all();

  if (items.length > 0) {
    const stockStmts = items.map((it) =>
      db
        .prepare(
          `UPDATE products
           SET stock = CASE WHEN stock >= ? THEN stock - ? ELSE 0 END
           WHERE id = ?`
        )
        .bind(it.quantity, it.quantity, it.product_id)
    );
    await db.batch(stockStmts);
  }

  return { alreadyPaid: false, queue_number: assignedQueue, order_code: existingOrder.order_code };
}

// =========================================================================
// 1. ENDPOINT PUBLIK (Pembeli & Layar Status)
// =========================================================================
app.get('/api/health', (c) => {
  return c.json({ ok: true, store: 'Segerings', date_wib: getTodayWIB() });
});

app.get('/api/menu', async (c) => {
  const db = c.env.DB;
  const { results: settingsRows } = await db.prepare('SELECT key, value FROM settings').all();
  const settings = {};
  for (const row of settingsRows) settings[row.key] = row.value;

  const { results: products } = await db
    .prepare('SELECT * FROM products WHERE is_active = 1 ORDER BY id ASC')
    .all();

  const { results: variants } = await db
    .prepare('SELECT * FROM product_variants ORDER BY product_id ASC, id ASC')
    .all();

  const variantMap = {};
  for (const v of variants) {
    if (!variantMap[v.product_id]) variantMap[v.product_id] = {};
    if (!variantMap[v.product_id][v.group_name]) variantMap[v.product_id][v.group_name] = [];
    variantMap[v.product_id][v.group_name].push({
      id: v.id,
      option_name: v.option_name,
      extra_price: v.extra_price,
      is_required: v.is_required === 1,
    });
  }

  const isProd = c.env.MIDTRANS_IS_PRODUCTION === 'true';
  return c.json({
    store_name: settings.store_name || 'Segerings',
    tax_enabled: settings.tax_enabled === '1',
    tax_percent: Number(settings.tax_percent || 0),
    payment_timeout_minutes: Number(settings.payment_timeout_minutes || 15),
    snap_client_key: c.env.MIDTRANS_CLIENT_KEY || '',
    snap_js_url: isProd
      ? 'https://app.midtrans.com/snap/snap.js'
      : 'https://app.sandbox.midtrans.com/snap/snap.js',
    dev_simulation_enabled: c.env.ALLOW_DEV_SIMULATION === 'true',
    products: products.map((p) => ({
      ...p,
      variants: variantMap[p.id] || {},
    })),
  });
});

app.post('/api/orders', async (c) => {
  let body;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'Format JSON tidak valid.' }, 400);
  }

  const customerName = String(body.customer_name || '').trim().slice(0, 80);
  const customerWa = String(body.customer_wa || '').trim().slice(0, 25);
  const orderType = body.order_type;
  const pickupTime = body.pickup_time ? String(body.pickup_time).trim().slice(0, 20) : null;
  const paymentMethod = body.payment_method;
  const notes = String(body.notes || '').trim().slice(0, 200);
  const items = body.items;

  if (!customerName) return c.json({ error: 'Nama pemesan wajib diisi.' }, 400);
  if (!['dine_in', 'takeaway', 'remote'].includes(orderType)) {
    return c.json({ error: 'Jenis pesanan tidak valid.' }, 400);
  }
  if (orderType === 'remote') {
    if (!customerWa || !pickupTime) {
      return c.json({ error: 'Nomor WhatsApp dan jam ambil wajib diisi untuk pesanan jarak jauh.' }, 400);
    }
    if (paymentMethod !== 'qris') {
      return c.json({ error: 'Pesanan jarak jauh hanya menerima pembayaran QRIS.' }, 400);
    }
  }
  if (!['qris', 'cash'].includes(paymentMethod)) {
    return c.json({ error: 'Metode pembayaran tidak valid.' }, 400);
  }
  if (!Array.isArray(items) || items.length === 0) {
    return c.json({ error: 'Keranjang masih kosong.' }, 400);
  }

  const result = await createOrderRecord(c.env.DB, {
    customerName,
    customerWa,
    orderType,
    pickupTime,
    paymentMethod,
    source: orderType === 'remote' ? 'remote' : 'qr',
    notes,
    items,
  });

  if (result.error) return c.json({ error: result.error }, result.status || 400);
  return c.json(result, 201);
});

app.get('/api/orders/:orderCode', async (c) => {
  const db = c.env.DB;
  const orderCode = c.req.param('orderCode');

  const order = await db.prepare('SELECT * FROM orders WHERE order_code = ?').bind(orderCode).first();
  if (!order) return c.json({ error: 'Pesanan tidak ditemukan.' }, 404);

  if (
    order.status === 'pending_payment' &&
    order.expires_at &&
    order.expires_at < new Date().toISOString()
  ) {
    await db.batch([
      db.prepare(`UPDATE orders SET status = 'expired', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'pending_payment'`).bind(order.id),
      db.prepare(`UPDATE payments SET status = 'expired' WHERE order_id = ? AND status = 'pending'`).bind(order.id),
    ]);
    order.status = 'expired';
  }

  const { results: items } = await db.prepare('SELECT * FROM order_items WHERE order_id = ?').bind(order.id).all();
  const payment = await db
    .prepare('SELECT method, status, gateway_order_id, cash_received, change_amount, paid_at FROM payments WHERE order_id = ? ORDER BY id DESC LIMIT 1')
    .bind(order.id)
    .first();

  return c.json({
    ...order,
    items: items.map((i) => ({ ...i, selected_variants: JSON.parse(i.selected_variants || '[]') })),
    payment,
  });
});

app.post('/api/orders/:orderCode/snap', async (c) => {
  const db = c.env.DB;
  const orderCode = c.req.param('orderCode');
  const serverKey = c.env.MIDTRANS_SERVER_KEY;

  if (!serverKey) {
    return c.json({
      configured: false,
      message: 'Kunci Midtrans Sandbox belum diisi di .dev.vars. Gunakan tombol Simulasi Lunas (Dev Lokal) untuk uji alur.',
    });
  }

  const order = await db.prepare('SELECT * FROM orders WHERE order_code = ?').bind(orderCode).first();
  if (!order) return c.json({ error: 'Pesanan tidak ditemukan.' }, 404);
  if (order.status !== 'pending_payment') {
    return c.json({ error: `Pesanan tidak dapat dibayar (status: ${order.status}).` }, 400);
  }
  if (order.expires_at && order.expires_at < new Date().toISOString()) {
    await expireOverdueOrders(db);
    return c.json({ error: 'Batas waktu pembayaran sudah habis.' }, 400);
  }

  const payment = await db
    .prepare('SELECT * FROM payments WHERE order_id = ? ORDER BY id DESC LIMIT 1')
    .bind(order.id)
    .first();

  if (!payment || payment.method !== 'qris') {
    return c.json({ error: 'Pesanan ini bukan metode pembayaran QRIS.' }, 400);
  }
  if (payment.snap_token) {
    return c.json({ configured: true, snap_token: payment.snap_token, order_code: order.order_code });
  }

  const { results: items } = await db.prepare('SELECT * FROM order_items WHERE order_id = ?').bind(order.id).all();
  const itemDetails = items.map((it) => ({
    id: `P${it.product_id}`,
    price: it.unit_price,
    quantity: it.quantity,
    name: it.product_name.slice(0, 50),
  }));
  if (order.tax_amount > 0) {
    itemDetails.push({ id: 'TAX', price: order.tax_amount, quantity: 1, name: 'Pajak' });
  }

  const timeoutMinutes = Math.max(
    1,
    Math.ceil((new Date(order.expires_at).getTime() - Date.now()) / 60000)
  );
  const isProd = c.env.MIDTRANS_IS_PRODUCTION === 'true';
  const apiUrl = isProd
    ? 'https://app.midtrans.com/snap/v1/transactions'
    : 'https://app.sandbox.midtrans.com/snap/v1/transactions';

  const snapPayload = {
    transaction_details: {
      order_id: payment.gateway_order_id || order.order_code,
      gross_amount: order.total_amount,
    },
    item_details: itemDetails,
    customer_details: {
      first_name: order.customer_name,
      phone: order.customer_wa || undefined,
    },
    custom_expiry: {
      order_time: formatMidtransTimeWIB(),
      expiry_duration: timeoutMinutes,
      unit: 'minute',
    },
  };

  if (c.env.MIDTRANS_ENABLED_PAYMENTS) {
    snapPayload.enabled_payments = c.env.MIDTRANS_ENABLED_PAYMENTS.split(',').map((s) => s.trim()).filter(Boolean);
  }

  const mtRes = await fetch(apiUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      Authorization: `Basic ${btoa(`${serverKey}:`)}`,
    },
    body: JSON.stringify(snapPayload),
  });

  const mtData = await mtRes.json();
  if (!mtRes.ok || !mtData.token) {
    return c.json({ error: mtData.error_messages?.join(', ') || 'Gagal membuat transaksi Midtrans.' }, 502);
  }

  await db.prepare('UPDATE payments SET snap_token = ? WHERE id = ?').bind(mtData.token, payment.id).run();
  return c.json({ configured: true, snap_token: mtData.token, order_code: order.order_code });
});

app.post('/api/webhooks/midtrans', async (c) => {
  const signingKey = (c.env.MIDTRANS_WEBHOOK_KEY || c.env.MIDTRANS_SERVER_KEY || '').trim();
  if (!signingKey) return c.json({ error: 'Server/webhook key belum dikonfigurasi.' }, 503);

  let payload;
  try {
    payload = await c.req.json();
  } catch {
    return c.json({ error: 'Payload tidak valid.' }, 400);
  }

  const { order_id, status_code, gross_amount, signature_key, transaction_status, fraud_status } = payload;
  if (!order_id || !status_code || !gross_amount || !signature_key) {
    return c.json({ error: 'Field webhook tidak lengkap.' }, 400);
  }

  const expectedSig = await sha512Hex(`${order_id}${status_code}${gross_amount}${signingKey}`);
  const receivedSig = String(signature_key).trim().toLowerCase();
  if (!timingSafeEqual(expectedSig.toLowerCase(), receivedSig)) {
    return c.json({ error: 'Signature tidak valid.' }, 403);
  }

  const db = c.env.DB;
  const order = await db.prepare('SELECT * FROM orders WHERE order_code = ?').bind(order_id).first();
  if (!order) return c.json({ error: 'Pesanan tidak ditemukan.' }, 404);
  if (Math.round(Number(gross_amount)) !== order.total_amount) {
    return c.json({ error: 'Nominal tidak cocok.' }, 400);
  }

  if (
    transaction_status === 'settlement' ||
    (transaction_status === 'capture' && fraud_status === 'accept')
  ) {
    const result = await markOrderPaid(db, order.id, { allowFromExpired: true });
    return c.json({ ok: true, ...result });
  }

  if (['expire', 'cancel', 'deny'].includes(transaction_status)) {
    const newOrderStatus = transaction_status === 'expire' ? 'expired' : 'cancelled';
    const newPayStatus = transaction_status === 'expire' ? 'expired' : 'failed';
    await db.batch([
      db.prepare(`UPDATE orders SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'pending_payment'`).bind(newOrderStatus, order.id),
      db.prepare(`UPDATE payments SET status = ? WHERE order_id = ? AND status = 'pending'`).bind(newPayStatus, order.id),
    ]);
    return c.json({ ok: true, status: newOrderStatus });
  }

  return c.json({ ok: true, ignored: transaction_status });
});

app.post('/api/dev/simulate-pay/:orderCode', async (c) => {
  if (c.env.ALLOW_DEV_SIMULATION !== 'true') {
    return c.json({ error: 'Endpoint simulasi dinonaktifkan.' }, 403);
  }
  const db = c.env.DB;
  const orderCode = c.req.param('orderCode');
  const order = await db.prepare('SELECT id FROM orders WHERE order_code = ?').bind(orderCode).first();
  if (!order) return c.json({ error: 'Pesanan tidak ditemukan.' }, 404);

  const result = await markOrderPaid(db, order.id, { allowFromExpired: false });
  return c.json({ ok: true, ...result });
});

app.get('/api/status-board', async (c) => {
  const db = c.env.DB;
  const today = getTodayWIB();

  const { results } = await db
    .prepare(
      `SELECT order_code, queue_number, customer_name, status, order_type, pickup_time, updated_at
       FROM orders
       WHERE order_date = ? AND status IN ('preparing', 'ready') AND queue_number IS NOT NULL
       ORDER BY queue_number ASC`
    )
    .bind(today)
    .all();

  return c.json({
    date: today,
    server_time: new Date().toISOString(),
    preparing: results.filter((r) => r.status === 'preparing'),
    ready: results.filter((r) => r.status === 'ready'),
  });
});

// =========================================================================
// 2. AUTENTIKASI ADMIN & KASIR
// =========================================================================
app.post('/api/auth/login', async (c) => {
  const db = c.env.DB;
  const secret = c.env.SESSION_SECRET;
  if (!secret) return c.json({ error: 'SESSION_SECRET belum dikonfigurasi.' }, 503);

  let body;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'Format JSON tidak valid.' }, 400);
  }

  const email = String(body.email || '').trim().toLowerCase();
  const password = String(body.password || '');
  if (!email || !password) return c.json({ error: 'Email dan kata sandi wajib diisi.' }, 400);

  const rawIp = c.req.header('cf-connecting-ip') || c.req.header('x-forwarded-for') || 'local';
  const ip = rawIp.split(',')[0].trim();
  const attemptKey = `${email}|${ip}`;
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const WINDOW_MS = 15 * 60 * 1000;
  const MAX_FAILS = 5;

  const attempt = await db
    .prepare('SELECT fail_count, first_fail_at, blocked_until FROM login_attempts WHERE attempt_key = ?')
    .bind(attemptKey)
    .first();

  if (attempt?.blocked_until && attempt.blocked_until > nowIso) {
    const retrySec = Math.max(1, Math.ceil((new Date(attempt.blocked_until).getTime() - nowMs) / 1000));
    return c.json(
      { error: `Terlalu banyak percobaan gagal. Coba lagi dalam ${Math.ceil(retrySec / 60)} menit.` },
      429
    );
  }

  const admin = await db
    .prepare('SELECT id, email, password_hash, role FROM admins WHERE email = ?')
    .bind(email)
    .first();

  const isValid = admin ? await verifyPassword(password, admin.password_hash) : false;

  if (!isValid) {
    const withinWindow = attempt && (nowMs - new Date(attempt.first_fail_at).getTime() < WINDOW_MS);
    const nextCount = withinWindow ? attempt.fail_count + 1 : 1;
    const firstFail = withinWindow ? attempt.first_fail_at : nowIso;
    const blockedUntil = nextCount >= MAX_FAILS ? new Date(nowMs + WINDOW_MS).toISOString() : null;

    await db
      .prepare(
        `INSERT INTO login_attempts (attempt_key, fail_count, first_fail_at, blocked_until)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(attempt_key) DO UPDATE SET
           fail_count = excluded.fail_count,
           first_fail_at = excluded.first_fail_at,
           blocked_until = excluded.blocked_until`
      )
      .bind(attemptKey, nextCount, firstFail, blockedUntil)
      .run();

    return c.json({ error: 'Email atau kata sandi salah.' }, 401);
  }

  await db.prepare('DELETE FROM login_attempts WHERE attempt_key = ?').bind(attemptKey).run();

  const exp = Math.floor(nowMs / 1000) + 60 * 60 * 12;
  const token = await signSessionToken(
    { uid: admin.id, email: admin.email, role: admin.role, exp },
    secret
  );

  const isHttps = new URL(c.req.url).protocol === 'https:';
  setCookie(c, SESSION_COOKIE, token, {
    httpOnly: true,
    sameSite: 'Lax',
    secure: isHttps,
    path: '/',
    maxAge: 60 * 60 * 12,
  });

  return c.json({ ok: true, admin: { id: admin.id, email: admin.email, role: admin.role } });
});

app.post('/api/auth/logout', (c) => {
  deleteCookie(c, SESSION_COOKIE, { path: '/' });
  return c.json({ ok: true });
});

app.get('/api/auth/me', requireRole(['owner', 'cashier']), (c) => {
  const admin = c.get('admin');
  return c.json({ ok: true, admin: { id: admin.uid, email: admin.email, role: admin.role } });
});

// =========================================================================
// 3. ENDPOINT MODE KASIR (Cashier & Owner)
// =========================================================================
const cashierAuth = requireRole(['owner', 'cashier']);

app.get('/api/cashier/orders', cashierAuth, async (c) => {
  const db = c.env.DB;
  await expireOverdueOrders(db);
  const today = getTodayWIB();

  const { results: orders } = await db
    .prepare('SELECT * FROM orders WHERE order_date = ? ORDER BY id DESC')
    .bind(today)
    .all();

  const { results: allItems } = await db
    .prepare(
      `SELECT oi.* FROM order_items oi
       INNER JOIN orders o ON o.id = oi.order_id
       WHERE o.order_date = ?
       ORDER BY oi.id ASC`
    )
    .bind(today)
    .all();

  const { results: allPayments } = await db
    .prepare(
      `SELECT p.order_id, p.method, p.status, p.cash_received, p.change_amount, p.paid_at
       FROM payments p
       INNER JOIN orders o ON o.id = p.order_id
       WHERE o.order_date = ?
       ORDER BY p.id ASC`
    )
    .bind(today)
    .all();

  const itemMap = {};
  for (const it of allItems) {
    if (!itemMap[it.order_id]) itemMap[it.order_id] = [];
    itemMap[it.order_id].push({
      ...it,
      selected_variants: JSON.parse(it.selected_variants || '[]'),
    });
  }

  const payMap = {};
  for (const p of allPayments) payMap[p.order_id] = p;

  return c.json({
    date: today,
    orders: orders.map((o) => ({
      ...o,
      items: itemMap[o.id] || [],
      payment: payMap[o.id] || null,
    })),
  });
});

app.post('/api/cashier/orders', cashierAuth, async (c) => {
  const db = c.env.DB;
  let body;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'Format JSON tidak valid.' }, 400);
  }

  const customerName = String(body.customer_name || 'Pelanggan Stand').trim().slice(0, 80) || 'Pelanggan Stand';
  const customerWa = String(body.customer_wa || '').trim().slice(0, 25);
  const orderType = ['dine_in', 'takeaway'].includes(body.order_type) ? body.order_type : 'takeaway';
  const paymentMethod = body.payment_method;
  const notes = String(body.notes || '').trim().slice(0, 200);
  const items = body.items;

  if (!['cash', 'qris'].includes(paymentMethod)) {
    return c.json({ error: 'Metode pembayaran tidak valid.' }, 400);
  }
  if (!Array.isArray(items) || items.length === 0) {
    return c.json({ error: 'Keranjang kasir masih kosong.' }, 400);
  }

  const cashReceived = paymentMethod === 'cash' ? Math.round(Number(body.cash_received)) : null;
  const created = await createOrderRecord(db, {
    customerName,
    customerWa,
    orderType,
    pickupTime: null,
    paymentMethod,
    source: 'cashier',
    notes,
    items,
    cashReceived,
  });

  if (created.error) return c.json({ error: created.error }, created.status || 400);

  if (paymentMethod === 'cash') {
    const changeAmount = cashReceived - created.total_amount;
    const paid = await markOrderPaid(db, created.order_id, {
      cashReceived,
      changeAmount,
      forceMethod: 'cash',
    });
    return c.json(
      {
        ...created,
        status: 'preparing',
        queue_number: paid.queue_number,
        cash_received: cashReceived,
        change_amount: changeAmount,
      },
      201
    );
  }

  return c.json(created, 201);
});

app.post('/api/cashier/orders/:orderCode/confirm-cash', cashierAuth, async (c) => {
  const db = c.env.DB;
  const orderCode = c.req.param('orderCode');
  await expireOverdueOrders(db);

  let body;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'Format JSON tidak valid.' }, 400);
  }

  const order = await db.prepare('SELECT * FROM orders WHERE order_code = ?').bind(orderCode).first();
  if (!order) return c.json({ error: 'Pesanan tidak ditemukan.' }, 404);
  if (order.status !== 'pending_payment') {
    return c.json({ error: `Pesanan ini tidak bisa dikonfirmasi (status: ${order.status}).` }, 400);
  }

  const cashReceived = Math.round(Number(body.cash_received));
  if (!Number.isFinite(cashReceived) || cashReceived < order.total_amount) {
    return c.json({ error: `Nominal tunai kurang dari total (${order.total_amount}).` }, 400);
  }

  const changeAmount = cashReceived - order.total_amount;
  const paid = await markOrderPaid(db, order.id, {
    cashReceived,
    changeAmount,
    forceMethod: 'cash',
    allowFromExpired: false,
  });

  return c.json({
    ok: true,
    order_code: order.order_code,
    queue_number: paid.queue_number,
    total_amount: order.total_amount,
    cash_received: cashReceived,
    change_amount: changeAmount,
    status: 'preparing',
  });
});

app.patch('/api/cashier/orders/:orderCode/status', cashierAuth, async (c) => {
  const db = c.env.DB;
  const orderCode = c.req.param('orderCode');

  let body;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'Format JSON tidak valid.' }, 400);
  }

  const nextStatus = body.status;
  const order = await db.prepare('SELECT id, status FROM orders WHERE order_code = ?').bind(orderCode).first();
  if (!order) return c.json({ error: 'Pesanan tidak ditemukan.' }, 404);

  const transitions = {
    pending_payment: ['cancelled'],
    preparing: ['ready', 'completed'],
    ready: ['completed', 'preparing'],
  };

  if (!transitions[order.status]?.includes(nextStatus)) {
    return c.json({ error: `Status tidak dapat diubah dari ${order.status} ke ${nextStatus}.` }, 400);
  }

  const stmts = [
    db
      .prepare('UPDATE orders SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?')
      .bind(nextStatus, order.id),
  ];

  if (nextStatus === 'cancelled') {
    stmts.push(
      db.prepare(`UPDATE payments SET status = 'failed' WHERE order_id = ? AND status = 'pending'`).bind(order.id)
    );
  }

  await db.batch(stmts);
  return c.json({ ok: true, order_code: orderCode, status: nextStatus });
});

// =========================================================================
// 4. ENDPOINT ADMIN / PEMILIK (Khusus Role Owner)
// =========================================================================
const ownerAuth = requireRole(['owner']);
const VALID_CATEGORIES = ['Makanan', 'Minuman', 'Aksesori'];

// Ambil semua produk (aktif & nonaktif) beserta varian
app.get('/api/admin/products', ownerAuth, async (c) => {
  const db = c.env.DB;
  const { results: products } = await db.prepare('SELECT * FROM products ORDER BY id ASC').all();
  const { results: variants } = await db
    .prepare('SELECT * FROM product_variants ORDER BY product_id ASC, group_name ASC, id ASC')
    .all();

  const varMap = {};
  for (const v of variants) {
    if (!varMap[v.product_id]) varMap[v.product_id] = [];
    varMap[v.product_id].push(v);
  }

  return c.json({
    products: products.map((p) => ({
      ...p,
      variants: varMap[p.id] || [],
    })),
  });
});

// Tambah produk baru
app.post('/api/admin/products', ownerAuth, async (c) => {
  const db = c.env.DB;
  let body;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'Format JSON tidak valid.' }, 400);
  }

  const name = String(body.name || '').trim().slice(0, 80);
  const category = String(body.category || '');
  const description = String(body.description || '').trim().slice(0, 250);
  const basePrice = Math.round(Number(body.base_price));
  const stock = Math.round(Number(body.stock ?? 0));
  const imageUrl = String(body.image_url || '').trim().slice(0, 300);
  const isActive = body.is_active === false || body.is_active === 0 ? 0 : 1;

  if (!name) return c.json({ error: 'Nama produk wajib diisi.' }, 400);
  if (!VALID_CATEGORIES.includes(category)) {
    return c.json({ error: 'Kategori harus Makanan, Minuman, atau Aksesori.' }, 400);
  }
  if (!Number.isInteger(basePrice) || basePrice < 0 || basePrice > 10000000) {
    return c.json({ error: 'Harga dasar tidak valid.' }, 400);
  }
  if (!Number.isInteger(stock) || stock < 0 || stock > 100000) {
    return c.json({ error: 'Stok tidak valid.' }, 400);
  }
  if (!isValidImageUrl(imageUrl)) {
    return c.json({ error: 'URL foto harus diawali /, http://, atau https://.' }, 400);
  }

  const res = await db
    .prepare(
      `INSERT INTO products (name, category, description, base_price, stock, image_url, is_active)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(name, category, description, basePrice, stock, imageUrl || null, isActive)
    .run();

  const created = await db.prepare('SELECT * FROM products WHERE id = ?').bind(res.meta.last_row_id).first();
  return c.json({ ok: true, product: { ...created, variants: [] } }, 201);
});

// Ubah produk / stok / status aktif
app.patch('/api/admin/products/:id', ownerAuth, async (c) => {
  const db = c.env.DB;
  const id = Number(c.req.param('id'));
  if (!Number.isInteger(id)) return c.json({ error: 'ID produk tidak valid.' }, 400);

  const existing = await db.prepare('SELECT * FROM products WHERE id = ?').bind(id).first();
  if (!existing) return c.json({ error: 'Produk tidak ditemukan.' }, 404);

  let body;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'Format JSON tidak valid.' }, 400);
  }

  const name = body.name !== undefined ? String(body.name).trim().slice(0, 80) : existing.name;
  const category = body.category !== undefined ? String(body.category) : existing.category;
  const description = body.description !== undefined ? String(body.description).trim().slice(0, 250) : (existing.description || '');
  const basePrice = body.base_price !== undefined ? Math.round(Number(body.base_price)) : existing.base_price;
  const stock = body.stock !== undefined ? Math.round(Number(body.stock)) : existing.stock;
  const imageUrl = body.image_url !== undefined ? String(body.image_url || '').trim().slice(0, 300) : (existing.image_url || '');
  const isActive = body.is_active !== undefined ? (body.is_active ? 1 : 0) : existing.is_active;

  if (!name) return c.json({ error: 'Nama produk wajib diisi.' }, 400);
  if (!VALID_CATEGORIES.includes(category)) {
    return c.json({ error: 'Kategori harus Makanan, Minuman, atau Aksesori.' }, 400);
  }
  if (!Number.isInteger(basePrice) || basePrice < 0 || basePrice > 10000000) {
    return c.json({ error: 'Harga dasar tidak valid.' }, 400);
  }
  if (!Number.isInteger(stock) || stock < 0 || stock > 100000) {
    return c.json({ error: 'Stok tidak valid.' }, 400);
  }
  if (!isValidImageUrl(imageUrl)) {
    return c.json({ error: 'URL foto harus diawali /, http://, atau https://.' }, 400);
  }

  await db
    .prepare(
      `UPDATE products
       SET name = ?, category = ?, description = ?, base_price = ?, stock = ?, image_url = ?, is_active = ?
       WHERE id = ?`
    )
    .bind(name, category, description, basePrice, stock, imageUrl || null, isActive, id)
    .run();

  const updated = await db.prepare('SELECT * FROM products WHERE id = ?').bind(id).first();
  return c.json({ ok: true, product: updated });
});

// Hapus produk (aman: tolak jika sudah punya riwayat pesanan)
app.delete('/api/admin/products/:id', ownerAuth, async (c) => {
  const db = c.env.DB;
  const id = Number(c.req.param('id'));
  if (!Number.isInteger(id)) return c.json({ error: 'ID produk tidak valid.' }, 400);

  const existing = await db.prepare('SELECT id FROM products WHERE id = ?').bind(id).first();
  if (!existing) return c.json({ error: 'Produk tidak ditemukan.' }, 404);

  const used = await db
    .prepare('SELECT COUNT(*) AS cnt FROM order_items WHERE product_id = ?')
    .bind(id)
    .first();

  if ((used?.cnt || 0) > 0) {
    return c.json(
      { error: 'Produk ini sudah pernah terjual sehingga tidak dapat dihapus. Nonaktifkan saja agar riwayat transaksi tetap utuh.' },
      409
    );
  }

  await db.batch([
    db.prepare('DELETE FROM product_variants WHERE product_id = ?').bind(id),
    db.prepare('DELETE FROM products WHERE id = ?').bind(id),
  ]);

  return c.json({ ok: true });
});

// Tambah varian produk
app.post('/api/admin/products/:id/variants', ownerAuth, async (c) => {
  const db = c.env.DB;
  const productId = Number(c.req.param('id'));
  if (!Number.isInteger(productId)) return c.json({ error: 'ID produk tidak valid.' }, 400);

  const product = await db.prepare('SELECT id FROM products WHERE id = ?').bind(productId).first();
  if (!product) return c.json({ error: 'Produk tidak ditemukan.' }, 404);

  let body;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'Format JSON tidak valid.' }, 400);
  }

  const groupName = String(body.group_name || '').trim().slice(0, 40);
  const optionName = String(body.option_name || '').trim().slice(0, 60);
  const extraPrice = Math.round(Number(body.extra_price ?? 0));
  const isRequired = body.is_required ? 1 : 0;

  if (!groupName || !optionName) {
    return c.json({ error: 'Nama grup dan nama opsi wajib diisi.' }, 400);
  }
  if (!Number.isInteger(extraPrice) || extraPrice < 0 || extraPrice > 5000000) {
    return c.json({ error: 'Tambahan harga tidak valid.' }, 400);
  }

  const res = await db
    .prepare(
      `INSERT INTO product_variants (product_id, group_name, option_name, extra_price, is_required)
       VALUES (?, ?, ?, ?, ?)`
    )
    .bind(productId, groupName, optionName, extraPrice, isRequired)
    .run();

  const created = await db.prepare('SELECT * FROM product_variants WHERE id = ?').bind(res.meta.last_row_id).first();
  return c.json({ ok: true, variant: created }, 201);
});

// Ubah varian produk
app.patch('/api/admin/variants/:vid', ownerAuth, async (c) => {
  const db = c.env.DB;
  const vid = Number(c.req.param('vid'));
  if (!Number.isInteger(vid)) return c.json({ error: 'ID varian tidak valid.' }, 400);

  const existing = await db.prepare('SELECT * FROM product_variants WHERE id = ?').bind(vid).first();
  if (!existing) return c.json({ error: 'Varian tidak ditemukan.' }, 404);

  let body;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'Format JSON tidak valid.' }, 400);
  }

  const groupName = body.group_name !== undefined ? String(body.group_name).trim().slice(0, 40) : existing.group_name;
  const optionName = body.option_name !== undefined ? String(body.option_name).trim().slice(0, 60) : existing.option_name;
  const extraPrice = body.extra_price !== undefined ? Math.round(Number(body.extra_price)) : existing.extra_price;
  const isRequired = body.is_required !== undefined ? (body.is_required ? 1 : 0) : existing.is_required;

  if (!groupName || !optionName) {
    return c.json({ error: 'Nama grup dan nama opsi wajib diisi.' }, 400);
  }
  if (!Number.isInteger(extraPrice) || extraPrice < 0 || extraPrice > 5000000) {
    return c.json({ error: 'Tambahan harga tidak valid.' }, 400);
  }

  await db
    .prepare(
      `UPDATE product_variants
       SET group_name = ?, option_name = ?, extra_price = ?, is_required = ?
       WHERE id = ?`
    )
    .bind(groupName, optionName, extraPrice, isRequired, vid)
    .run();

  const updated = await db.prepare('SELECT * FROM product_variants WHERE id = ?').bind(vid).first();
  return c.json({ ok: true, variant: updated });
});

// Hapus varian
app.delete('/api/admin/variants/:vid', ownerAuth, async (c) => {
  const db = c.env.DB;
  const vid = Number(c.req.param('vid'));
  if (!Number.isInteger(vid)) return c.json({ error: 'ID varian tidak valid.' }, 400);

  await db.prepare('DELETE FROM product_variants WHERE id = ?').bind(vid).run();
  return c.json({ ok: true });
});

// Ambil pengaturan toko
app.get('/api/admin/settings', ownerAuth, async (c) => {
  const db = c.env.DB;
  const { results } = await db.prepare('SELECT key, value FROM settings').all();
  const s = {};
  for (const r of results) s[r.key] = r.value;

  return c.json({
    store_name: s.store_name || 'Segerings',
    tax_enabled: s.tax_enabled === '1',
    tax_percent: Number(s.tax_percent || 0),
    payment_timeout_minutes: Number(s.payment_timeout_minutes || 15),
  });
});

// Simpan pengaturan toko (nama stand, toggle pajak & persen, timeout bayar)
app.put('/api/admin/settings', ownerAuth, async (c) => {
  const db = c.env.DB;
  let body;
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'Format JSON tidak valid.' }, 400);
  }

  const storeName = String(body.store_name || '').trim().slice(0, 60);
  const taxEnabled = body.tax_enabled ? '1' : '0';
  const taxPercent = Number(body.tax_percent);
  const timeoutMinutes = Math.round(Number(body.payment_timeout_minutes));

  if (!storeName) return c.json({ error: 'Nama stand wajib diisi.' }, 400);
  if (!Number.isFinite(taxPercent) || taxPercent < 0 || taxPercent > 50) {
    return c.json({ error: 'Persentase pajak harus antara 0 sampai 50.' }, 400);
  }
  if (!Number.isInteger(timeoutMinutes) || timeoutMinutes < 5 || timeoutMinutes > 120) {
    return c.json({ error: 'Batas waktu bayar harus antara 5 sampai 120 menit.' }, 400);
  }

  const upsertSql = `INSERT INTO settings (key, value) VALUES (?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value`;

  await db.batch([
    db.prepare(upsertSql).bind('store_name', storeName),
    db.prepare(upsertSql).bind('tax_enabled', taxEnabled),
    db.prepare(upsertSql).bind('tax_percent', String(Number(taxPercent.toFixed(2)))),
    db.prepare(upsertSql).bind('payment_timeout_minutes', String(timeoutMinutes)),
  ]);

  return c.json({
    ok: true,
    settings: {
      store_name: storeName,
      tax_enabled: taxEnabled === '1',
      tax_percent: Number(taxPercent.toFixed(2)),
      payment_timeout_minutes: timeoutMinutes,
    },
  });
});

// Rekap penjualan harian (total per metode bayar, sumber, dan per menu)
app.get('/api/admin/reports/daily', ownerAuth, async (c) => {
  const db = c.env.DB;
  const today = getTodayWIB();
  const reqDate = c.req.query('date') || today;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(reqDate)) {
    return c.json({ error: 'Format tanggal harus YYYY-MM-DD.' }, 400);
  }

  if (reqDate === today) {
    await expireOverdueOrders(db);
  }

  const { results: orders } = await db
    .prepare(
      `SELECT o.*,
              p.method AS pay_method,
              p.status AS pay_status,
              p.paid_at AS paid_at,
              p.cash_received,
              p.change_amount
       FROM orders o
       LEFT JOIN payments p ON p.id = (
         SELECT MAX(p2.id) FROM payments p2 WHERE p2.order_id = o.id
       )
       WHERE o.order_date = ?
       ORDER BY o.id DESC`
    )
    .bind(reqDate)
    .all();

  const paidOrders = orders.filter(
    (o) => ['preparing', 'ready', 'completed'].includes(o.status) && o.pay_status === 'paid'
  );

  const byMethod = {
    cash: { count: 0, total: 0 },
    qris: { count: 0, total: 0 },
  };
  const bySource = {
    qr: { count: 0, total: 0 },
    remote: { count: 0, total: 0 },
    cashier: { count: 0, total: 0 },
  };

  let grossRevenue = 0;
  let subtotalSum = 0;
  let taxSum = 0;

  for (const o of paidOrders) {
    grossRevenue += o.total_amount;
    subtotalSum += o.subtotal;
    taxSum += o.tax_amount;
    if (byMethod[o.pay_method]) {
      byMethod[o.pay_method].count += 1;
      byMethod[o.pay_method].total += o.total_amount;
    }
    if (bySource[o.source]) {
      bySource[o.source].count += 1;
      bySource[o.source].total += o.total_amount;
    }
  }

  const { results: byMenu } = await db
    .prepare(
      `SELECT
         oi.product_id,
         oi.product_name,
         SUM(oi.quantity) AS qty_sold,
         SUM(oi.line_total) AS revenue
       FROM order_items oi
       INNER JOIN orders o ON o.id = oi.order_id
       WHERE o.order_date = ?
         AND o.status IN ('preparing', 'ready', 'completed')
         AND EXISTS (SELECT 1 FROM payments p WHERE p.order_id = o.id AND p.status = 'paid')
       GROUP BY oi.product_id, oi.product_name
       ORDER BY revenue DESC, qty_sold DESC`
    )
    .bind(reqDate)
    .all();

  return c.json({
    date: reqDate,
    summary: {
      paid_orders: paidOrders.length,
      total_revenue: grossRevenue,
      subtotal_sum: subtotalSum,
      tax_sum: taxSum,
      pending_count: orders.filter((o) => o.status === 'pending_payment').length,
      expired_count: orders.filter((o) => o.status === 'expired').length,
      cancelled_count: orders.filter((o) => o.status === 'cancelled').length,
    },
    by_method: byMethod,
    by_source: bySource,
    by_menu: byMenu,
    paid_orders_list: paidOrders.map((o) => ({
      order_code: o.order_code,
      queue_number: o.queue_number,
      customer_name: o.customer_name,
      order_type: o.order_type,
      source: o.source,
      status: o.status,
      payment_method: o.pay_method,
      subtotal: o.subtotal,
      tax_amount: o.tax_amount,
      total_amount: o.total_amount,
      paid_at: o.paid_at,
      created_at: o.created_at,
    })),
  });
});

export default app;