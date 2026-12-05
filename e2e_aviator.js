/*
 * End-to-end Aviator test: register → credit → bet → fly → cash out → verify.
 * Uses an in-memory MongoDB so it runs without Atlas access.
 */
process.env.NODE_ENV = 'test';
process.env.PORT = '5114';
process.env.ADMIN_PASS = 'testadmin123';
process.env.JWT_SECRET = 'testsecret';

const { MongoMemoryServer } = require('mongodb-memory-server');
const mongoose = require('mongoose');

const BASE = 'http://localhost:5114';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function jsonFetch(url, options) {
  const res = await fetch(url, options);
  let data = {};
  try { data = await res.json(); } catch (e) {}
  return { status: res.status, data };
}

async function waitFor(fn, timeoutMs, label) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try { const v = await fn(); if (v) return v; } catch (e) {}
    await sleep(300);
  }
  throw new Error('Timed out waiting for: ' + label);
}

(async () => {
  let mongod;
  try {
    console.log('[1/7] Starting in-memory MongoDB…');
    mongod = await MongoMemoryServer.create();
    process.env.MONGO_URI = mongod.getUri('zambet');
    console.log('      mongo uri ready');

    console.log('[2/7] Booting server.js (requires engine to start on connect)…');
    require('./server.js');

    await waitFor(async () => {
      const r = await jsonFetch(BASE + '/api/prediction');
      return r.status === 200;
    }, 20000, 'server to respond');

    console.log('[3/7] Registering a test user…');
    const phone = '+26097' + String(Date.now()).slice(-7);
    const reg = await jsonFetch(BASE + '/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'e2e' + String(Date.now()).slice(-6), phone, password: 'password123' })
    });
    if (reg.status !== 201 || !reg.data.user) throw new Error('Register failed: ' + JSON.stringify(reg.data));
    const userId = reg.data.user._id;
    console.log('      user id:', userId, '| currency:', reg.data.user.currency);

    console.log('[4/7] Crediting 1000 balance directly…');
    await mongoose.connection.collection('users').updateOne(
      { _id: new mongoose.Types.ObjectId(userId) },
      { $set: { balance: 1000 } }
    );

    console.log('[5/7] Forcing next crash point to 50x (via admin) for determinism…');
    const login = await jsonFetch(BASE + '/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'testadmin123' })
    });
    const token = login.data.token;
    if (!token) throw new Error('Admin login failed: ' + JSON.stringify(login.data));
    const setRes = await jsonFetch(BASE + '/api/admin/aviator/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
      body: JSON.stringify({ nextCrashPoint: 50 })
    });
    console.log('      settings override:', setRes.status === 200 ? 'ok' : JSON.stringify(setRes.data));

    console.log('[6/7] Waiting for a round, placing bet, then cashing out…');
    // wait for a fresh 'waiting' round with a roundId
    await waitFor(async () => {
      const r = await jsonFetch(BASE + '/api/aviator/state?userId=' + userId);
      return r.status === 200 && r.data.success && r.data.state.status === 'waiting' && r.data.state.roundNumber >= 1;
    }, 20000, 'a waiting round');

    const bet = await jsonFetch(BASE + '/api/aviator/bet', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId, panelId: 1, amount: 100, autoCashOut: 0 })
    });
    if (!bet.data.success) throw new Error('Bet failed: ' + JSON.stringify(bet.data));
    console.log('      bet placed. balance after bet:', bet.data.balance);

    // wait for flying
    const flying = await waitFor(async () => {
      const r = await jsonFetch(BASE + '/api/aviator/state?userId=' + userId);
      if (r.status === 200 && r.data.success && r.data.state.status === 'flying') return r.data.state;
      return null;
    }, 15000, 'round to start flying');
    console.log('      flying, multiplier ~', flying.multiplier, 'crashPoint', flying.crashPoint);

    // let the multiplier climb a bit, then cash out
    await sleep(2500);
    const co = await jsonFetch(BASE + '/api/aviator/cashout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId, panelId: 1 })
    });
    console.log('      cashout result:', co.status === 200 ? JSON.stringify(co.data) : JSON.stringify(co.data));

    if (!co.data.success) throw new Error('Cashout failed: ' + JSON.stringify(co.data));
    const winMultiplier = parseFloat(co.data.multiplier);
    if (!(winMultiplier > 1)) throw new Error('Cashout multiplier not > 1: ' + winMultiplier);

    console.log('[7/7] Verifying balance…');
    const user = await mongoose.connection.collection('users').findOne({ _id: new mongoose.Types.ObjectId(userId) });
    const expected = Math.round(1000 - 100 + 100 * winMultiplier * 100) / 100;
    console.log('      final balance:', user.balance, '| expected ~', expected.toFixed(2));

    const win = Math.abs(user.balance - (1000 - 100)) > 1; // balance should have increased by the win
    if (!win) throw new Error('Balance did not reflect the win: ' + user.balance);

    console.log('\n✅ E2E PASS — bet placed, round flew, cashed out at ' + winMultiplier.toFixed(2) + 'x, balance updated to ' + user.balance);
  } catch (err) {
    console.error('\n❌ E2E FAIL:', err.message);
    process.exitCode = 1;
  } finally {
    try { if (mongod) await mongod.stop(); } catch (e) {}
    setTimeout(() => process.exit(process.exitCode || 0), 500);
  }
})();
