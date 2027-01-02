// Decodes afterglow accounts with the IDL and cross-checks every field
// against the raw byte layout (crates/afterglow/src/lib.rs offsets).
//
//   node check.mjs --fixtures ../target/idl-fixtures
//   node check.mjs --url <rpc> <address>...
//
// Fixtures come from `cargo test -p afterglow-program --test idl_fixtures`.
import { readFileSync, existsSync } from 'node:fs';
import { getNodeCodec } from '@codama/dynamic-codecs';
import { getInstructionDisplay } from '@codama/dynamic-instructions';
import { parseAccountData, parseInstructionData } from '@codama/dynamic-parsers';
import { getAddressDecoder } from '@solana/kit';

const root = JSON.parse(readFileSync(new URL('./afterglow.json', import.meta.url)));
const b58 = (bytes) => getAddressDecoder().decode(bytes);
// The raw account lengths below come from the program, so a wrong size here fails.
const MESSAGE_LEN = root.program.accounts.find((a) => a.name === 'latest').data.fields.at(-1).type.size;
const Q_BITMAP_LEN = 110 + MESSAGE_LEN;
const Q_BITMAP = Q_BITMAP_LEN + 4;
const hex = (bytes) => Buffer.from(bytes).toString('hex');
const bytesOf = (v) => (Array.isArray(v) && v.length === 2 && typeof v[0] === 'string' ? Buffer.from(v[1], v[0] === 'base16' ? 'hex' : v[0]) : Buffer.from(v));

let failures = 0;
function expect(label, got, want) {
  const ok = got === want;
  if (!ok) failures++;
  console.log(`  ${ok ? 'ok  ' : 'FAIL'} ${label}${ok ? '' : `: decoded ${got}, raw ${want}`}`);
}

function checkFalconKey(d, raw) {
  const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  expect('length', raw.length, 1122);
  expect('vote', d.vote, b58(raw.subarray(8, 40)));
  expect('counter', BigInt(d.counter), v.getBigUint64(40, true));
  expect('registeredSlot', BigInt(d.registeredSlot), v.getBigUint64(48, true));
  expect('pendingKeyHash', hex(bytesOf(d.pendingKeyHash)), hex(raw.subarray(56, 88)));
  expect('pendingEpoch', BigInt(d.pendingEpoch), v.getBigUint64(88, true));
  expect('blsRecovery', d.blsRecovery, raw[96]);
  expect('bump', d.bump, raw[97]);
  expect('preparedKey length', d.preparedKey.length, 512);
  let same = true;
  for (let i = 0; i < 512; i++) if (d.preparedKey[i] !== v.getUint16(98 + 2 * i, true)) same = false;
  expect('preparedKey (512 x u16 LE)', same, true);
}

function checkQuorum(d, raw) {
  const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const n = v.getUint32(Q_BITMAP_LEN, true);
  expect('length', raw.length, Q_BITMAP + Math.ceil(n / 8));
  expect('slot', BigInt(d.slot), v.getBigUint64(8, true));
  expect('epoch', BigInt(d.epoch), v.getBigUint64(16, true));
  expect('table', d.table, b58(raw.subarray(24, 56)));
  expect('totalStake', BigInt(d.totalStake), v.getBigUint64(56, true));
  expect('signedStake', BigInt(d.signedStake), v.getBigUint64(64, true));
  expect('signers', d.signers, v.getUint32(72, true));
  expect('status', d.status, raw[76]);
  expect('bump', d.bump, raw[77]);
  expect('opener', d.opener, b58(raw.subarray(78, 110)));
  expect('message', hex(bytesOf(d.message)), hex(raw.subarray(110, Q_BITMAP_LEN)));
  expect('bitmapLen', d.bitmapLen, n);
  expect('bitmap', hex(bytesOf(d.bitmap)), hex(raw.subarray(Q_BITMAP)));
  let bits = 0;
  for (const byte of raw.subarray(Q_BITMAP)) for (let i = 0; i < 8; i++) bits += (byte >> i) & 1;
  expect('signers == popcount(bitmap)', d.signers, bits);
}

function checkLatest(d, raw) {
  const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  expect('length', raw.length, 81 + MESSAGE_LEN);
  expect('slot', BigInt(d.slot), v.getBigUint64(8, true));
  expect('quorum', d.quorum, b58(raw.subarray(16, 48)));
  expect('messageHash', hex(bytesOf(d.messageHash)), hex(raw.subarray(48, 80)));
  expect('bump', d.bump, raw[80]);
  expect('message', hex(bytesOf(d.message)), hex(raw.subarray(81)));
}

const checks = { falconKey: checkFalconKey, quorum: checkQuorum, latest: checkLatest };

function decode(label, bytes, want) {
  console.log(`${label} (${bytes.length} bytes)`);
  const raw = new Uint8Array(bytes);
  const parsed = parseAccountData(root, raw);
  const name = parsed?.path.at(-1).name;
  expect('identified as', name, want ?? name);
  if (!checks[name]) throw new Error(`${label}: unrecognized account`);
  checks[name](parsed.data, raw);
  return { name, data: parsed.data };
}

// An event: the data of a self-CPI `emit` inner instruction after its tag.
const eventCodec = (name) => {
  const t = root.program.definedTypes.find((d) => d.name === name);
  return getNodeCodec([root, root.program, t], { bytesEncoding: 'base16' });
};

const args = process.argv.slice(2);
if (args[0] === '--fixtures') {
  const dir = args[1] ?? '../target/idl-fixtures';
  const meta = existsSync(`${dir}/meta.json`) ? JSON.parse(readFileSync(`${dir}/meta.json`)) : null;
  const fk = decode('falcon_key.bin', readFileSync(`${dir}/falcon_key.bin`), 'falconKey').data;
  const q = decode('quorum.bin', readFileSync(`${dir}/quorum.bin`), 'quorum').data;
  const l = decode('latest.bin', readFileSync(`${dir}/latest.bin`), 'latest').data;
  console.log('cross-account');
  if (meta) {
    expect('falconKey.vote == fixture vote', fk.vote, meta.vote);
    expect('quorum.table == fixture table', q.table, meta.table);
    expect('latest.quorum == fixture quorum', l.quorum, meta.quorum);
    expect('latest.messageHash == fixture hash', hex(bytesOf(l.messageHash)), meta.messageHash);
  }
  expect('latest.slot == quorum.slot', BigInt(l.slot), BigInt(q.slot));
  expect('quorum final', q.status, 1);
  expect('quorum.signers', q.signers, 1);
  expect('quorum.message slot == slot', Buffer.from(bytesOf(q.message)).readBigUInt64LE(54), BigInt(q.slot));
  const evRaw = new Uint8Array(readFileSync(`${dir}/finalized_event.bin`));
  console.log(`finalized_event.bin (${evRaw.length} bytes)`);
  const emit = parseInstructionData(root, evRaw);
  expect('identified as', emit?.path.at(-1).name, 'emit');
  const ev = eventCodec('finalizedEvent').decode(bytesOf(emit.data.event));
  const quorumRaw = readFileSync(`${dir}/quorum.bin`);
  expect('discriminator', hex(bytesOf(ev.discriminator)), hex(evRaw.subarray(1, 9)));
  expect('discriminator == finalizedEvent', hex(evRaw.subarray(1, 9)), '989d2aa626428075');
  if (meta) expect('quorum', ev.quorum, meta.quorum);
  expect('slot', BigInt(ev.slot), BigInt(q.slot));
  expect('epoch', BigInt(ev.epoch), BigInt(q.epoch));
  expect('signedStake', BigInt(ev.signedStake), BigInt(q.signedStake));
  expect('totalStake', BigInt(ev.totalStake), BigInt(q.totalStake));
  expect('message', hex(bytesOf(ev.message)), hex(bytesOf(q.message)));
  expect('bitmapLen', ev.bitmapLen, q.bitmapLen);
  expect('bitmap', hex(bytesOf(ev.bitmap)), hex(quorumRaw.subarray(Q_BITMAP)));
} else if (args[0] === '--url') {
  const [, rpc, ...addrs] = args;
  if (!rpc || !addrs.length) throw new Error('usage: node check.mjs --url <rpc> <address>...');
  for (const addr of addrs) {
    const r = await (await fetch(rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getAccountInfo', params: [addr, { encoding: 'base64' }] }) })).json();
    if (r.error || !r.result?.value) throw new Error(`${addr}: ${JSON.stringify(r.error ?? 'not found')}`);
    if (r.result.value.owner !== root.program.publicKey) throw new Error(`${addr}: not owned by ${root.program.publicKey}`);
    decode(addr, Buffer.from(r.result.value.data[0], 'base64'));
  }
} else {
  throw new Error('usage: node check.mjs --fixtures <dir> | --url <rpc> <address>...');
}

// Instruction data round trips.
console.log('instructions');
const rt = (label, data, name, f) => {
  const ix = parseInstructionData(root, new Uint8Array(data));
  const ok = ix?.path.at(-1).name === name && f(ix.data);
  if (!ok) failures++;
  console.log(`  ${ok ? 'ok  ' : 'FAIL'} ${label}`);
};
const sig = (fill) => new Array(666).fill(fill);
rt('verify (2 items, no count prefix)', [7, 3, 0, ...sig(1), 9, 1, ...sig(2)], 'verify',
  (d) => d.items.length === 2 && d.items[0].rank === 3 && d.items[1].rank === 265 && bytesOf(d.items[1].signature)[0] === 2);
rt('open', [6, ...new Array(MESSAGE_LEN).fill(5)], 'open', (d) => bytesOf(d.message).length === MESSAGE_LEN);
rt('setBlsRecovery', [5, 1, ...sig(0)], 'setBlsRecovery', (d) => d.enabled === true);
rt('register', [0, ...new Array(897 + 96 + 576).fill(0)], 'register', (d) => bytesOf(d.falconPubkey).length === 897 && bytesOf(d.hints).length === 576);
rt('close', [8], 'close', () => true);
{
  // emit || signedEvent: disc || quorum[32] || signed u64 || signers u32 || count u16 || ranks.
  const ev = [0x6c, 0x4a, 0xf3, 0x3f, 0x76, 0x63, 0xd0, 0xf4, ...new Array(32).fill(7), 0x15, 3, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 2, 0, 3, 0, 0xbc, 2];
  rt('emit (signedEvent)', [10, ...ev], 'emit', (d) => {
    const s = eventCodec('signedEvent').decode(bytesOf(d.event));
    return BigInt(s.signedStake) === 789n && s.signers === 4 && s.ranks.join() === '3,700' && s.quorum === b58(new Uint8Array(32).fill(7));
  });
}

// What a wallet shows (Solana Clear Signing), by Codama's own renderer. Each
// account is its name's position, so a sentence naming the wrong one differs.
console.log('intents');
const account = (i) => b58(new Uint8Array(32).fill(i + 1));
const zeros = (n) => new Array(n).fill(0);
const SHOWN = {
  register: [zeros(897 + 96 + 576), 'Register a Falcon key for vote account {vote}'],
  rotate: [zeros(897 + 666), 'Replace the Falcon key held by {falconKey}'],
  requestReregister: [zeros(32 + 96 + 576), 'Request a new Falcon key for vote account {vote}'],
  cancelReregister: [zeros(666), 'Cancel the Falcon key recovery pending on {falconKey}'],
  finishReregister: [zeros(897), 'Install the requested new Falcon key in {falconKey}'],
  setBlsRecovery: [zeros(1 + 666), 'Set BLS recovery to false for Falcon key account {falconKey}'],
  open: [zeros(MESSAGE_LEN), 'Open checkpoint quorum {quorum}, paid by {payer}'],
  verify: [[3, 0, ...sig(1)], 'Verify validator signatures for checkpoint quorum {quorum}'],
  close: [[], 'Close checkpoint quorum {quorum} and return its rent to {opener}'],
  initLatest: [[], 'Create or grow the latest checkpoint account {latest}'],
  emit: [zeros(8), null],
};
for (const [tag, ix] of root.program.instructions.entries()) {
  const [data, want] = SHOWN[ix.name];
  const shown = await getInstructionDisplay(root, {
    programAddress: root.program.publicKey,
    accounts: ix.accounts.map((a, i) => ({ address: account(i), role: (a.isSigner ? 2 : 0) + (a.isWritable ? 1 : 0) })),
    data: new Uint8Array([tag, ...data]),
  });
  const sentence = want?.replace(/{(\w+)}/g, (_, name) => account(ix.accounts.findIndex((a) => a.name === name))) ?? null;
  expect(`${ix.name}: ${shown?.intent}`, shown?.interpolatedIntent, sentence);
  expect(`${ix.name}: no proofs listed`, shown?.fields.some((f) => /signature|hints|discriminator|items/i.test(f.label)), false);
}

if (failures) {
  console.error(`${failures} check(s) failed`);
  process.exit(1);
}
console.log('all checks passed');
