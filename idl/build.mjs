// Builds idl/afterglow.json, the Codama IDL for the afterglow program.
// Layouts mirror crates/afterglow/src/lib.rs and program/src/{registry,quorum}.rs.
//
//   npm run build
import { writeFileSync } from 'node:fs';
import {
  accountNode,
  accountValueNode,
  arrayTypeNode,
  booleanTypeNode,
  bytesTypeNode,
  bytesValueNode,
  constantDiscriminatorNode,
  constantPdaSeedNodeFromString,
  constantValueNode,
  definedTypeNode,
  errorNode,
  fieldDiscriminatorNode,
  fixedCountNode,
  fixedSizeTypeNode,
  instructionAccountDisplayNode,
  instructionAccountNode,
  instructionArgumentNode,
  instructionDisplayNode,
  instructionNode,
  numberTypeNode,
  numberValueNode,
  pdaLinkNode,
  pdaNode,
  pdaSeedValueNode,
  pdaValueNode,
  prefixedCountNode,
  programNode,
  publicKeyTypeNode,
  publicKeyValueNode,
  remainderCountNode,
  rootNode,
  structFieldDisplayNode,
  structFieldTypeNode,
  structTypeNode,
  variablePdaSeedNode,
} from 'codama';

const PROGRAM_ID = 'Afterg1owgMvi2UpoXsuQUsFYPEXR7MXJQfv3T5B1xGQ';
const SYSTEM_PROGRAM = '11111111111111111111111111111111';
// Live epoch-stakes program (Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH): ["stake", "current"] / ["stake", "previous"].
const STAKES_CURRENT = '9rWmn3hLqDRk1o336UPsqCi7hsBys2mAdRcDtMPWDQVa';
const STAKES_PREVIOUS = '526DWBGBhZJDnsXDNJGHsroXbtQ9TN82WCNLZN4efk7Y';

// crates/afterglow/src/lib.rs
const FALCON_KEY_DISC = [0x37, 0x05, 0xb0, 0x38, 0xd5, 0xde, 0xb8, 0x2a];
const QUORUM_DISC = [0x97, 0x1d, 0xc5, 0x6c, 0xe9, 0x93, 0x5c, 0xe7];
const LATEST_DISC = [0xee, 0x54, 0x39, 0x5b, 0xde, 0x0a, 0xe5, 0xa7];
// sha256("afterglow:finalized")[..8], sha256("afterglow:signed")[..8]
const FINALIZED_EVENT_DISC = [0x98, 0x9d, 0x2a, 0xa6, 0x26, 0x42, 0x80, 0x75];
const SIGNED_EVENT_DISC = [0x6c, 0x4a, 0xf3, 0x3f, 0x76, 0x63, 0xd0, 0xf4];
const PREPARED_COUNT = 512; // u16 each = PREPARED_LEN 1024
const MESSAGE_LEN = 'afterglow-attestation'.length + 1 + 32 + 8 + 32;
const FALCON_PK_LEN = 897;
const FALCON_SIG_LEN = 666;
const BLS_SIG_LEN = 96;
const HINTS_LEN = 576;
// RFC 9380 hash-to-G2 hints: y0 || inv_sswu0 || y1 || inv_sswu1 || slope || inv_iso,
// each Fp2 as c0 || c1, every Fp as its 48-byte big-endian Montgomery-form representative.
const HINTS_DOC =
  'Hash-to-G2 hints, 576 bytes: y0 || inv_sswu0 || y1 || inv_sswu1 || slope || inv_iso; ' +
  'each Fp2 is c0 || c1 and each Fp is its 48-byte big-endian Montgomery-form representative.';

const u8 = numberTypeNode('u8');
const u16 = numberTypeNode('u16');
const u32 = numberTypeNode('u32');
const u64 = numberTypeNode('u64');
const fixedBytes = (n) => fixedSizeTypeNode(bytesTypeNode(), n);
const hex = (bytes) => Buffer.from(bytes).toString('hex');
const discField = (bytes) =>
  structFieldTypeNode({
    name: 'discriminator',
    type: fixedBytes(8),
    defaultValue: bytesValueNode('base16', hex(bytes)),
    defaultValueStrategy: 'omitted',
  });
const discriminator = (bytes) =>
  constantDiscriminatorNode(constantValueNode(fixedBytes(8), bytesValueNode('base16', hex(bytes))), 0);

// PDAs
const falconKeyPda = pdaNode({
  name: 'falconKey',
  docs: ["A vote account's registered Falcon-512 key."],
  seeds: [constantPdaSeedNodeFromString('utf8', 'falcon'), variablePdaSeedNode('vote', publicKeyTypeNode())],
});
const quorumPda = pdaNode({
  name: 'quorum',
  docs: ['A quorum over one checkpoint message.'],
  seeds: [
    constantPdaSeedNodeFromString('utf8', 'quorum'),
    variablePdaSeedNode('slot', u64, 'Slot in the message, u64 LE.'),
    variablePdaSeedNode('messageHash', fixedBytes(32), 'sha256 of the message.'),
  ],
});
const latestPda = pdaNode({
  name: 'latest',
  docs: ['The newest finalized quorum.'],
  seeds: [constantPdaSeedNodeFromString('utf8', 'latest')],
});

const eventAuthorityPda = pdaNode({
  name: 'eventAuthority',
  docs: ['Signs the self-CPI EMIT instructions that carry events.'],
  seeds: [constantPdaSeedNodeFromString('utf8', 'event_authority')],
});

// Accounts
const falconKey = accountNode({
  name: 'falconKey',
  docs: ["A validator's Falcon-512 key, bound to its vote account and authorized by the vote account's BLS key."],
  pda: pdaLinkNode('falconKey'),
  discriminators: [discriminator(FALCON_KEY_DISC)],
  data: structTypeNode([
    discField(FALCON_KEY_DISC),
    structFieldTypeNode({ name: 'vote', type: publicKeyTypeNode() }),
    structFieldTypeNode({ name: 'counter', type: u64, docs: ['Increases on every signed action; replay protection.'] }),
    structFieldTypeNode({ name: 'registeredSlot', type: u64, docs: ['Slot of the last key change.'] }),
    structFieldTypeNode({ name: 'pendingKeyHash', type: fixedBytes(32), docs: ['sha256 of a pending re-registration key; all zero if none.'] }),
    structFieldTypeNode({ name: 'pendingEpoch', type: u64, docs: ['Epoch the pending re-registration was requested.'] }),
    structFieldTypeNode({ name: 'blsRecovery', type: u8, docs: ['1 = BLS re-registration allowed, 0 = disabled by the validator.'] }),
    structFieldTypeNode({ name: 'bump', type: u8 }),
    structFieldTypeNode({
      name: 'preparedKey',
      type: arrayTypeNode(u16, fixedCountNode(PREPARED_COUNT)),
      docs: ['Falcon-512 public key in prepared (NTT) form, 512 u16 LE.'],
    }),
  ]),
});

const quorum = accountNode({
  name: 'quorum',
  docs: ['Stake-weighted Falcon signatures over one Afterglow checkpoint message. Final at >= 60% of the epoch total stake.'],
  pda: pdaLinkNode('quorum'),
  discriminators: [discriminator(QUORUM_DISC)],
  data: structTypeNode([
    discField(QUORUM_DISC),
    structFieldTypeNode({ name: 'slot', type: u64 }),
    structFieldTypeNode({ name: 'epoch', type: u64 }),
    structFieldTypeNode({ name: 'table', type: publicKeyTypeNode(), docs: [
      'The epoch-stakes account (current or previous) passed at open. Informational: verify accepts either',
      'account while it holds this epoch and totalStake.',
    ] }),
    structFieldTypeNode({ name: 'totalStake', type: u64 }),
    structFieldTypeNode({ name: 'signedStake', type: u64 }),
    structFieldTypeNode({ name: 'signers', type: u32, docs: ['Count of set bits in the bitmap.'] }),
    structFieldTypeNode({ name: 'status', type: u8, docs: ['0 open, 1 final.'] }),
    structFieldTypeNode({ name: 'bump', type: u8 }),
    structFieldTypeNode({ name: 'opener', type: publicKeyTypeNode(), docs: ['Paid the rent and receives it on close.'] }),
    structFieldTypeNode({ name: 'message', type: fixedBytes(MESSAGE_LEN), docs: ['The Afterglow attestation message.'] }),
    structFieldTypeNode({ name: 'bitmapLen', type: u32, docs: ['Number of stake-set ranks the bitmap covers (not bytes).'] }),
    structFieldTypeNode({
      name: 'bitmap',
      type: bytesTypeNode(),
      docs: ['To the end of the account: ceil(bitmapLen / 8) bytes. Bit i (LSB first within each byte) = stake-set rank i has signed.'],
    }),
  ]),
});

const latest = accountNode({
  name: 'latest',
  docs: ['The newest finalized quorum (the last verified QC).'],
  pda: pdaLinkNode('latest'),
  discriminators: [discriminator(LATEST_DISC)],
  data: structTypeNode([
    discField(LATEST_DISC),
    structFieldTypeNode({ name: 'slot', type: u64 }),
    structFieldTypeNode({ name: 'quorum', type: publicKeyTypeNode() }),
    structFieldTypeNode({ name: 'messageHash', type: fixedBytes(32), docs: ['sha256 of the quorum message.'] }),
    structFieldTypeNode({ name: 'bump', type: u8 }),
    structFieldTypeNode({
      name: 'message',
      type: fixedBytes(MESSAGE_LEN),
      docs: [
        'The finalized checkpoint message: "afterglow-attestation" || version 2 || genesisHash[32] || slot u64 LE ||',
        'bankHash[32]. All zero before the first quorum. Compare genesisHash with your cluster.',
      ],
    }),
  ]),
});

// Events: the data of a self-CPI `emit` inner instruction after its tag.
// Codama has no event node, so they are defined types.
const finalizedEvent = definedTypeNode({
  name: 'finalizedEvent',
  docs: [
    'Emitted by the verify batch that makes a quorum final: the quorum after that batch.',
    'Inner instruction data: emit tag (10) || this.',
  ],
  type: structTypeNode([
    discField(FINALIZED_EVENT_DISC),
    structFieldTypeNode({ name: 'quorum', type: publicKeyTypeNode() }),
    structFieldTypeNode({ name: 'slot', type: u64 }),
    structFieldTypeNode({ name: 'epoch', type: u64 }),
    structFieldTypeNode({ name: 'signedStake', type: u64 }),
    structFieldTypeNode({ name: 'totalStake', type: u64 }),
    structFieldTypeNode({ name: 'message', type: fixedBytes(MESSAGE_LEN), docs: ['genesisHash, slot and bankHash: see latest.message.'] }),
    structFieldTypeNode({ name: 'bitmapLen', type: u32, docs: ['Number of ranks the bitmap covers (not bytes).'] }),
    structFieldTypeNode({ name: 'bitmap', type: bytesTypeNode(), docs: ['ceil(bitmapLen / 8) bytes, as in the quorum account.'] }),
  ]),
});
const signedEvent = definedTypeNode({
  name: 'signedEvent',
  docs: [
    'Emitted by a verify batch that adds signers to an already-final quorum.',
    'Inner instruction data: emit tag (10) || this.',
  ],
  type: structTypeNode([
    discField(SIGNED_EVENT_DISC),
    structFieldTypeNode({ name: 'quorum', type: publicKeyTypeNode() }),
    structFieldTypeNode({ name: 'signedStake', type: u64, docs: ['The quorum total after this batch.'] }),
    structFieldTypeNode({ name: 'signers', type: u32, docs: ['The quorum total after this batch.'] }),
    structFieldTypeNode({ name: 'ranks', type: arrayTypeNode(u16, prefixedCountNode(u16)), docs: ['The ranks this batch added.'] }),
  ]),
});

// Instructions
// A wallet lists accounts and arguments under the sentence, by these labels.
const label = (text) => instructionAccountDisplayNode({ label: text });
const unlistedAccount = instructionAccountDisplayNode({ skip: 'always' });
const unlisted = structFieldDisplayNode({ skip: 'always' });
const tag = (value) =>
  instructionArgumentNode({ name: 'discriminator', type: u8, defaultValue: numberValueNode(value), defaultValueStrategy: 'omitted', display: unlisted });
const arg = (name, type, label, docs) => instructionArgumentNode({ name, type, docs, display: structFieldDisplayNode({ label }) });
const bytesArg = (name, n, label, docs) => arg(name, fixedBytes(n), label, docs);
// Checked by the program and unreadable to a person, so not listed.
const proofArg = (name, type, docs) => instructionArgumentNode({ name, type, docs, display: unlisted });

const sys = instructionAccountNode({
  name: 'systemProgram',
  isSigner: false,
  isWritable: false,
  defaultValue: publicKeyValueNode(SYSTEM_PROGRAM, 'systemProgram'),
  display: unlistedAccount,
});
const payer = (docs) => instructionAccountNode({ name: 'payer', isSigner: true, isWritable: true, docs });
const falconKeyFromVote = pdaValueNode(pdaLinkNode('falconKey'), [pdaSeedValueNode('vote', accountValueNode('vote'))]);
const latestDefault = pdaValueNode(pdaLinkNode('latest'), []);
const falconKeyAcc = (docs) => instructionAccountNode({ name: 'falconKey', isSigner: false, isWritable: true, docs, display: label('Falcon Key Account') });
const eventAuthorityAcc = (isSigner) =>
  instructionAccountNode({ name: 'eventAuthority', isSigner, isWritable: false, defaultValue: pdaValueNode(pdaLinkNode('eventAuthority'), []), display: unlistedAccount });
const voteAcc = (docs) => instructionAccountNode({ name: 'vote', isSigner: false, isWritable: false, docs, display: label('Vote Account') });

// `intent` and `sentence` are what a wallet shows before signing (Solana Clear
// Signing). The sentence must hold for any values the instruction can carry,
// so it shows a value, never assumes it.
const ix = (name, t, intent, sentence, docs, accounts, args) =>
  instructionNode({
    name,
    docs,
    display: instructionDisplayNode({ intent, interpolatedIntent: sentence }),
    accounts,
    arguments: [tag(t), ...args],
    discriminators: [fieldDiscriminatorNode('discriminator')],
  });

const instructions = [
  ix('register', 0, 'Register Falcon key', 'Register a Falcon key for vote account ${accounts.vote}', [
    "Bind a Falcon-512 key to a vote account, authorized by a BLS signature from the vote account's BLS key.",
    'Anyone can submit it. Signs "pq-quorum-register-v1" || program || vote || sha256(falconPubkey) || 0.',
  ], [
    payer('Pays for the account.'),
    voteAcc('The vote account (VoteStateV4 with a BLS key).'),
    instructionAccountNode({ name: 'falconKey', isSigner: false, isWritable: true, defaultValue: falconKeyFromVote, display: label('Falcon Key Account') }),
    sys,
  ], [
    bytesArg('falconPubkey', FALCON_PK_LEN, 'Falcon Public Key', 'Raw Falcon-512 public key.'),
    proofArg('blsSignature', fixedBytes(BLS_SIG_LEN), 'Compressed G2 signature.'),
    proofArg('hints', fixedBytes(HINTS_LEN), HINTS_DOC),
  ]),
  ix('rotate', 1, 'Replace Falcon key', 'Replace the Falcon key held by ${accounts.falconKey}', [
    'Replace the Falcon key immediately. Signed by the current Falcon key over',
    '"pq-quorum-rotate-v1" || program || vote || sha256(newFalconPubkey) || counter. Clears any pending re-registration.',
  ], [falconKeyAcc()], [
    bytesArg('newFalconPubkey', FALCON_PK_LEN, 'New Falcon Public Key'),
    proofArg('signature', fixedBytes(FALCON_SIG_LEN), 'Falcon-512 signature, zero padded.'),
  ]),
  ix('requestReregister', 2, 'Request Falcon key recovery', 'Request a new Falcon key for vote account ${accounts.vote}', [
    "Start a delayed re-registration, authorized by the vote account's current BLS key (fails while blsRecovery is 0).",
    'Signs "pq-quorum-reregister-v1" || program || vote || newKeyHash || counter. Bumps the counter.',
    'Fails with tooEarly while a request made in the current epoch is pending. Finishable after two full epochs.',
  ], [
    instructionAccountNode({ name: 'falconKey', isSigner: false, isWritable: true, defaultValue: falconKeyFromVote, display: label('Falcon Key Account') }),
    voteAcc(),
  ], [
    bytesArg('newKeyHash', 32, 'New Key Hash (SHA-256)', 'sha256 of the new raw Falcon public key.'),
    proofArg('blsSignature', fixedBytes(BLS_SIG_LEN)),
    proofArg('hints', fixedBytes(HINTS_LEN), HINTS_DOC),
  ]),
  ix('cancelReregister', 3, 'Cancel Falcon key recovery', 'Cancel the Falcon key recovery pending on ${accounts.falconKey}', [
    'Clear a pending re-registration. Signed by the current Falcon key over',
    '"pq-quorum-cancel-v1" || program || vote || pendingKeyHash || counter.',
  ], [falconKeyAcc()], [proofArg('signature', fixedBytes(FALCON_SIG_LEN))]),
  ix('finishReregister', 4, 'Finish Falcon key recovery', 'Install the requested new Falcon key in ${accounts.falconKey}', [
    'Permissionless once current epoch > pendingEpoch + 2: installs the key whose sha256 is pendingKeyHash',
    'and bumps the counter.',
  ], [falconKeyAcc()], [bytesArg('newFalconPubkey', FALCON_PK_LEN, 'New Falcon Public Key')]),
  ix('setBlsRecovery', 5, 'Set BLS recovery', 'Set BLS recovery to ${data.enabled} for Falcon key account ${accounts.falconKey}', [
    'Enable or disable BLS re-registration. Signed by the current Falcon key over',
    '"pq-quorum-recovery-v1" || program || vote || enabled || counter. Turns BLS recovery off for good and clears any pending re-registration.',
    'enabled must be 0: nothing turns it back on. Fails with recoveryDisabled if it is already off.',
  ], [falconKeyAcc()], [arg('enabled', booleanTypeNode(u8), 'BLS Recovery Enabled'), proofArg('signature', fixedBytes(FALCON_SIG_LEN))]),
  ix('open', 6, 'Open checkpoint quorum', 'Open checkpoint quorum ${accounts.quorum}, paid by ${accounts.payer}', [
    'Open a quorum for a checkpoint message against the epoch-stakes program\'s current or previous account,',
    'whichever holds the epoch of the message slot.',
    `The message must be ${MESSAGE_LEN} bytes and start with "afterglow-attestation" || version 2.`,
    'The quorum PDA is ["quorum", slot LE, sha256(message)].',
    'Fails Superseded unless the message slot is newer than latest.slot, and UnknownSlotHash unless this',
    'cluster\'s SlotHashes sysvar holds the message\'s (slot, bank hash) (read with sol_get_sysvar, no account).',
  ], [
    payer('Pays rent and receives it back on close.'),
    instructionAccountNode({ name: 'quorum', isSigner: false, isWritable: true }),
    instructionAccountNode({
      name: 'table',
      isSigner: false,
      isWritable: false,
      defaultValue: publicKeyValueNode(STAKES_CURRENT),
      display: label('Epoch Stakes'),
      docs: [`Epoch-stakes current (${STAKES_CURRENT}) or previous (${STAKES_PREVIOUS}) holding the message epoch.`],
    }),
    instructionAccountNode({ name: 'latest', isSigner: false, isWritable: false, defaultValue: latestDefault, display: label('Latest Checkpoint') }),
    sys,
  ], [bytesArg('message', MESSAGE_LEN, 'Checkpoint Message', 'Afterglow attestation message.')]),
  ix('verify', 7, 'Add checkpoint signatures', 'Verify validator signatures for checkpoint quorum ${accounts.quorum}', [
    'Verify up to 5 Falcon signatures over the quorum message. Accounts after `program` are the signers\' FalconKey',
    'accounts in item order (remaining accounts). A new rank needs a key registered by the message slot.',
    'A quorum that is not final and whose slot is not newer than latest.slot fails Superseded before any signature',
    'is checked. The batch that reaches 60% finalizes the quorum and moves Latest to it in the same instruction:',
    'one canonical finalization per slot, and Latest only moves forward. A final quorum still adds signers.',
    'The finalizing batch emits a finalizedEvent; a batch adding signers to a final quorum emits a signedEvent.',
  ], [
    instructionAccountNode({ name: 'quorum', isSigner: false, isWritable: true }),
    instructionAccountNode({
      name: 'table',
      isSigner: false,
      isWritable: false,
      display: label('Epoch Stakes'),
      docs: ['Epoch-stakes current or previous holding the quorum epoch and total stake (previous after a rotation).'],
    }),
    instructionAccountNode({ name: 'latest', isSigner: false, isWritable: true, defaultValue: latestDefault, display: label('Latest Checkpoint') }),
    eventAuthorityAcc(false),
    instructionAccountNode({
      name: 'program',
      isSigner: false,
      isWritable: false,
      defaultValue: publicKeyValueNode(PROGRAM_ID, 'afterglow'),
      display: unlistedAccount,
      docs: ['This program, for the event self-CPI.'],
    }),
  ], [
    proofArg('items', arrayTypeNode(
      structTypeNode([
        structFieldTypeNode({ name: 'rank', type: u16, docs: ['Index in the epoch-stakes set (stake desc, vote asc).'] }),
        structFieldTypeNode({ name: 'signature', type: fixedBytes(FALCON_SIG_LEN) }),
      ]),
      remainderCountNode(),
    ), 'At most 5; no count prefix.'),
  ]),
  ix('close', 8, 'Close checkpoint quorum', 'Close checkpoint quorum ${accounts.quorum} and return its rent to ${accounts.opener}', [
    'Close a superseded quorum (latest.slot > quorum.slot, or latest.slot == quorum.slot and the quorum is not',
    'latest.quorum); rent goes to its opener. Permissionless.',
  ], [
    instructionAccountNode({ name: 'quorum', isSigner: false, isWritable: true }),
    instructionAccountNode({ name: 'opener', isSigner: false, isWritable: true, display: label('Rent Returned To') }),
    instructionAccountNode({ name: 'latest', isSigner: false, isWritable: false, defaultValue: latestDefault, display: label('Latest Checkpoint') }),
  ], []),
  ix('initLatest', 9, 'Set up latest checkpoint account', 'Create or grow the latest checkpoint account ${accounts.latest}', ['Create the Latest account, or grow one created before it carried the message. Permissionless.'], [
    payer(),
    instructionAccountNode({ name: 'latest', isSigner: false, isWritable: true, defaultValue: latestDefault, display: label('Latest Checkpoint') }),
    sys,
  ], []),
  ix('emit', 10, 'Record event', undefined, [
    'Self-CPI only: carries an event (finalizedEvent or signedEvent, told apart by their first 8 bytes) in its',
    'instruction data. Fails wrongPda unless eventAuthority signed, which only this program can arrange.',
  ], [eventAuthorityAcc(true)], [
    instructionArgumentNode({ name: 'event', type: bytesTypeNode(), docs: 'A finalizedEvent or signedEvent.' }),
  ]),
];

// program/src/lib.rs `Error`, in order.
const errors = [
  ['badInstruction', 'Instruction data is malformed'],
  ['notVoteAccount', 'The account is not a VoteStateV4 vote account'],
  ['noBlsKey', 'The vote account has no BLS key'],
  ['badBlsSignature', 'The BLS signature or hints do not verify'],
  ['badHints', 'The hash-to-curve hints are invalid'],
  ['badFalconKey', 'The Falcon public key is malformed'],
  ['alreadyRegistered', 'The vote account already has a Falcon key'],
  ['notRegistered', 'The vote account has no Falcon key, or none registered by the checkpoint slot'],
  ['wrongPda', 'The account is not the canonical PDA'],
  ['badFalconSignature', 'The Falcon signature does not verify'],
  ['recoveryDisabled', 'BLS re-registration is disabled for this key'],
  ['noPending', 'There is no pending re-registration'],
  ['tooEarly', 'Too early for this action'],
  ['pendingMismatch', 'The key does not match the pending hash'],
  ['wrongTable', 'The stake account is not epoch-stakes current/previous, or its total stake differs from the quorum'],
  ['tableNotFinal', 'The stake account is empty (count == 0)'],
  ['wrongEpoch', 'The stake account holds another epoch'],
  ['badRank', 'The rank is out of range'],
  ['voteMismatch', 'The Falcon key is not the vote account at that rank'],
  ['tooManySignatures', 'At most 5 signatures per verify'],
  ['wrongSlot', 'The message slot does not match the quorum'],
  ['wrongOpener', 'The receiving account is not the quorum opener'],
  ['notOwned', 'The account is not owned by this program'],
  ['alreadyInitialized', 'The account is already initialized'],
  ['superseded', 'The quorum slot is at or below latest.slot'],
  ['unknownSlotHash', 'The SlotHashes sysvar has no entry for the message slot, or holds another bank hash for it'],
].map(([name, message], code) => errorNode({ name, code, message }));

const root = rootNode(
  programNode({
    name: 'afterglow',
    publicKey: PROGRAM_ID,
    version: '0.1.0',
    origin: undefined,
    docs: ['Falcon-512 keys bound to Solana vote accounts, and stake-weighted Falcon quorums over Afterglow checkpoints.'],
    accounts: [falconKey, quorum, latest],
    instructions,
    definedTypes: [finalizedEvent, signedEvent],
    pdas: [falconKeyPda, quorumPda, latestPda, eventAuthorityPda],
    errors,
  }),
);

writeFileSync(new URL('./afterglow.json', import.meta.url), JSON.stringify(root, null, 2) + '\n');
console.log('wrote idl/afterglow.json');
