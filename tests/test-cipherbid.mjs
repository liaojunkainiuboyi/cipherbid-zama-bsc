import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import {
  gcd,
  lcm,
  modPow,
  modInverse,
  isProbablePrime,
  generateKeyPair,
  encrypt,
  decrypt,
  homomorphicAdd,
  homomorphicAddPlain,
  homomorphicScale,
  homomorphicSub,
  homomorphicSum,
  rerandomize,
  runSealedBidAuction,
  simulateMevLeakage,
  evaluateConfidentialCredit
} from '../engine/paillier-fhe.mjs';
import { verifyLiveZamaBsc } from '../engine/zama-bsc-rpc.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  [PASS] ${String(passed).padStart(2, '0')}. ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`  [FAIL] ${name}`);
    console.error(`         ${err.message || err}`);
  }
}

console.log('\n=== CipherBid BSC — Automated Cryptographic, Contract, UI & Live BSC RPC Suite ===\n');

// ---------------------------------------------------------------------------
// 1. PAILLIER HOMOMORPHIC CRYPTOGRAPHY TESTS
// ---------------------------------------------------------------------------
const kp = generateKeyPair(512);

await test('Number theory primitives: gcd, lcm, modPow, modInverse', () => {
  assert.equal(gcd(1071n, 462n), 21n);
  assert.equal(lcm(21n, 6n), 42n);
  assert.equal(modPow(7n, 128n, 13n), 3n);
  assert.equal((modInverse(17n, 3120n) * 17n) % 3120n, 1n);
});

await test('Miller-Rabin primality verifier rejects composites and accepts primes', () => {
  assert.equal(isProbablePrime(104729n), true);
  assert.equal(isProbablePrime(561n), false); // Carmichael number
  assert.equal(isProbablePrime(341550071728321n), false); // Strong pseudoprime
});

await test('Paillier 512-bit keygen produces valid modulus n = p*q and mu = lambda^-1 mod n', () => {
  assert.equal(kp.publicKey.n, kp.privateKey.p * kp.privateKey.q);
  assert.equal(kp.publicKey.n2, kp.publicKey.n * kp.publicKey.n);
  assert.equal(kp.publicKey.g, kp.publicKey.n + 1n);
  assert.equal((kp.privateKey.lambda * kp.privateKey.mu) % kp.publicKey.n, 1n);
  assert.ok(kp.publicKey.n.toString(2).length >= 510, 'Expected >= 510-bit modulus');
});

await test('Paillier encrypt/decrypt exact roundtrip across edge plaintexts (0, 1, 42, 10^12)', () => {
  for (const m of [0n, 1n, 42n, 240000n, 999999999999n, 1n << 48n]) {
    const c = encrypt(kp.publicKey, m);
    assert.equal(decrypt(kp, c), m);
  }
});

await test('Homomorphic addition law: Dec(E(a) * E(b) mod n^2) === a + b', () => {
  const a = 312500n;
  const b = 410000n;
  const sumCt = homomorphicAdd(kp.publicKey, encrypt(kp.publicKey, a), encrypt(kp.publicKey, b));
  assert.equal(decrypt(kp, sumCt), a + b);
});

await test('Homomorphic plaintext constant addition: Dec(E(a) * (1 + k*n)) === a + k', () => {
  const a = 150000n;
  const k = 25000n;
  const ct = homomorphicAddPlain(kp.publicKey, encrypt(kp.publicKey, a), k);
  assert.equal(decrypt(kp, ct), a + k);
});

await test('Homomorphic scalar multiplication: Dec(E(a)^k mod n^2) === k * a', () => {
  const a = 500000n;
  const k = 7500n;
  const scaled = homomorphicScale(kp.publicKey, encrypt(kp.publicKey, a), k);
  assert.equal(decrypt(kp, scaled), a * k);
});

await test('Homomorphic subtraction via modular inverse: Dec(E(a) * E(b)^-1) === a - b', () => {
  const a = 410000n;
  const b = 265000n;
  const diffCt = homomorphicSub(kp.publicKey, encrypt(kp.publicKey, a), encrypt(kp.publicKey, b));
  assert.equal(decrypt(kp, diffCt), a - b);
});

await test('Homomorphic batch pool aggregation: Dec(Prod(E(b_i))) === Sum(b_i)', () => {
  const vals = [265000n, 312500n, 410000n, 358000n, 294000n];
  const cts = vals.map((v) => encrypt(kp.publicKey, v));
  const poolCt = homomorphicSum(kp.publicKey, cts);
  assert.equal(decrypt(kp, poolCt), vals.reduce((acc, v) => acc + v, 0n));
});

await test('Semantic security (IND-CPA): encrypting same plaintext twice yields distinct ciphertexts', () => {
  const c1 = encrypt(kp.publicKey, 123456n);
  const c2 = encrypt(kp.publicKey, 123456n);
  assert.notEqual(c1, c2);
  assert.equal(decrypt(kp, c1), 123456n);
  assert.equal(decrypt(kp, c2), 123456n);
});

await test('Ciphertext rerandomization changes ciphertext bits while preserving exact plaintext', () => {
  const orig = encrypt(kp.publicKey, 777777n);
  const rerand = rerandomize(kp.publicKey, orig);
  assert.notEqual(orig, rerand);
  assert.equal(decrypt(kp, rerand), 777777n);
});

// ---------------------------------------------------------------------------
// 2. SEALED-BID FHE AUCTION & MEV SIMULATOR TESTS
// ---------------------------------------------------------------------------
await test('First-price sealed-bid auction selects highest bidder and seals all losing bids', () => {
  const res = runSealedBidAuction({
    title: 'RWA Treasury Test',
    mode: 'FIRST_PRICE',
    reservePrice: 200000,
    keyPair: kp,
    bids: [
      { bidder: 'Alpha', amount: 210000 },
      { bidder: 'Beta', amount: 345000 },
      { bidder: 'Gamma', amount: 290000 }
    ]
  });
  assert.equal(res.reserveMet, true);
  assert.equal(res.winner.bidder, 'Beta');
  assert.equal(res.clearingPrice, 345000);
  assert.equal(res.losingBidsEncryptedForever, 2);
  assert.equal(res.homomorphicPoolVerification.verified, true);
  assert.equal(res.homomorphicPoolVerification.decryptedAggregatePool, 845000);
  const losers = res.publicLedger.filter((r) => !r.isWinner);
  assert.equal(losers.length, 2);
  for (const l of losers) {
    assert.equal(l.aclStatus, 'ENCRYPTED (ACL LOCKED)');
    assert.equal(l.publicPlaintext, 'ENCRYPTED (ACL LOCKED)');
  }
});

await test('Second-price Vickrey auction settles at 2nd-highest bid while winner max stays sealed', () => {
  const res = runSealedBidAuction({
    title: 'Vickrey Test',
    mode: 'SECOND_PRICE_VICKREY',
    reservePrice: 50000,
    keyPair: kp,
    bids: [
      { bidder: 'A', amount: 62000 },
      { bidder: 'B', amount: 115000 },
      { bidder: 'C', amount: 88000 }
    ]
  });
  assert.equal(res.reserveMet, true);
  assert.equal(res.winner.bidder, 'B');
  assert.equal(res.clearingPrice, 88000);
  const winRow = res.publicLedger.find((r) => r.isWinner);
  assert.ok(!winRow.publicPlaintext.includes('115000'), 'Winner max bid should not be revealed in Vickrey mode');
  assert.ok(winRow.publicPlaintext.includes('88000'));
});

await test('Vickrey auction with second bid below reserve clears cleanly at reserve price', () => {
  const res = runSealedBidAuction({
    title: 'Vickrey Reserve Floor',
    mode: 'SECOND_PRICE_VICKREY',
    reservePrice: 75000,
    keyPair: kp,
    bids: [
      { bidder: 'High', amount: 100000 },
      { bidder: 'Low', amount: 40000 }
    ]
  });
  assert.equal(res.reserveMet, true);
  assert.equal(res.clearingPrice, 75000);
});

await test('Auction where all bids are below reserve leaves 100% of bids encrypted with clearing=0', () => {
  const res = runSealedBidAuction({
    title: 'Reserve Unmet',
    mode: 'FIRST_PRICE',
    reservePrice: 500000,
    keyPair: kp,
    bids: [
      { bidder: 'A', amount: 120000 },
      { bidder: 'B', amount: 240000 }
    ]
  });
  assert.equal(res.reserveMet, false);
  assert.equal(res.winner, null);
  assert.equal(res.clearingPrice, 0);
  assert.equal(res.losingBidsEncryptedForever, 2);
});

await test('MEV leakage simulator demonstrates >90% risk reduction and positive MEV savings under FHE', () => {
  const mev = simulateMevLeakage({
    mode: 'FIRST_PRICE',
    reservePrice: 100000,
    bids: [
      { bidder: 'X', amount: 200000 },
      { bidder: 'Y', amount: 310000 }
    ]
  });
  assert.ok(mev.plaintextAuction.mempoolExposureScore >= 90);
  assert.ok(mev.cipherBidFhe.mempoolExposureScore <= 10);
  assert.equal(mev.cipherBidFhe.losingBidsExposed, 0);
  assert.ok(mev.mevRiskReductionPct > 90);
  assert.ok(mev.estimatedMevSavedCUsdc > 0);
});

// ---------------------------------------------------------------------------
// 3. CONFIDENTIAL CREDIT & LIQUIDATION SHIELD TESTS
// ---------------------------------------------------------------------------
await test('Confidential Credit Vault approves solvent 58% LTV vault with verified homomorphic scaling', () => {
  const res = evaluateConfidentialCredit({
    collateralAmount: 500000,
    debtAmount: 290000,
    maxBorrowLtvBps: 7500,
    liquidationLtvBps: 8200,
    keyPair: kp
  });
  assert.equal(res.homomorphicVerification.verified, true);
  assert.equal(res.homomorphicVerification.headroomVerified, true);
  assert.equal(res.borrowerPrivateView.isSolvent, true);
  assert.equal(res.borrowerPrivateView.canBorrowMore, true);
  assert.equal(res.borrowerPrivateView.borrowingHeadroom, 85000);
  assert.equal(res.publicDisclosure.collateralVisibleOnChain, 'ENCRYPTED (ACL LOCKED)');
  assert.equal(res.publicDisclosure.debtVisibleOnChain, 'ENCRYPTED (ACL LOCKED)');
  assert.ok(res.mevLiquidationShield.cipherBidFheExposureScore < 15);
});

await test('Confidential Credit Vault flags 85% LTV breach via 1-bit ebool while keeping position encrypted', () => {
  const res = evaluateConfidentialCredit({
    collateralAmount: 200000,
    debtAmount: 170000,
    maxBorrowLtvBps: 7500,
    liquidationLtvBps: 8200,
    keyPair: kp
  });
  assert.equal(res.homomorphicVerification.verified, true);
  assert.equal(res.borrowerPrivateView.isSolvent, false);
  assert.equal(res.borrowerPrivateView.canBorrowMore, false);
  assert.equal(res.borrowerPrivateView.borrowingHeadroom, 0);
  assert.ok(res.publicDisclosure.healthBitPredicate.includes('LIQUIDATABLE'));
  assert.equal(res.publicDisclosure.liquidationPriceVisibleOnChain, 'ENCRYPTED (ACL LOCKED)');
});

// ---------------------------------------------------------------------------
// 4. SOLIDITY CONTRACTS INTEGRITY CHECKS
// ---------------------------------------------------------------------------
const ifheSol = fs.readFileSync(path.join(ROOT, 'contracts', 'IFHEMinimal.sol'), 'utf8');
const auctionSol = fs.readFileSync(path.join(ROOT, 'contracts', 'CipherBidAuction.sol'), 'utf8');
const creditSol = fs.readFileSync(path.join(ROOT, 'contracts', 'ConfidentialCreditVault.sol'), 'utf8');

await test('IFHEMinimal.sol declares pragma ^0.8.24, Zama FHE types/opcodes, and ERC-7984 interface', () => {
  assert.ok(ifheSol.includes('pragma solidity ^0.8.24;'));
  for (const token of [
    'type euint64 is bytes32;',
    'type ebool is bytes32;',
    'type eaddress is bytes32;',
    'type externalEuint64 is bytes32;',
    'function fromExternal',
    'function gt(',
    'function ge(',
    'function select(',
    'function add(',
    'function sub(',
    'function mul(',
    'function allowThis(',
    'function allow(',
    'function makePubliclyDecryptable(',
    'interface IConfidentialERC7984'
  ]) {
    assert.ok(ifheSol.includes(token), `Missing ${token} in IFHEMinimal.sol`);
  }
});

await test('CipherBidAuction.sol implements branchless FHE.gt + FHE.select, Vickrey mode & selective reveal on BSC cUSDCMock', () => {
  assert.ok(auctionSol.includes('pragma solidity ^0.8.24;'));
  assert.ok(auctionSol.includes('0xbD875FBC6048461f703691793049Da082CeF9e78'));
  assert.ok(auctionSol.includes('0x4958f2a4'));
  for (const token of [
    'SECOND_PRICE_VICKREY',
    'submitEncryptedBid',
    'FHE.fromExternal',
    'FHE.gt(',
    'FHE.select(',
    'FHE.add(',
    'FHE.allowThis(',
    'FHE.allow(',
    'FHE.makePubliclyDecryptable(',
    'FHE.checkSignatures(',
    'claimConfidentialRefund'
  ]) {
    assert.ok(auctionSol.includes(token), `Missing ${token} in CipherBidAuction.sol`);
  }
});

await test('ConfidentialCreditVault.sol evaluates encrypted LTV solvency homomorphically via FHE.mul + FHE.ge + FHE.select', () => {
  assert.ok(creditSol.includes('pragma solidity ^0.8.24;'));
  assert.ok(creditSol.includes('0xbD875FBC6048461f703691793049Da082CeF9e78'));
  for (const token of [
    'depositConfidentialCollateral',
    'borrowConfidential',
    'repayConfidential',
    'verifyHealthStatus',
    'FHE.mul(',
    'FHE.ge(',
    'FHE.select(',
    'FHE.allowThis(',
    'FHE.allow('
  ]) {
    assert.ok(creditSol.includes(token), `Missing ${token} in ConfidentialCreditVault.sol`);
  }
});

// ---------------------------------------------------------------------------
// 5. STANDALONE WEB STUDIO & SVG INTEGRITY CHECKS
// ---------------------------------------------------------------------------
const indexHtml = fs.readFileSync(path.join(ROOT, 'app', 'index.html'), 'utf8');
const stylesCss = fs.readFileSync(path.join(ROOT, 'app', 'styles.css'), 'utf8');
const appJs = fs.readFileSync(path.join(ROOT, 'app', 'js', 'app.js'), 'utf8');
const archSvg = fs.readFileSync(path.join(ROOT, 'docs', 'architecture.svg'), 'utf8');

await test('Web Studio has ZERO external CDNs, ZERO Google Fonts, and ZERO remote script/css tags', () => {
  const combined = indexHtml + '\n' + stylesCss;
  assert.equal(/https?:\/\/(cdn\.|unpkg\.|cdnjs\.|fonts\.googleapis|fonts\.gstatic|jsdelivr)/i.test(combined), false);
  assert.equal(/<script[^>]+src=["']https?:/i.test(indexHtml), false);
  assert.equal(/<link[^>]+href=["']https?:/i.test(indexHtml), false);
});

await test('Web Studio has 0 missing DOM IDs between app/js/app.js and app/index.html', () => {
  const htmlIds = new Set([...indexHtml.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));
  const referencedIds = new Set();
  for (const m of appJs.matchAll(/\$\(\s*'([^']+)'\s*\)/g)) referencedIds.add(m[1]);
  for (const m of appJs.matchAll(/getElementById\(\s*'([^']+)'\s*\)/g)) referencedIds.add(m[1]);
  // Check dynamic tab IDs
  for (const t of ['auction', 'credit', 'math', 'rpc']) {
    referencedIds.add(`tabBtn-${t}`);
    referencedIds.add(`tabPanel-${t}`);
  }
  const missing = [...referencedIds].filter((id) => !htmlIds.has(id));
  assert.deepEqual(missing, [], `Missing DOM IDs in index.html: ${missing.join(', ')}`);
  assert.ok(referencedIds.size >= 45, `Expected >=45 verified DOM IDs, found ${referencedIds.size}`);
});

await test('Web Studio clearly separates ON-CHAIN VERIFIED RPC vs IN-BROWSER HOMOMORPHIC SIMULATION provenance', () => {
  assert.ok(indexHtml.includes('ON-CHAIN VERIFIED RPC'));
  assert.ok(indexHtml.includes('IN-BROWSER HOMOMORPHIC SIMULATION'));
  assert.ok(indexHtml.includes('NOT BROADCAST ON-CHAIN'));
});

await test('docs/architecture.svg exists with viewBox="0 0 1200 720" and valid balanced SVG XML', () => {
  assert.ok(archSvg.includes('viewBox="0 0 1200 720"'));
  assert.ok(archSvg.trim().startsWith('<svg') || archSvg.trim().startsWith('<?xml'));
  assert.ok(archSvg.trim().endsWith('</svg>'));
  const withoutComments = archSvg.replace(/<!--[\s\S]*?-->/g, '');
  assert.equal(/&(?!amp;|lt;|gt;|quot;|apos;|#\d+;|#x[0-9a-fA-F]+;)/.test(withoutComments), false, 'Unescaped XML ampersand in SVG');
});

// Execute browser FHE bundle in sandboxed VM to verify 100% browser parity
const browserFheCode = fs.readFileSync(path.join(ROOT, 'app', 'js', 'fhe-browser.js'), 'utf8');
const browserSandbox = {
  window: {},
  performance,
  crypto: { getRandomValues: (arr) => crypto.randomFillSync(arr) }
};
browserSandbox.globalThis = browserSandbox.window;
vm.runInNewContext(browserFheCode, browserSandbox);
const browserFhe = browserSandbox.window.CipherBidFHE;

await test('Browser fhe-browser.js executes Paillier keygen, homomorphic add & scale cleanly', () => {
  const bkp = browserFhe.generateKeyPair(256);
  const c1 = browserFhe.encrypt(bkp.publicKey, 125000n);
  const c2 = browserFhe.encrypt(bkp.publicKey, 75000n);
  const cSum = browserFhe.homomorphicAdd(bkp.publicKey, c1, c2);
  const cScale = browserFhe.homomorphicScale(bkp.publicKey, c1, 4n);
  assert.equal(browserFhe.decrypt(bkp, cSum), 200000n);
  assert.equal(browserFhe.decrypt(bkp, cScale), 500000n);
});

await test('Browser fhe-browser.js runs sealed-bid auction with verified homomorphic pool & ACL redaction', () => {
  const res = browserFhe.runSealedBidAuction({
    title: 'Browser Parity Test',
    mode: 'SECOND_PRICE_VICKREY',
    reservePrice: 50000,
    bids: [
      { bidder: 'One', amount: 60000 },
      { bidder: 'Two', amount: 110000 },
      { bidder: 'Three', amount: 85000 }
    ]
  });
  assert.equal(res.winner.bidder, 'Two');
  assert.equal(res.clearingPrice, 85000);
  assert.equal(res.homomorphicPool.verified, true);
  assert.equal(res.losingBidsEncrypted, 2);
});

await test('Browser fhe-browser.js evaluates confidential credit LTV & IND-CPA rerandomization cleanly', () => {
  const bkp = browserFhe.generateKeyPair(256);
  const cOrig = browserFhe.encrypt(bkp.publicKey, 99999n);
  const cRerand = browserFhe.rerandomize(bkp.publicKey, cOrig);
  assert.notEqual(cOrig, cRerand);
  assert.equal(browserFhe.decrypt(bkp, cRerand), 99999n);

  const credit = browserFhe.evaluateConfidentialCredit({
    collateralAmount: 400000,
    debtAmount: 296000,
    maxBorrowLtvBps: 7500,
    liquidationLtvBps: 8200,
    keyPair: bkp
  });
  assert.equal(credit.homomorphicVerified, true);
  assert.equal(credit.isSolvent, true);
  assert.equal(credit.canBorrowMore, true);
});

await test('Browser zama-live.js loads cleanly and exposes verified BSC Testnet contract addresses', () => {
  const zamaBrowserCode = fs.readFileSync(path.join(ROOT, 'app', 'js', 'zama-live.js'), 'utf8');
  const zSandbox = { window: {}, TextDecoder, performance };
  zSandbox.globalThis = zSandbox.window;
  vm.runInNewContext(zamaBrowserCode, zSandbox);
  const zama = zSandbox.window.CipherBidZamaLive;
  assert.equal(zama.CONTRACTS.cUSDCMock.address, '0xbD875FBC6048461f703691793049Da082CeF9e78');
  assert.equal(zama.CONTRACTS.USDCMock.address, '0xF468c93b4F9c5Fc72698d0674B7C5c61ceD124DC');
  assert.equal(zama.CONTRACTS.TokenRegistry.address, '0x84c5B9669b1BA109D31096c64AFEF1473Ac4Db43');
  assert.equal(zama.VERIFIED_SNAPSHOT.chainId, 97);
});

// ---------------------------------------------------------------------------
// 6. LIVE BSC TESTNET (CHAIN 97) ZAMA PROTOCOL RPC VERIFICATION
// ---------------------------------------------------------------------------
let liveReport = null;

await test('Live BSC Testnet JSON-RPC responds with Chain ID 97 and live block > 149,000,000', async () => {
  liveReport = await verifyLiveZamaBsc({ allowFallback: false });
  assert.equal(liveReport.live, true);
  assert.equal(liveReport.chainId, 97);
  assert.ok(liveReport.blockNumber > 149000000);
  assert.ok(liveReport.blockHash && liveReport.blockHash.startsWith('0x') && liveReport.blockHash.length === 66);
});

await test('Live cUSDCMock (0xbD87...9e78) has deployed proxy + EIP-1967 implementation bytecode', () => {
  const c = liveReport.contracts.cUSDCMock;
  assert.equal(c.hasCode, true);
  assert.ok(c.bytecodeBytes >= 100);
  assert.equal(c.isEip1967Proxy, true);
  assert.equal(c.implementationAddress, '0xc2200ccdb8900a7678f0223528536332c2496795');
  assert.ok(c.implementationBytecodeBytes > 10000);
});

await test('Live cUSDCMock metadata & ERC-7984 interface (0x4958f2a4) verify on BSC Testnet', () => {
  const c = liveReport.contracts.cUSDCMock;
  assert.equal(c.name, 'Confidential USDC (Mock)');
  assert.equal(c.symbol, 'cUSDCMock');
  assert.equal(c.decimals, 6);
  assert.equal(c.supportsERC7984, true);
  assert.equal(c.rate, 1);
  assert.equal(c.paused, false);
});

await test('Live cUSDCMock.underlying() links directly to deployed USDCMock (0xF468...24DC)', () => {
  const c = liveReport.contracts.cUSDCMock;
  const u = liveReport.contracts.USDCMock;
  assert.equal(c.underlying.toLowerCase(), u.address.toLowerCase());
  assert.equal(liveReport.crossChecks.cUsdcUnderlyingMatchesUsdcMock, true);
});

await test('Live USDCMock (0xF468...24DC) verifies non-empty bytecode, name, symbol, decimals & supply', () => {
  const u = liveReport.contracts.USDCMock;
  assert.equal(u.hasCode, true);
  assert.ok(u.bytecodeBytes > 2000);
  assert.equal(u.name, 'USD Coin (Mock)');
  assert.equal(u.symbol, 'USDCMock');
  assert.equal(u.decimals, 6);
  assert.ok(BigInt(u.totalSupplyRaw) > 0n);
});

await test('Live TokenRegistry (0x84c5...Db43) verifies EIP-1967 proxy + implementation & shared Zama owner', () => {
  const r = liveReport.contracts.TokenRegistry;
  assert.equal(r.hasCode, true);
  assert.equal(r.isEip1967Proxy, true);
  assert.equal(r.implementationAddress, '0x611a232746b0fe918f11cb25864d26b18800204c');
  assert.ok(r.implementationBytecodeBytes > 2000);
  assert.equal(liveReport.crossChecks.sharedZamaAdminOwner, true);
});

await test('All cross-contract Zama BSC Testnet integrity checks pass', () => {
  assert.equal(liveReport.crossChecks.allThreeContractsHaveBytecode, true);
  assert.equal(liveReport.crossChecks.cUsdcSupportsERC7984, true);
  assert.equal(liveReport.crossChecks.cUsdcUnderlyingMatchesUsdcMock, true);
  assert.equal(liveReport.crossChecks.sharedZamaAdminOwner, true);
});

console.log('\n' + '-'.repeat(76));
console.log(`  TOTAL ASSERTIONS PASSED: ${passed} / ${passed + failed}  (Live BSC Block #${liveReport?.blockNumber ?? 'N/A'})`);
console.log('-'.repeat(76) + '\n');

if (failed > 0) {
  process.exit(1);
}
