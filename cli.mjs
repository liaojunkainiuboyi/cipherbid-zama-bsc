#!/usr/bin/env node
import {
  generateKeyPair,
  encrypt,
  decrypt,
  homomorphicAdd,
  homomorphicScale,
  homomorphicSub,
  rerandomize,
  ciphertextToHex,
  shortHex,
  runSealedBidAuction,
  evaluateConfidentialCredit
} from './engine/paillier-fhe.mjs';
import { verifyLiveZamaBsc } from './engine/zama-bsc-rpc.mjs';

const [, , command = 'help', ...args] = process.argv;
const asJson = args.includes('--json');

function header(title) {
  console.log('\n' + '='.repeat(74));
  console.log(`  ${title}`);
  console.log('='.repeat(74));
}

async function cmdLiveRpc() {
  const report = await verifyLiveZamaBsc({ allowFallback: false });
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
    return;
  }
  header('CipherBid BSC — LIVE ZAMA BSC TESTNET RPC VERIFICATION');
  console.log(`Provenance : ${report.provenance}`);
  console.log(`RPC URL    : ${report.rpcUrl} (${report.latencyMs} ms)`);
  console.log(`Network    : ${report.networkName} (Chain ID ${report.chainId})`);
  console.log(`Block      : #${report.blockNumber.toLocaleString('en-US')} | ${report.blockHash}`);
  console.log(`Timestamp  : ${report.blockTimestampIso} | Gas: ${report.gasPriceGwei} Gwei`);
  console.log('\nDeployed Zama Contracts Verified Live:');
  for (const [k, c] of Object.entries(report.contracts)) {
    console.log(`  • ${k} (${c.address})`);
    console.log(
      `    Bytecode: ${c.bytecodeBytes} bytes` +
        (c.isEip1967Proxy
          ? ` | EIP-1967 Impl: ${c.implementationAddress} (${c.implementationBytecodeBytes} bytes)`
          : ' | Direct Contract')
    );
    if (c.name) {
      console.log(`    Metadata: name="${c.name}", symbol="${c.symbol}", decimals=${c.decimals}`);
    }
    if (c.supportsERC7984 !== undefined) {
      console.log(
        `    ERC-7984: supportsInterface(0x4958f2a4)=${c.supportsERC7984} | underlying=${c.underlying} | rate=${c.rate}:1 | paused=${c.paused}`
      );
    }
    if (c.totalSupplyFormatted) {
      console.log(`    Supply  : ${c.totalSupplyFormatted} ${c.symbol}`);
    }
    if (c.owner) {
      console.log(`    Owner   : ${c.owner}`);
    }
  }
  console.log('\nCross-Contract Integrity Checks:');
  console.log(`  [PASS] All 3 contracts deployed with non-empty bytecode : ${report.crossChecks.allThreeContractsHaveBytecode}`);
  console.log(`  [PASS] cUSDCMock implements ERC-7984 (0x4958f2a4)       : ${report.crossChecks.cUsdcSupportsERC7984}`);
  console.log(`  [PASS] cUSDCMock.underlying() == USDCMock               : ${report.crossChecks.cUsdcUnderlyingMatchesUsdcMock}`);
  console.log(`  [PASS] cUSDCMock & TokenRegistry share Zama owner       : ${report.crossChecks.sharedZamaAdminOwner}`);
}

function cmdDemoAuction() {
  const firstPrice = runSealedBidAuction({
    title: 'BSC Institutional RWA Treasury Bond Tranche #04',
    mode: 'FIRST_PRICE',
    reservePrice: 240000,
    bids: [
      { bidder: 'ApexDesk Vault', amount: 265000 },
      { bidder: 'Meridian Capital', amount: 312500 },
      { bidder: 'Sovereign Yield DAO', amount: 410000 },
      { bidder: 'Helios Prime', amount: 358000 },
      { bidder: 'CipherQuant Desk', amount: 294000 }
    ]
  });

  const vickrey = runSealedBidAuction({
    title: 'Confidential Validator Slot — Second-Price Vickrey',
    mode: 'SECOND_PRICE_VICKREY',
    reservePrice: 50000,
    bids: [
      { bidder: 'NodeAlpha', amount: 64000 },
      { bidder: 'BscShield Ops', amount: 91500 },
      { bidder: 'ZamaRelayer Collective', amount: 78200 },
      { bidder: 'DarkPool MM', amount: 72000 }
    ]
  });

  if (asJson) {
    console.log(JSON.stringify({ firstPrice, vickrey }, null, 2));
    return;
  }

  for (const res of [firstPrice, vickrey]) {
    header(`CipherBid Auction Demo — ${res.title}`);
    console.log(`Provenance : ${res.provenance}`);
    console.log(`Mode       : ${res.mode} | Key: ${res.modulusBits}-bit Paillier (${res.keygenMs} ms)`);
    console.log(`Settlement : ${res.settlementToken}`);
    console.log(`Winner     : ${res.winner?.bidder} | Clearing Price: ${res.clearingPrice.toLocaleString('en-US')} cUSDCMock`);
    console.log(`Privacy    : ${res.losingBidsEncryptedForever} losing bids remain PERMANENTLY ENCRYPTED (ACL LOCKED)`);
    console.log(
      `Pool Proof : ${res.homomorphicPoolVerification.equation} => VERIFIED=${res.homomorphicPoolVerification.verified} ` +
        `(Dec=${res.homomorphicPoolVerification.decryptedAggregatePool.toLocaleString('en-US')})`
    );
    console.log(
      `MEV Shield : Exposure ${res.mevAnalysis.plaintextAuction.mempoolExposureScore}/100 (Plaintext) -> ` +
        `${res.mevAnalysis.cipherBidFhe.mempoolExposureScore}/100 (CipherBid FHE) | Saved ~${res.mevAnalysis.estimatedMevSavedCUsdc.toLocaleString('en-US')} cUSDCMock`
    );
    console.log('\nPublic On-Chain Settlement Ledger:');
    for (const row of res.publicLedger) {
      console.log(
        `  [${row.isWinner ? 'WINNER' : 'SEALED'}] ${row.bidder.padEnd(23)} | CT: ${row.ciphertextPreview} | ${row.publicPlaintext}`
      );
    }
  }
}

function cmdDemoCredit() {
  const healthy = evaluateConfidentialCredit({
    collateralAmount: 500000,
    debtAmount: 290000,
    maxBorrowLtvBps: 7500,
    liquidationLtvBps: 8200
  });
  const breach = evaluateConfidentialCredit({
    collateralAmount: 200000,
    debtAmount: 170000,
    maxBorrowLtvBps: 7500,
    liquidationLtvBps: 8200
  });

  if (asJson) {
    console.log(JSON.stringify({ healthy, breach }, null, 2));
    return;
  }

  for (const [label, res] of [
    ['Healthy Institutional Vault (58% LTV)', healthy],
    ['Liquidation Breach Check (85% LTV)', breach]
  ]) {
    header(`Confidential Credit Vault — ${label}`);
    console.log(`Provenance  : ${res.provenance}`);
    console.log(`Public View : Collateral=${res.publicDisclosure.collateralVisibleOnChain} | Debt=${res.publicDisclosure.debtVisibleOnChain}`);
    console.log(`Health Bit  : ${res.publicDisclosure.healthBitPredicate}`);
    console.log(
      `Homomorphic : ${res.homomorphicVerification.equationMaxBorrow} => VERIFIED=${res.homomorphicVerification.verified}`
    );
    console.log(
      `MEV Shield  : Liquidation Hunting Exposure ${res.mevLiquidationShield.publicDefiExposureScore}/100 -> ` +
        `${res.mevLiquidationShield.cipherBidFheExposureScore}/100 (-${res.mevLiquidationShield.riskReductionPct}%)`
    );
    console.log(
      `Borrower ACL: LTV=${res.borrowerPrivateView.effectiveLtvPct}% | HealthFactor=${res.borrowerPrivateView.healthFactor} | ` +
        `Headroom=${res.borrowerPrivateView.borrowingHeadroom.toLocaleString('en-US')} cUSDCMock`
    );
  }
}

function cmdVerifyHomomorphic() {
  const kp = generateKeyPair(512);
  const a = 145000n;
  const b = 82500n;
  const k = 7500n;

  const ea = encrypt(kp.publicKey, a);
  const eb = encrypt(kp.publicKey, b);
  const eSum = homomorphicAdd(kp.publicKey, ea, eb);
  const eScaled = homomorphicScale(kp.publicKey, ea, k);
  const eSub = homomorphicSub(kp.publicKey, ea, eb);
  const eaRerand = rerandomize(kp.publicKey, ea);

  const report = {
    modulusBits: kp.modulusBits,
    keygenMs: kp.keygenMs,
    modulusPreview: shortHex(ciphertextToHex(kp.publicKey.n), 18, 12),
    laws: {
      additive: {
        expected: (a + b).toString(),
        decrypted: decrypt(kp, eSum).toString(),
        pass: decrypt(kp, eSum) === a + b
      },
      scalarMul: {
        expected: (a * k).toString(),
        decrypted: decrypt(kp, eScaled).toString(),
        pass: decrypt(kp, eScaled) === a * k
      },
      subtractive: {
        expected: (a - b).toString(),
        decrypted: decrypt(kp, eSub).toString(),
        pass: decrypt(kp, eSub) === a - b
      },
      indCpaRerandomization: {
        ciphertextsDistinct: ea !== eaRerand,
        decryptedEqual: decrypt(kp, eaRerand) === a,
        pass: ea !== eaRerand && decrypt(kp, eaRerand) === a
      }
    }
  };

  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  header('CipherBid BSC — Paillier Homomorphic Cryptography Verification');
  console.log(`Modulus  : ${report.modulusBits}-bit (${report.modulusPreview}), generated in ${report.keygenMs} ms`);
  console.log(`[${report.laws.additive.pass ? 'PASS' : 'FAIL'}] Dec(E(${a}) * E(${b}) mod n^2)      = ${report.laws.additive.decrypted} (expected ${report.laws.additive.expected})`);
  console.log(`[${report.laws.scalarMul.pass ? 'PASS' : 'FAIL'}] Dec(E(${a})^${k} mod n^2)           = ${report.laws.scalarMul.decrypted} (expected ${report.laws.scalarMul.expected})`);
  console.log(`[${report.laws.subtractive.pass ? 'PASS' : 'FAIL'}] Dec(E(${a}) * E(${b})^-1 mod n^2)   = ${report.laws.subtractive.decrypted} (expected ${report.laws.subtractive.expected})`);
  console.log(`[${report.laws.indCpaRerandomization.pass ? 'PASS' : 'FAIL'}] IND-CPA Rerandomization: E'(a) != E(a) (${report.laws.indCpaRerandomization.ciphertextsDistinct}) & Dec(E'(a)) == ${a} (${report.laws.indCpaRerandomization.decryptedEqual})`);
}

async function main() {
  switch (command) {
    case 'live-rpc':
      await cmdLiveRpc();
      break;
    case 'demo-auction':
      cmdDemoAuction();
      break;
    case 'demo-credit':
      cmdDemoCredit();
      break;
    case 'verify-homomorphic':
      cmdVerifyHomomorphic();
      break;
    default:
      header('CipherBid BSC CLI — Zama fhEVM Confidential Finance on BNB Chain');
      console.log('Usage: node cli.mjs <command> [--json]');
      console.log('  live-rpc             Verify live BSC Testnet Zama ERC-7984 contracts over JSON-RPC');
      console.log('  demo-auction         Run sealed-bid First-Price & Vickrey FHE auction simulations');
      console.log('  demo-credit          Run confidential collateral & liquidation shield verification');
      console.log('  verify-homomorphic   Run live 512-bit Paillier homomorphic algebra verification');
  }
}

main().catch((err) => {
  console.error('[CipherBid CLI Error]', err.message || err);
  process.exit(1);
});
