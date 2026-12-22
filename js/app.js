/* CipherBid BSC — Interactive Web Studio Controller
 * Zero external CDNs. Connects browser Paillier FHE engine + Live BSC Testnet Zama RPC Inspector.
 */
(function () {
  'use strict';

  const FHE = window.CipherBidFHE;
  const ZAMA = window.CipherBidZamaLive;

  const PRESETS = {
    rwa: {
      title: 'RWA Treasury Bond Tranche #04 (cUSDCMock)',
      mode: 'FIRST_PRICE',
      reservePrice: 240000,
      bids: [
        { bidder: 'ApexDesk Vault', amount: 265000, roleTag: 'Hedge Fund' },
        { bidder: 'Meridian Capital', amount: 312500, roleTag: 'Prime Desk' },
        { bidder: 'Sovereign Yield DAO', amount: 410000, roleTag: 'Institutional' },
        { bidder: 'Helios Prime', amount: 358000, roleTag: 'Market Maker' },
        { bidder: 'CipherQuant Desk', amount: 294000, roleTag: 'Quant Fund' }
      ]
    },
    vickrey: {
      title: 'NFT Reserve Vault — Second-Price Vickrey Auction',
      mode: 'SECOND_PRICE_VICKREY',
      reservePrice: 50000,
      bids: [
        { bidder: 'Collector Alpha', amount: 64000, roleTag: 'Collector' },
        { bidder: 'BscShield Syndicate', amount: 96500, roleTag: 'DAO Vault' },
        { bidder: 'ZamaArt Custody', amount: 78200, roleTag: 'Custodian' },
        { bidder: 'DarkPool Curator', amount: 71800, roleTag: 'Gallery' },
        { bidder: 'BNB Reserve Desk', amount: 59000, roleTag: 'Treasury' }
      ]
    },
    mev: {
      title: 'MEV Sniping Defense — Validator Blockspace Lot',
      mode: 'FIRST_PRICE',
      reservePrice: 120000,
      bids: [
        { bidder: 'Honest Institutional #1', amount: 185000, roleTag: 'Protected' },
        { bidder: 'Honest Institutional #2', amount: 224000, roleTag: 'Protected' },
        { bidder: 'Hostile Mempool Sniper Bot', amount: 151000, roleTag: 'Blinded Bot' },
        { bidder: 'Protected Treasury Desk', amount: 208000, roleTag: 'Protected' }
      ]
    }
  };

  const state = {
    activeTab: 'auction',
    activePreset: 'rwa',
    keyPair: FHE.generateKeyPair(256),
    auction: {
      title: PRESETS.rwa.title,
      mode: PRESETS.rwa.mode,
      reservePrice: PRESETS.rwa.reservePrice,
      bids: PRESETS.rwa.bids.map((b) => Object.assign({}, b))
    },
    credit: {
      collateral: 500000,
      debt: 290000,
      maxLtvPct: 75,
      liqLtvPct: 82
    },
    math: {
      a: 145000,
      b: 82500,
      k: 7500,
      bits: 256,
      keyPair: null,
      lastRerandNote: null
    },
    activeSolFile: 'CipherBidAuction.sol',
    rpcReport: null
  };

  state.math.keyPair = state.keyPair;

  function $(id) {
    return document.getElementById(id);
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function fmtNum(n) {
    return Number(n).toLocaleString('en-US');
  }

  function updateHeaderKeyPill() {
    const el = $('headerKeyPill');
    if (el) {
      el.innerHTML = `<span>KEY: ${state.keyPair.modulusBits}-BIT PAILLIER (${state.keyPair.keygenMs} ms)</span>`;
    }
  }

  // =========================================================================
  // TAB SWITCHING
  // =========================================================================
  function switchTab(tabName) {
    state.activeTab = tabName;
    ['auction', 'credit', 'math', 'rpc'].forEach((t) => {
      const btn = $('tabBtn-' + t);
      const panel = $('tabPanel-' + t);
      const active = t === tabName;
      if (btn) {
        btn.classList.toggle('active', active);
        btn.setAttribute('aria-selected', active ? 'true' : 'false');
      }
      if (panel) panel.classList.toggle('active', active);
    });
  }

  // =========================================================================
  // TAB 1: SEALED-BID FHE AUCTION STUDIO
  // =========================================================================
  function renderMevComparisonSvg(mev) {
    const plainW = Math.round((mev.plaintextExposure / 100) * 300);
    const fheW = Math.max(14, Math.round((mev.fheExposure / 100) * 300));
    return `
      <svg viewBox="0 0 460 154" width="100%" height="154" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="MEV Front-Running Exposure Comparison">
        <rect x="0" y="0" width="460" height="154" rx="10" fill="#090C14" stroke="rgba(148,163,184,0.14)"/>
        <text x="16" y="26" fill="#A4B0C8" font-size="11" font-family="monospace" font-weight="700">MEMPOOL &amp; LOSER-BID LEAKAGE INDEX (LOWER IS SAFER)</text>

        <!-- Plaintext bar -->
        <text x="16" y="56" fill="#FCA5A5" font-size="12" font-weight="700">Plaintext BSC Auction</text>
        <rect x="16" y="64" width="300" height="22" rx="5" fill="#171C2D"/>
        <rect x="16" y="64" width="${plainW}" height="22" rx="5" fill="#EF4444"/>
        <text x="328" y="80" fill="#FCA5A5" font-size="13" font-family="monospace" font-weight="800">${mev.plaintextExposure}/100 HIGH</text>

        <!-- CipherBid FHE bar -->
        <text x="16" y="110" fill="#FFD208" font-size="12" font-weight="700">CipherBid Zama fhEVM</text>
        <rect x="16" y="118" width="300" height="22" rx="5" fill="#171C2D"/>
        <rect x="16" y="118" width="${fheW}" height="22" rx="5" fill="#22C55E"/>
        <text x="328" y="134" fill="#86EFAC" font-size="13" font-family="monospace" font-weight="800">${mev.fheExposure}/100 SAFE</text>
      </svg>
    `;
  }

  function renderAuction() {
    if (state.auction.bids.length === 0) {
      $('auctionLedgerBody').innerHTML =
        '<tr><td colspan="6" style="text-align:center;color:#6C7894;padding:18px;">Add at least one encrypted bid to evaluate sealed settlement.</td></tr>';
      return;
    }

    const res = FHE.runSealedBidAuction({
      title: state.auction.title,
      mode: state.auction.mode,
      reservePrice: state.auction.reservePrice,
      bids: state.auction.bids,
      keyPair: state.keyPair
    });

    $('kpiWinner').textContent = res.winner ? res.winner.bidder : 'RESERVE NOT MET';
    $('kpiClearingPrice').textContent = res.reserveMet
      ? `${fmtNum(res.clearingPrice)} cUSDCMock`
      : '0 cUSDCMock';
    $('kpiLosingSealed').textContent = `${res.losingBidsEncrypted} / ${res.bidCount} Bids`;
    $('kpiMevSaved').textContent = `~${fmtNum(res.mev.mevSavedCUsdc)} cUSDCMock`;

    $('poolProofBadge').textContent = res.homomorphicPool.verified ? 'VERIFIED' : 'MISMATCH';
    $('poolProofBadge').className =
      'status-chip ' + (res.homomorphicPool.verified ? 'chip-pass' : 'chip-risk');
    $('poolProofEquation').textContent =
      `Dec(∏ E(bᵢ) mod n²) = ${fmtNum(res.homomorphicPool.decryptedSum)} === ∑ bᵢ (${fmtNum(res.homomorphicPool.expectedSum)})`;
    $('poolCiphertextPreview').textContent = res.homomorphicPool.aggregateCiphertextPreview;
    $('poolDecryptedSum').textContent = `${fmtNum(res.homomorphicPool.decryptedSum)} cUSDCMock`;

    $('auctionLedgerBody').innerHTML = res.publicLedger
      .map((row) => {
        const chipCls = row.isWinner ? 'chip-winner' : 'chip-locked';
        return `
          <tr class="${row.isWinner ? 'row-winner' : ''}">
            <td>
              <strong>${escapeHtml(row.bidder)}</strong>
              <div style="font-size:11px;color:#6C7894;">${escapeHtml(row.roleTag)}</div>
            </td>
            <td><code>${escapeHtml(row.handlePreview)}</code></td>
            <td><code title="${escapeHtml(row.ciphertextHex)}">${escapeHtml(row.ciphertextPreview)}</code> <span style="font-size:10.5px;color:#6C7894;">(${row.bitLength}b)</span></td>
            <td><span class="status-chip ${chipCls}">${escapeHtml(row.aclStatus)}</span></td>
            <td style="font-family:var(--font-mono);font-size:12px;color:${row.isWinner ? '#FFD208' : '#D8B4FE'};font-weight:700;">
              ${escapeHtml(row.publicPlaintext)}
            </td>
            <td>
              <button class="btn-del" data-remove-bid="${row.index}" title="Remove bid">✕</button>
            </td>
          </tr>
        `;
      })
      .join('');

    $('mevComparisonSvg').innerHTML = renderMevComparisonSvg(res.mev);
    $('mevComparisonStats').innerHTML = `
      <div class="mev-box">
        <div class="mev-box-title accent-red">PLAINTEXT SNIPE TARGET</div>
        <div class="mev-box-desc">Mempool bot reads top bid &amp; front-runs at <strong>${fmtNum(res.mev.snipePricePlaintext)} cUSDCMock</strong>, leaking all ${res.losingBidsEncrypted} losing bids forever.</div>
      </div>
      <div class="mev-box">
        <div class="mev-box-title accent-green">CIPHERBID FHE SHIELD (-${res.mev.reductionPct}%)</div>
        <div class="mev-box-desc">Zero mempool visibility; branchless <code>FHE.gt/select</code>; estimated <strong>${fmtNum(res.mev.mevSavedCUsdc)} cUSDCMock</strong> MEV leakage prevented.</div>
      </div>
    `;

    $('opcodeTraceList').innerHTML = res.opcodeTrace
      .map((item, idx) => {
        const isLast = idx === res.opcodeTrace.length - 1;
        return `
          <li class="trace-item ${isLast ? 'trace-final' : ''}">
            <div class="trace-op">[Step ${item.step}] ${escapeHtml(item.op)}</div>
            <div class="trace-note">${escapeHtml(item.note)}</div>
          </li>
        `;
      })
      .join('');
  }

  function applyAuctionPreset(key) {
    const p = PRESETS[key];
    if (!p) return;
    state.activePreset = key;
    state.auction = {
      title: p.title,
      mode: p.mode,
      reservePrice: p.reservePrice,
      bids: p.bids.map((b) => Object.assign({}, b))
    };
    $('auctionTitleInput').value = p.title;
    $('auctionModeSelect').value = p.mode;
    $('auctionReserveInput').value = String(p.reservePrice);

    $('presetRwaBtn').classList.toggle('active', key === 'rwa');
    $('presetVickreyBtn').classList.toggle('active', key === 'vickrey');
    $('presetMevBtn').classList.toggle('active', key === 'mev');
    renderAuction();
  }

  // =========================================================================
  // TAB 2: CONFIDENTIAL CREDIT & LIQUIDATION SHIELD
  // =========================================================================
  function renderCreditGaugeSvg(publicScore, fheScore) {
    // Semi-circular dual gauge comparison
    const r = 74;
    const circ = Math.PI * r;
    const pubDash = (publicScore / 100) * circ;
    const fheDash = (fheScore / 100) * circ;
    return `
      <svg viewBox="0 0 460 190" width="100%" height="190" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="MEV Liquidation Hunting Exposure Gauges">
        <!-- Left Gauge: Public DeFi -->
        <g transform="translate(120, 128)">
          <path d="M -74 0 A 74 74 0 0 1 74 0" fill="none" stroke="#1E2438" stroke-width="15" stroke-linecap="round"/>
          <path d="M -74 0 A 74 74 0 0 1 74 0" fill="none" stroke="#EF4444" stroke-width="15" stroke-linecap="round"
                stroke-dasharray="${pubDash.toFixed(1)} ${circ.toFixed(1)}"/>
          <text x="0" y="-18" text-anchor="middle" fill="#FCA5A5" font-family="monospace" font-size="26" font-weight="800">${publicScore}</text>
          <text x="0" y="2" text-anchor="middle" fill="#94A3B8" font-family="monospace" font-size="11">/ 100 MEV RISK</text>
          <text x="0" y="34" text-anchor="middle" fill="#F4F6FC" font-size="12.5" font-weight="700">Public Transparent DeFi</text>
          <text x="0" y="50" text-anchor="middle" fill="#EF4444" font-size="11">Exact liquidation price visible</text>
        </g>

        <!-- Right Gauge: CipherBid FHE -->
        <g transform="translate(340, 128)">
          <path d="M -74 0 A 74 74 0 0 1 74 0" fill="none" stroke="#1E2438" stroke-width="15" stroke-linecap="round"/>
          <path d="M -74 0 A 74 74 0 0 1 74 0" fill="none" stroke="#22C55E" stroke-width="15" stroke-linecap="round"
                stroke-dasharray="${fheDash.toFixed(1)} ${circ.toFixed(1)}"/>
          <text x="0" y="-18" text-anchor="middle" fill="#86EFAC" font-family="monospace" font-size="26" font-weight="800">${fheScore}</text>
          <text x="0" y="2" text-anchor="middle" fill="#94A3B8" font-family="monospace" font-size="11">/ 100 PROTECTED</text>
          <text x="0" y="34" text-anchor="middle" fill="#FFD208" font-size="12.5" font-weight="700">CipherBid Zama fhEVM</text>
          <text x="0" y="50" text-anchor="middle" fill="#22C55E" font-size="11">Collateral &amp; debt sealed via FHE</text>
        </g>
      </svg>
    `;
  }

  function renderCreditBarsSvg(res) {
    const metrics = [
      { label: 'Collateral Position Exposure', pub: 100, fhe: 4 },
      { label: 'Liquidation Price Hunting', pub: res.mev.publicExposure, fhe: res.mev.fheExposure },
      { label: 'Oracle Sandwich Targeting', pub: 91, fhe: 8 },
      { label: 'Borrow Ceiling Probing', pub: 88, fhe: 5 }
    ];
    let rows = '';
    metrics.forEach((m, idx) => {
      const y = 26 + idx * 46;
      const pubW = Math.round((m.pub / 100) * 235);
      const fheW = Math.max(8, Math.round((m.fhe / 100) * 235));
      rows += `
        <text x="14" y="${y}" fill="#CBD5F5" font-size="11.5" font-weight="700">${m.label}</text>
        <rect x="14" y="${y + 7}" width="235" height="9" rx="4" fill="#171C2D"/>
        <rect x="14" y="${y + 7}" width="${pubW}" height="9" rx="4" fill="#EF4444"/>
        <text x="258" y="${y + 15}" fill="#FCA5A5" font-family="monospace" font-size="10.5">Public ${m.pub}%</text>

        <rect x="14" y="${y + 20}" width="235" height="9" rx="4" fill="#171C2D"/>
        <rect x="14" y="${y + 20}" width="${fheW}" height="9" rx="4" fill="#A855F7"/>
        <text x="258" y="${y + 28}" fill="#D8B4FE" font-family="monospace" font-size="10.5">CipherBid ${m.fhe}%</text>
      `;
    });

    return `
      <svg viewBox="0 0 460 218" width="100%" height="218" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Attack Surface Reduction Bars">
        <rect x="0" y="0" width="460" height="218" rx="10" fill="#090C14" stroke="rgba(148,163,184,0.14)"/>
        ${rows}
      </svg>
    `;
  }

  function renderCredit() {
    const res = FHE.evaluateConfidentialCredit({
      collateralAmount: state.credit.collateral,
      debtAmount: state.credit.debt,
      maxBorrowLtvBps: state.credit.maxLtvPct * 100,
      liquidationLtvBps: state.credit.liqLtvPct * 100,
      keyPair: state.keyPair
    });

    $('creditHealthBadge').textContent = res.isSolvent ? 'SOLVENT (ebool=1)' : 'LIQUIDATABLE (ebool=0)';
    $('creditHealthBadge').className = 'kpi-value ' + (res.isSolvent ? 'accent-green' : 'accent-red');
    $('creditLtvValue').textContent = `${res.effectiveLtvPct.toFixed(2)}%`;
    $('creditHealthFactor').textContent = res.healthFactor >= 99 ? '∞' : res.healthFactor.toFixed(3);
    $('creditHeadroom').textContent = `${fmtNum(res.headroom)} cUSDCMock`;

    $('creditProofStatus').textContent = res.homomorphicVerified ? 'HOMOMORPHIC PROOF PASS' : 'ERROR';
    $('creditProofStatus').className = 'status-chip ' + (res.homomorphicVerified ? 'chip-pass' : 'chip-risk');

    $('creditCtCollateral').textContent = res.ciphertexts.collateral;
    $('creditCtDebt').textContent = res.ciphertexts.debt;
    $('creditCtScaled').textContent = res.ciphertexts.maxScaled;
    $('creditCtDebtScaled').textContent = res.ciphertexts.debtScaled;
    $('creditHandleHealth').textContent = res.handles.healthBit;

    $('creditDisclosureBody').innerHTML = `
      <tr>
        <td><strong>Collateral Deposit</strong></td>
        <td><span class="status-chip chip-locked">ENCRYPTED (ACL LOCKED)</span></td>
        <td style="font-family:var(--font-mono);color:#FFD208;">${fmtNum(res.collateralAmount)} cUSDCMock</td>
      </tr>
      <tr>
        <td><strong>Borrowed Debt</strong></td>
        <td><span class="status-chip chip-locked">ENCRYPTED (ACL LOCKED)</span></td>
        <td style="font-family:var(--font-mono);color:#FFD208;">${fmtNum(res.debtAmount)} cUSDCMock</td>
      </tr>
      <tr>
        <td><strong>Exact Liquidation Trigger</strong></td>
        <td><span class="status-chip chip-locked">ENCRYPTED (ACL LOCKED)</span></td>
        <td style="font-family:var(--font-mono);color:#D8B4FE;">${res.liquidationLtvPct.toFixed(1)}% LTV (HF ${res.healthFactor.toFixed(3)})</td>
      </tr>
      <tr>
        <td><strong>1-Bit Solvency Predicate</strong></td>
        <td><span class="status-chip ${res.isSolvent ? 'chip-pass' : 'chip-risk'}">${res.isSolvent ? 'SOLVENT (1)' : 'LIQUIDATABLE (0)'}</span></td>
        <td style="font-family:var(--font-mono);color:${res.canBorrowMore ? '#86EFAC' : '#FCA5A5'};">${res.canBorrowMore ? 'Within Max Borrow Limit' : 'Borrow Capped (FHE.select -> 0)'}</td>
      </tr>
    `;

    $('creditMevHeadline').innerHTML =
      `CipherBid cuts liquidation-hunting MEV exposure from <strong class="accent-red">${res.mev.publicExposure}/100</strong> down to <strong class="accent-green">${res.mev.fheExposure}/100</strong> (<strong>-${res.mev.reductionPct}%</strong>) by sealing collateral &amp; debt balances inside ERC-7984 + fhEVM.`;
    $('creditGaugeSvg').innerHTML = renderCreditGaugeSvg(res.mev.publicExposure, res.mev.fheExposure);
    $('creditMevBarsSvg').innerHTML = renderCreditBarsSvg(res);
  }

  function setCreditPreset(collateral, debt, activeBtnId) {
    state.credit.collateral = collateral;
    state.credit.debt = debt;
    $('collateralInput').value = String(collateral);
    $('collateralRange').value = String(collateral);
    $('debtInput').value = String(debt);
    $('debtRange').value = String(debt);
    ['creditPresetHealthyBtn', 'creditPresetTightBtn', 'creditPresetBreachBtn'].forEach((id) => {
      $(id).classList.toggle('active', id === activeBtnId);
    });
    renderCredit();
  }

  // =========================================================================
  // TAB 3: HOMOMORPHIC MATH LAB & FHE.sol EXPLORER
  // =========================================================================
  function renderMathLab(forceRerandOnly) {
    const kp = state.math.keyPair;
    const a = BigInt(Math.max(0, Math.round(Number(state.math.a || 0))));
    const b = BigInt(Math.max(0, Math.round(Number(state.math.b || 0))));
    const k = BigInt(Math.max(1, Math.round(Number(state.math.k || 1))));

    const t0 = performance.now();
    const ea = FHE.encrypt(kp.publicKey, a);
    const eb = FHE.encrypt(kp.publicKey, b);
    const eSum = FHE.homomorphicAdd(kp.publicKey, ea, eb);
    const eMul = FHE.homomorphicScale(kp.publicKey, ea, k);
    const eaRerand = FHE.rerandomize(kp.publicKey, ea);

    const canSub = a >= b;
    const eSub = canSub ? FHE.homomorphicSub(kp.publicKey, ea, eb) : FHE.homomorphicSub(kp.publicKey, eb, ea);
    const decAdd = FHE.decrypt(kp, eSum);
    const decMul = FHE.decrypt(kp, eMul);
    const decSub = FHE.decrypt(kp, eSub);
    const decRerand = FHE.decrypt(kp, eaRerand);
    const elapsedMs = Number((performance.now() - t0).toFixed(2));

    const addOk = decAdd === a + b;
    const mulOk = decMul === a * k;
    const subExpected = canSub ? a - b : b - a;
    const subOk = decSub === subExpected;
    const rerandOk = ea !== eaRerand && decRerand === a;

    $('mathKeySummary').textContent = `${kp.modulusBits}-bit Paillier · Keygen ${kp.keygenMs} ms · Ops ${elapsedMs} ms`;
    $('mathModulusPreview').textContent = FHE.shortHex(FHE.ciphertextToHex(kp.publicKey.n), 22, 16);

    function renderLaw(title, formula, detail, pass) {
      return `
        <div class="law-head">
          <span class="law-title">${title}</span>
          <span class="status-chip ${pass ? 'chip-pass' : 'chip-risk'}">${pass ? 'PASS' : 'FAIL'}</span>
        </div>
        <div class="law-formula">${formula}</div>
        <div class="law-result">${detail}</div>
      `;
    }

    $('mathLawAdd').className = 'law-card ' + (addOk ? 'pass' : '');
    $('mathLawAdd').innerHTML = renderLaw(
      '1. Additive Homomorphism',
      'Dec(E(a) · E(b) mod n²) === a + b',
      `Decrypted: <strong>${fmtNum(decAdd)}</strong> (expected ${fmtNum(a + b)})`,
      addOk
    );

    $('mathLawMul').className = 'law-card ' + (mulOk ? 'pass' : '');
    $('mathLawMul').innerHTML = renderLaw(
      '2. Homomorphic Scalar Multiply',
      'Dec(E(a)^k mod n²) === k · a',
      `Decrypted: <strong>${fmtNum(decMul)}</strong> (expected ${fmtNum(a * k)})`,
      mulOk
    );

    $('mathLawSub').className = 'law-card ' + (subOk ? 'pass' : '');
    $('mathLawSub').innerHTML = renderLaw(
      '3. Modular Inverse Subtraction',
      canSub ? 'Dec(E(a) · E(b)⁻¹ mod n²) === a − b' : 'Dec(E(b) · E(a)⁻¹ mod n²) === b − a',
      `Decrypted: <strong>${fmtNum(decSub)}</strong> (expected ${fmtNum(subExpected)})`,
      subOk
    );

    $('mathLawRerand').className = 'law-card ' + (rerandOk ? 'pass' : '');
    $('mathLawRerand').innerHTML = renderLaw(
      forceRerandOnly ? '4. Fresh IND-CPA Rerandomization ✓' : '4. IND-CPA Rerandomization',
      'E\'(a) = E(a) · rⁿ mod n² ≠ E(a)',
      `Distinct CT: <strong>${ea !== eaRerand}</strong> | Dec(E'(a)) = <strong>${fmtNum(decRerand)}</strong>`,
      rerandOk
    );

    const rows = [
      ['E(a)', FHE.shortHex(FHE.ciphertextToHex(ea), 18, 12), fmtNum(a)],
      ['E(b)', FHE.shortHex(FHE.ciphertextToHex(eb), 18, 12), fmtNum(b)],
      ['E(a) · E(b) mod n²', FHE.shortHex(FHE.ciphertextToHex(eSum), 18, 12), fmtNum(decAdd)],
      ['E(a)^k mod n²', FHE.shortHex(FHE.ciphertextToHex(eMul), 18, 12), fmtNum(decMul)],
      ["Rerand E'(a)", FHE.shortHex(FHE.ciphertextToHex(eaRerand), 18, 12), fmtNum(decRerand)]
    ];

    $('mathCtTableBody').innerHTML = rows
      .map(
        (r) => `
          <tr>
            <td><strong>${escapeHtml(r[0])}</strong></td>
            <td><code>${escapeHtml(r[1])}</code></td>
            <td style="font-family:var(--font-mono);color:#FFD208;font-weight:700;">${escapeHtml(r[2])}</td>
          </tr>
        `
      )
      .join('');
  }

  function renderSolidityViewer(filename) {
    state.activeSolFile = filename;
    $('solCodeViewer').textContent = FHE.SOLIDITY_SNIPPETS[filename] || '';
    $('solTabAuction').classList.toggle('active', filename === 'CipherBidAuction.sol');
    $('solTabCredit').classList.toggle('active', filename === 'ConfidentialCreditVault.sol');
    $('solTabInterface').classList.toggle('active', filename === 'IFHEMinimal.sol');
  }

  // =========================================================================
  // TAB 4: LIVE BSC TESTNET ZAMA PROTOCOL INSPECTOR
  // =========================================================================
  function renderRpcReport(report) {
    state.rpcReport = report;
    const isLive = report.live === true;

    // Update top header provenance pill
    const pill = $('headerRpcPill');
    if (pill) {
      pill.className = 'pill ' + (isLive ? 'pill-onchain' : 'pill-fallback');
      pill.innerHTML = isLive
        ? `<span class="dot dot-green"></span><span>ON-CHAIN VERIFIED RPC · BSC #${fmtNum(report.blockNumber)}</span>`
        : `<span class="dot dot-amber"></span><span>SNAPSHOT FALLBACK · BSC #${fmtNum(report.blockNumber)}</span>`;
    }

    const banner = $('rpcProvenanceBanner');
    banner.className = 'rpc-provenance-banner ' + (isLive ? 'live' : 'fallback');
    $('rpcProvenanceDetail').textContent = isLive
      ? `LIVE ON-CHAIN VERIFIED RPC · ${report.rpcUrl} · Chain ${report.chainId} · Block #${fmtNum(report.blockNumber)} · Latency ${report.latencyMs} ms`
      : `${report.provenance} (${report.fallbackReason || 'Offline mode — click Query Live BSC Testnet RPC to retry'})`;

    $('rpcChainId').textContent = `${report.chainId} (BSC Testnet)`;
    $('rpcBlockNumber').textContent = `#${fmtNum(report.blockNumber)}`;
    $('rpcGasPrice').textContent = `${report.gasPriceGwei} Gwei`;
    $('rpcLatency').textContent = isLive ? `${report.latencyMs} ms` : 'Snapshot';
    $('rpcBlockHash').textContent = FHE.shortHex(report.blockHash || '—', 14, 10);
    $('rpcTimestamp').textContent = report.blockTimestampIso || '—';

    const cc = report.crossChecks || {};
    $('rpcCrossChecks').innerHTML = [
      ['All 3 Zama Contracts Have Live Bytecode', cc.allThreeContractsHaveBytecode],
      ['cUSDCMock Supports ERC-7984 (0x4958f2a4)', cc.cUsdcSupportsERC7984],
      ['cUSDCMock.underlying() === USDCMock', cc.cUsdcUnderlyingMatchesUsdcMock],
      ['cUSDCMock & TokenRegistry Share Zama Owner', cc.sharedZamaAdminOwner]
    ]
      .map(
        ([label, ok]) =>
          `<div class="check-pill">${ok ? '✓ PASS' : '✕ FAIL'} · ${escapeHtml(label)}</div>`
      )
      .join('');

    const cards = Object.values(report.contracts).map((c) => {
      const kvs = [
        ['Bytecode Size', `${fmtNum(c.bytecodeBytes)} bytes`],
        ['Deployment Pattern', c.isEip1967Proxy ? 'EIP-1967 Upgradeable Proxy' : 'Direct Deployment']
      ];
      if (c.implementationAddress) {
        kvs.push(['EIP-1967 Impl', `${FHE.shortHex(c.implementationAddress, 12, 8)} (${fmtNum(c.implementationBytecodeBytes)} B)`]);
      }
      if (c.name) kvs.push(['name() / symbol()', `${c.name} (${c.symbol})`]);
      if (c.decimals !== undefined && c.decimals !== null) kvs.push(['decimals()', String(c.decimals)]);
      if (c.supportsERC7984 !== undefined) {
        kvs.push(['ERC-7984 (0x4958f2a4)', c.supportsERC7984 ? 'TRUE (Verified)' : 'FALSE']);
      }
      if (c.underlying) kvs.push(['underlying()', FHE.shortHex(c.underlying, 12, 8) + ' (1:1)']);
      if (c.totalSupplyFormatted) kvs.push(['totalSupply()', `${c.totalSupplyFormatted} ${c.symbol}`]);
      if (c.owner) kvs.push(['owner()', FHE.shortHex(c.owner, 12, 8)]);

      return `
        <div class="contract-card">
          <div class="contract-card-top">
            <div>
              <div class="contract-name">${escapeHtml(c.key)}</div>
              <div class="contract-role">${escapeHtml(c.role || c.label)}</div>
            </div>
            <span class="status-chip chip-pass">${c.hasCode ? 'DEPLOYED' : 'EMPTY'}</span>
          </div>
          <div class="contract-addr">${escapeHtml(c.address)}</div>
          <div>
            ${kvs
              .map(([k, v]) => `<div class="contract-kv"><span>${escapeHtml(k)}</span><strong>${escapeHtml(v)}</strong></div>`)
              .join('')}
          </div>
        </div>
      `;
    });

    $('rpcContractsGrid').innerHTML = cards.join('');
    $('rpcRawJson').textContent = JSON.stringify(report, null, 2);
  }

  async function runLiveRpcProbe() {
    const btn = $('probeRpcBtn');
    const url = $('rpcEndpointSelect').value;
    btn.disabled = true;
    btn.textContent = 'Probing BSC Testnet...';
    try {
      const report = await ZAMA.probeLive(url);
      renderRpcReport(report);
    } finally {
      btn.disabled = false;
      btn.textContent = 'Query Live BSC Testnet RPC';
    }
  }

  function exportRpcJson() {
    if (!state.rpcReport) return;
    const blob = new Blob([JSON.stringify(state.rpcReport, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cipherbid-bsc-zama-rpc-block-${state.rpcReport.blockNumber}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  // =========================================================================
  // EVENT BINDINGS & INITIALIZATION
  // =========================================================================
  function bindEvents() {
    ['auction', 'credit', 'math', 'rpc'].forEach((t) => {
      $('tabBtn-' + t).addEventListener('click', () => switchTab(t));
    });

    // Tab 1 bindings
    $('presetRwaBtn').addEventListener('click', () => applyAuctionPreset('rwa'));
    $('presetVickreyBtn').addEventListener('click', () => applyAuctionPreset('vickrey'));
    $('presetMevBtn').addEventListener('click', () => applyAuctionPreset('mev'));

    $('auctionTitleInput').addEventListener('input', (e) => {
      state.auction.title = e.target.value;
    });
    $('auctionModeSelect').addEventListener('change', (e) => {
      state.auction.mode = e.target.value;
      renderAuction();
    });
    $('auctionReserveInput').addEventListener('change', (e) => {
      state.auction.reservePrice = Math.max(0, Number(e.target.value || 0));
      renderAuction();
    });
    $('rekeyAuctionBtn').addEventListener('click', () => {
      state.keyPair = FHE.generateKeyPair(state.keyPair.modulusBits);
      state.math.keyPair = state.keyPair;
      updateHeaderKeyPill();
      renderAuction();
      renderCredit();
      renderMathLab(false);
    });
    $('runAuctionBtn').addEventListener('click', () => renderAuction());

    $('addBidBtn').addEventListener('click', () => {
      const bidder = ($('newBidderInput').value || '').trim() || `Institutional Desk #${state.auction.bids.length + 1}`;
      const amt = Number($('newBidAmountInput').value || 0);
      if (!Number.isFinite(amt) || amt <= 0) return;
      state.auction.bids.push({ bidder, amount: Math.round(amt), roleTag: 'Custom Bid' });
      $('newBidderInput').value = '';
      $('newBidAmountInput').value = '';
      renderAuction();
    });

    $('resetBidsBtn').addEventListener('click', () => applyAuctionPreset(state.activePreset));

    $('auctionLedgerBody').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-remove-bid]');
      if (!btn) return;
      const idx = Number(btn.getAttribute('data-remove-bid'));
      if (state.auction.bids.length > 1) {
        state.auction.bids.splice(idx, 1);
        renderAuction();
      }
    });

    // Tab 2 bindings
    $('creditPresetHealthyBtn').addEventListener('click', () => setCreditPreset(500000, 290000, 'creditPresetHealthyBtn'));
    $('creditPresetTightBtn').addEventListener('click', () => setCreditPreset(400000, 296000, 'creditPresetTightBtn'));
    $('creditPresetBreachBtn').addEventListener('click', () => setCreditPreset(200000, 170000, 'creditPresetBreachBtn'));

    $('collateralRange').addEventListener('input', (e) => {
      state.credit.collateral = Number(e.target.value);
      $('collateralInput').value = e.target.value;
      renderCredit();
    });
    $('collateralInput').addEventListener('change', (e) => {
      const val = Math.max(1000, Number(e.target.value || 1000));
      state.credit.collateral = val;
      $('collateralRange').value = String(Math.min(1500000, val));
      renderCredit();
    });
    $('debtRange').addEventListener('input', (e) => {
      state.credit.debt = Number(e.target.value);
      $('debtInput').value = e.target.value;
      renderCredit();
    });
    $('debtInput').addEventListener('change', (e) => {
      const val = Math.max(0, Number(e.target.value || 0));
      state.credit.debt = val;
      $('debtRange').value = String(Math.min(1200000, val));
      renderCredit();
    });
    $('maxLtvRange').addEventListener('input', (e) => {
      const val = Number(e.target.value);
      state.credit.maxLtvPct = val;
      if (state.credit.liqLtvPct <= val) {
        state.credit.liqLtvPct = Math.min(95, val + 5);
        $('liqLtvRange').value = String(state.credit.liqLtvPct);
        $('liqLtvLabel').textContent = state.credit.liqLtvPct.toFixed(1) + '%';
      }
      $('maxLtvLabel').textContent = val.toFixed(1) + '%';
      renderCredit();
    });
    $('liqLtvRange').addEventListener('input', (e) => {
      const val = Math.max(state.credit.maxLtvPct + 2, Number(e.target.value));
      state.credit.liqLtvPct = val;
      $('liqLtvRange').value = String(val);
      $('liqLtvLabel').textContent = val.toFixed(1) + '%';
      renderCredit();
    });

    // Tab 3 bindings
    $('mathInputA').addEventListener('change', (e) => { state.math.a = Number(e.target.value || 0); });
    $('mathInputB').addEventListener('change', (e) => { state.math.b = Number(e.target.value || 0); });
    $('mathInputK').addEventListener('change', (e) => { state.math.k = Math.max(1, Number(e.target.value || 1)); });
    $('mathBitSelect').addEventListener('change', (e) => {
      state.math.bits = Number(e.target.value);
      state.math.keyPair = FHE.generateKeyPair(state.math.bits);
      state.keyPair = state.math.keyPair;
      updateHeaderKeyPill();
      renderMathLab(false);
    });
    $('mathKeygenBtn').addEventListener('click', () => {
      state.math.bits = Number($('mathBitSelect').value);
      state.math.keyPair = FHE.generateKeyPair(state.math.bits);
      state.keyPair = state.math.keyPair;
      updateHeaderKeyPill();
      renderMathLab(false);
    });
    $('mathVerifyBtn').addEventListener('click', () => {
      state.math.a = Number($('mathInputA').value || 0);
      state.math.b = Number($('mathInputB').value || 0);
      state.math.k = Math.max(1, Number($('mathInputK').value || 1));
      renderMathLab(false);
    });
    $('mathRerandBtn').addEventListener('click', () => renderMathLab(true));

    $('solTabAuction').addEventListener('click', () => renderSolidityViewer('CipherBidAuction.sol'));
    $('solTabCredit').addEventListener('click', () => renderSolidityViewer('ConfidentialCreditVault.sol'));
    $('solTabInterface').addEventListener('click', () => renderSolidityViewer('IFHEMinimal.sol'));
    $('copySolCodeBtn').addEventListener('click', async () => {
      const txt = FHE.SOLIDITY_SNIPPETS[state.activeSolFile] || '';
      try {
        await navigator.clipboard.writeText(txt);
        $('copySolCodeBtn').textContent = 'Copied!';
        setTimeout(() => { $('copySolCodeBtn').textContent = 'Copy'; }, 1200);
      } catch (_e) {
        $('copySolCodeBtn').textContent = 'Select & Ctrl+C';
      }
    });

    // Tab 4 bindings
    $('probeRpcBtn').addEventListener('click', runLiveRpcProbe);
    $('exportRpcJsonBtn').addEventListener('click', exportRpcJson);
  }

  function init() {
    bindEvents();
    updateHeaderKeyPill();
    renderAuction();
    renderCredit();
    renderMathLab(false);
    renderSolidityViewer('CipherBidAuction.sol');
    // Immediately render genuine verified snapshot, then auto-upgrade to live BSC Testnet RPC!
    renderRpcReport(ZAMA.VERIFIED_SNAPSHOT);
    runLiveRpcProbe();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
