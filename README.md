# CipherBid BSC

**Zama fhEVM & ERC-7984 Confidential Sealed-Bid Institutional Auctions & Encrypted Collateral Credit Vaults on BNB Smart Chain Testnet (Chain 97)**

> Built for the **BNB Chain Privacy Hackathon — Zama Track** · Zero external npm dependencies · Zero external CDNs · 100% reproducible CLI, test suite, Solidity `^0.8.24` contracts, and standalone Dark-Mode GitHub Pages Web Studio.

![CipherBid BSC Architecture](docs/architecture.svg)

---

## Why CipherBid BSC?

On transparent EVM chains, institutional sealed-bid auctions and collateralized credit vaults suffer from catastrophic MEV leakage:
1. **Mempool Bid Sniping & Front-Running**: Searchers read pending bids in plaintext and outbid by +1 tick, while every losing bidder's maximum willingness-to-pay is permanently etched on-chain.
2. **Liquidation Hunting**: Transparent DeFi exposes exact collateral sizes, debt balances, and liquidation trigger prices, enabling bots to target borrowers with oracle sandwich attacks.

**CipherBid BSC** combines **Zama fhEVM (`FHE.sol`)** branchless encrypted state transitions (`FHE.gt`, `FHE.ge`, `FHE.select`, `FHE.add`, `FHE.mul`, `FHE.allow`, `FHE.makePubliclyDecryptable`) with **ERC-7984 Confidential Fungible Tokens** (`cUSDCMock` on BSC Testnet) so that:
- Every bid enters as an encrypted `euint64` ciphertext with a ZKPoK input proof (`FHE.fromExternal`).
- Running leader, highest bid, second-highest Vickrey price, and aggregate bid pool update with **zero plaintext branching**.
- At close, **ONLY** the winning handle, clearing price, and reserve-met flag are opened via Zama KMS signatures (`FHE.makePubliclyDecryptable` + `FHE.checkSignatures`). **All losing bids remain encrypted forever under per-bidder ACL keys.**
- In `ConfidentialCreditVault.sol`, solvency (`collateral * ltvBps >= debt * 10_000`) is evaluated homomorphically via `FHE.mul` + `FHE.ge` + oblivious `FHE.select`, eliminating revert side-channels and cutting liquidation-hunting MEV exposure from ~95/100 down to 7/100.

---

## Live BSC Testnet (Chain 97) Verified Zama Protocol Contracts

Directly verified via JSON-RPC (`https://data-seed-prebsc-1-s1.bnbchain.org:8545`, observed live through Block `#149,931,741`):

| Contract | BSC Testnet Address | Pattern & Live Bytecode | Live Verified On-Chain Metadata |
|---|---|---|---|
| **`cUSDCMock`** | `0xbD875FBC6048461f703691793049Da082CeF9e78` | EIP-1967 Proxy (`212 B`) → Impl `0xc2200ccdb8900a7678f0223528536332c2496795` (`22,346 B`) | `name="Confidential USDC (Mock)"`, `symbol="cUSDCMock"`, `decimals=6`, `supportsInterface(0x4958f2a4)=true` (**ERC-7984**), `underlying=USDCMock`, `rate=1:1`, `paused=false` |
| **`USDCMock`** | `0xF468c93b4F9c5Fc72698d0674B7C5c61ceD124DC` | Direct Contract (`4,482 B`) | `name="USD Coin (Mock)"`, `symbol="USDCMock"`, `decimals=6`, live `totalSupply` (`135,501,859.798840`) |
| **`TokenRegistry`** | `0x84c5B9669b1BA109D31096c64AFEF1473Ac4Db43` | EIP-1967 Proxy (`176 B`) → Impl `0x611a232746b0fe918f11cb25864d26b18800204c` (`6,560 B`) | Shared Zama deployer/admin `owner=0xe3c1b892ffc56d7653c7f9c76bc2d91aee768d17` |

---

## Honest Provenance & Cryptographic Boundary

CipherBid BSC strictly distinguishes live on-chain verification from local homomorphic execution in both the CLI and Web Studio UI:

| Layer | Provenance Badge | What Actually Executes |
|---|---|---|
| **BSC Testnet Zama Protocol Inspector** (`engine/zama-bsc-rpc.mjs`, `app/js/zama-live.js`, Tab 4) | `ON-CHAIN VERIFIED RPC · BSC TESTNET 97` | Real live `eth_chainId`, `eth_blockNumber`, `eth_getCode`, `eth_getStorageAt` (EIP-1967), and `eth_call` reads against BSC Testnet Chain 97. |
| **Paillier Additively Homomorphic Engine** (`engine/paillier-fhe.mjs`, `app/js/fhe-browser.js`, Tabs 1–3) | `IN-BROWSER HOMOMORPHIC SIMULATION` | Genuine 256/512-bit Paillier cryptography (`Dec(E(a)·E(b) mod n²) = a+b`, `Dec(E(a)^k mod n²) = k·a`, `Dec(E(a)·E(b)⁻¹) = a−b`, IND-CPA rerandomization) paired with an fhEVM ACL simulation model for non-linear `FHE.gt` / `FHE.ge` / `FHE.select` gates. Never claims simulated auctions were broadcast as BSC transactions. |
| **Zama fhEVM Smart Contracts** (`contracts/*.sol`) | Solidity `^0.8.24` Reference Implementation | Full Zama `FHE.sol` + ERC-7984 contracts (`IFHEMinimal.sol`, `CipherBidAuction.sol`, `ConfidentialCreditVault.sol`) targeting BSC Testnet `cUSDCMock`. |

---

## Repository Layout

```text
bnb-zama-cipherbid/
├── package.json                        # ESM, zero external npm dependencies
├── cli.mjs                             # CLI: live-rpc, demo-auction, demo-credit, verify-homomorphic
├── contracts/
│   ├── IFHEMinimal.sol                 # Zama fhEVM types, FHE library interface & ERC-7984 interface
│   ├── CipherBidAuction.sol            # First-Price & Vickrey sealed-bid auction settling in cUSDCMock
│   └── ConfidentialCreditVault.sol     # Homomorphic LTV credit vault blocking MEV liquidation hunting
├── engine/
│   ├── paillier-fhe.mjs                # Pure Node.js BigInt Paillier FHE + Auction/Credit/MEV engines
│   └── zama-bsc-rpc.mjs                # Live BSC Testnet (Chain 97) Zama contract JSON-RPC verifier
├── app/                                # Standalone Zero-CDN GitHub Pages Web Studio
│   ├── index.html                      # 4-tab interactive Zama dark studio
│   ├── styles.css                      # Zama Yellow (#FFD208) + Cipher Violet (#A855F7) theme
│   └── js/
│       ├── fhe-browser.js              # Browser Web Crypto + BigInt Paillier FHE engine
│       ├── zama-live.js                # Browser live BSC Testnet JSON-RPC inspector
│       └── app.js                      # Interactive controller + inline SVG analytics
├── tests/
│   └── test-cipherbid.mjs              # 36 automated assertions (Crypto, Contracts, UI, Browser VM, Live RPC)
├── docs/
│   └── architecture.svg                # 1200x720 XML-validated system architecture diagram
├── HACKQUEST_SUBMISSION.md             # Copy-paste HackQuest submission + X launch post
└── LICENSE                             # MIT (2026 junkai liao)
```

---

## Quickstart & Verification

Requires **Node.js 20+** (zero `npm install` needed!).

```bash
# 1. Run all 36 automated tests (Paillier math, auctions, credit vault, contracts, browser VM, zero-CDN/DOM checks, live BSC Testnet RPC)
npm test

# 2. Verify live Zama ERC-7984 contracts on BSC Testnet (Chain 97)
npm run verify-rpc

# 3. Run Paillier homomorphic algebra verification (512-bit modulus)
npm run verify-homomorphic

# 4. Run sealed-bid First-Price & Vickrey auction demos + MEV leakage simulator
npm run demo-auction

# 5. Run confidential collateral & liquidation shield demo
npm run demo-credit
```

### Open the Flagship Web Studio

Simply open `app/index.html` directly in any modern browser (works offline over `file://` or hosted on GitHub Pages with zero build step and zero external CDNs).

---

## Verified Test Summary

`node tests/test-cipherbid.mjs` — **36 / 36 assertions passing**:
- **11 tests**: Number theory primitives, Miller-Rabin primality, 512-bit Paillier keygen, roundtrip encryption, additive homomorphism, plaintext constant addition, scalar multiplication, modular-inverse subtraction, batch pool sum, IND-CPA semantic security, and ciphertext rerandomization.
- **5 tests**: First-price sealed-bid settlement, Second-Price Vickrey clearing, reserve floor handling, reserve-unmet sealing, and MEV leakage reduction (>90%).
- **2 tests**: Confidential Credit Vault solvent 58% LTV and breach 85% LTV checks with homomorphic linear scaling verification.
- **3 tests**: Solidity `^0.8.24` contract checks (`IFHEMinimal.sol`, `CipherBidAuction.sol`, `ConfidentialCreditVault.sol`).
- **4 tests**: Standalone Web Studio zero-CDN check, 0 missing DOM IDs across 45+ elements, explicit provenance separation, and XML-valid `docs/architecture.svg`.
- **4 tests**: Sandboxed VM execution of browser bundles `app/js/fhe-browser.js` and `app/js/zama-live.js`.
- **7 tests**: Live BSC Testnet (Chain 97) JSON-RPC checks verifying live block height, `cUSDCMock` proxy & EIP-1967 implementation, ERC-7984 `0x4958f2a4`, `underlying() == USDCMock`, `USDCMock` supply, `TokenRegistry` proxy & shared Zama admin owner.

---

## License

MIT License — Copyright (c) 2026 junkai liao. See [LICENSE](LICENSE).
