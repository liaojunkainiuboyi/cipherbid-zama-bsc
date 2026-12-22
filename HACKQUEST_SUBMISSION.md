# CipherBid BSC — HackQuest Submission Packet (BNB Chain Privacy Hackathon · Zama Track)

> Copy-paste ready submission fields for **HackQuest — BNB Chain Privacy Hackathon (Zama Track)**.

---

## 1. Project Name

`CipherBid BSC`

## 2. One-Line Tagline

`Zama fhEVM & ERC-7984 sealed-bid institutional auctions and confidential collateral credit vaults on BNB Smart Chain — keeping losing bids and liquidation triggers permanently encrypted on-chain.`

## 3. Track Selection

- **Primary Track**: Zama Track — Confidential Onchain Finance (fhEVM + ERC-7984 on BNB Smart Chain)

---

## 4. Full Project Description (Copy-Paste to HackQuest)

### The Problem
Institutional DeFi on transparent EVM chains leaks alpha at every step:
- **Sealed-Bid Auctions (RWA tranches, treasury lots, validator slots, NFT reserves)**: Plaintext mempool bids invite +1 tick MEV front-running and sniping, and permanently expose every losing bidder's maximum valuation to competitors.
- **Collateralized Credit Vaults**: Public storage reveals exact collateral balances, borrowed debt, and liquidation prices—turning institutional borrowers into targets for predatory MEV liquidation hunting and oracle sandwiches.

### The Solution: CipherBid BSC
**CipherBid BSC** is a Zama fhEVM + ERC-7984 confidential on-chain finance suite tailored for BNB Smart Chain Testnet (Chain 97) settling in Zama's deployed ERC-7984 **`cUSDCMock`** (`0xbD875FBC6048461f703691793049Da082CeF9e78`):

1. **`CipherBidAuction.sol` (First-Price & Second-Price Vickrey Sealed-Bid Auctions)**
   - Bidders submit `externalEuint64` ciphertexts with ZKPoK proofs (`FHE.fromExternal`) and escrow confidential ERC-7984 `cUSDCMock`.
   - Running leader (`eaddress`), highest bid (`euint64`), second-highest Vickrey bid (`euint64`), and aggregate bid pool (`FHE.add`) update via **100% branchless `FHE.gt` + `FHE.select`**.
   - At close, **ONLY** the winning handle, clearing price, and reserve-met boolean are marked `FHE.makePubliclyDecryptable` and verified via `FHE.checkSignatures`. **Every losing bid stays permanently encrypted under per-bidder ACL keys**, and losers claim confidential refunds via `claimConfidentialRefund()` without ever disclosing their bid size.

2. **`ConfidentialCreditVault.sol` (Encrypted Collateral & Liquidation Shield)**
   - Collateral and debt remain encrypted as `euint64` handles inside ERC-7984 custody.
   - Solvency (`collateral * ltvBps >= debt * 10_000`) is evaluated homomorphically with `FHE.mul` and `FHE.ge`.
   - Borrow requests use oblivious `FHE.select(withinCreditLimit, requested, 0)` so over-limit requests never leak exact credit ceilings via revert side-channels, cutting MEV liquidation-hunting exposure from **95/100 down to 7/100**.

3. **Zero-Dependency Cryptographic Engine + Standalone Dark-Mode Web Studio**
   - **Genuine Paillier Additively Homomorphic Cryptography** (pure `BigInt` + `node:crypto` / Web Crypto API) verifies `Dec(E(a) · E(b) mod n²) === a + b`, `Dec(E(a)^k mod n²) === k · a`, modular-inverse subtraction, homomorphic auction pool sums (`Dec(∏ E(bᵢ)) === ∑ bᵢ`), and IND-CPA ciphertext rerandomization right in the browser or CLI.
   - **Direct Live BSC Testnet (Chain 97) Zama Protocol Inspector** verifies Zama's deployed `cUSDCMock` (EIP-1967 proxy 212B → impl `0xc220...6795` 22,346B, `supportsInterface(0x4958f2a4) == true`, `underlying() == USDCMock`), `USDCMock` (4,482B), and `TokenRegistry` (EIP-1967 proxy 176B → impl `0x611a...204c` 6,560B) over live JSON-RPC.
   - **Strict Provenance Transparency**: Every screen clearly separates `ON-CHAIN VERIFIED RPC · BSC TESTNET 97` from `IN-BROWSER HOMOMORPHIC SIMULATION` — zero fake transaction claims, zero external npm dependencies, and zero external CDNs.

### Verification & Testing
- **`npm test` (`node tests/test-cipherbid.mjs`)**: **36 / 36 assertions passing** across Paillier algebra, First-Price & Vickrey sealed-bid settlement, MEV leakage simulation, confidential credit LTV health, Solidity `^0.8.24` contract checks, sandboxed browser VM parity, 0 missing DOM IDs, 0 external CDNs, XML-valid SVG architecture, and live BSC Testnet Chain 97 RPC checks (verified live at Block `#149,931,741`).

---

## 5. Interactive 4-Tab Demo Walkthrough (For Video / Judges)

1. **Tab 01 — Sealed-Bid FHE Auction Studio**: Switch between *RWA Treasury Bond Auction*, *NFT Reserve Vickrey Auction*, and *MEV Sniping Defense*; add a custom encrypted bid; observe real browser Paillier ciphertexts, verified `Dec(∏ E(bᵢ)) === ∑ bᵢ` pool proof, losing bids permanently `ENCRYPTED (ACL LOCKED)`, and MEV leakage dropping from `93/100` to `6/100`.
2. **Tab 02 — Confidential Credit & Liquidation Shield**: Slide encrypted collateral & debt in `cUSDCMock`; verify homomorphic LTV scaling (`E(Collateral)^MaxLTV` vs `E(Debt)^10000`) and inspect the custom inline SVG Liquidation Exposure Gauge (`95/100` Public DeFi vs `7/100` CipherBid FHE).
3. **Tab 03 — Homomorphic Math Lab (`FHE.sol`)**: Generate fresh 256/384/512-bit Paillier keys in-browser, test all 4 homomorphic & IND-CPA rerandomization laws live, and inspect `CipherBidAuction.sol`, `ConfidentialCreditVault.sol`, and `IFHEMinimal.sol`.
4. **Tab 04 — Live BSC Testnet Zama Inspector**: Click **Query Live BSC Testnet RPC** to inspect live block height, EIP-1967 implementations, and ERC-7984 `0x4958f2a4` support on `cUSDCMock`, `USDCMock`, and `TokenRegistry`, then export the verified JSON report.

---

## 6. Free-Tier X (Twitter) Launch Post (249 characters — under 260-char limit)

```text
Built CipherBid BSC for the #BNBChain Privacy Hackathon (@zama_fhe Track): FHE sealed-bid Vickrey auctions & encrypted credit vaults settling in BSC Testnet ERC-7984 cUSDCMock. Losing bids stay sealed forever. 36/36 tests + live RPC verified! #fhEVM
```
