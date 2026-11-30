# Standard: Payment Processing & Billing Architecture

## 1. Provider Adapter Architecture (`PaymentProvider`)
Application business logic (subscriptions, orders, access grants) MUST NOT couple directly to a specific payment gateway SDK or webhook payload. Isolate all billing calls behind an abstract `PaymentProvider` adapter interface (`create_checkout`, `verify_webhook`, `get_status`, `refund`).

| Use Case / Region | Recommended Gateway | Key Compliance & Tax Considerations |
| :--- | :--- | :--- |
| **Global SaaS / Digital Subscriptions** | **Merchant of Record**: `Paddle`, `Lemon Squeezy`, `FastSpring` | MoR acts as the legal seller of record — automatically collects/remits global VAT & US Sales Tax, handles invoicing, and manages chargeback disputes. |
| **Global Cards / Marketplace (Direct PSP)** | **Stripe** | Merchant is legally responsible for calculating, registering, and remitting VAT/Sales Tax across jurisdictions. Enforce EU PSD2 3D Secure (SCA) & Dunning flows. |
| **Telegram Bots — Digital Goods & AI Access** | **Telegram Stars (`XTR`)** | Mandatory for digital subscriptions, AI tokens, and in-app content inside Telegram (required by App Store / Google Play / Telegram policies). |
| **Telegram Bots — Physical Goods & Offline Services** | External Fiat PSP (`Stripe`, `YooKassa`, etc.) | Permitted strictly for physical deliveries or real-world offline services (e.g., clinic booking, car repair, physical retail). |
| **Russia (54-FZ Fiscalization)** | **YooKassa**, **CloudPayments** | Mandatory fiscal receipt (`receipt` payload with line items, quantities, VAT rate, and customer email/phone) transmitted to OFD / cloud cash register. |

---

## 2. PCI-DSS Scope = SAQ A (Zero Card Handling)
- **Zero Card Data Touch**: Application servers, logs, and databases MUST NEVER accept, store, log, or transmit raw card numbers (PAN), CVV/CVC codes, or card expiration dates.
- **Delegated Capture Only**: Always collect card details through provider-hosted pages (**Hosted Checkout**), isolated provider iframes (**Stripe Elements**), or native **Telegram Invoices**.

---

## 3. Monetary Arithmetic (Integer Minor Units Only)
- **No Floating-Point Math**: NEVER use `float` for prices, balances, taxes, or refunds.
- **Integer Minor Units + ISO 4217**: Store and compute every monetary amount as an integer in minor units (`amount_minor: int` — cents, kopecks, fils, or whole Telegram Stars) paired with an uppercase ISO 4217 currency code (`USD`, `EUR`, `AED`, `RUB`, `XTR`).

---

## 4. Webhook-First Fulfillment, Signature Verification & Idempotency
- **Webhook as Single Source of Truth**: Grant entitlements or mark orders paid **ONLY** upon receiving a verified server-to-server webhook (or Telegram `pre_checkout_query` + `successful_payment`). NEVER fulfill purchases solely on a client `success_url` redirect; the success page should poll internal order status.
- **Cryptographic Signature Verification**:
  - Verify HMAC / cryptographic headers (`Stripe-Signature`, Paddle/Lemon Squeezy signatures) with timestamp replay protection on every incoming webhook before parsing business data.
  - For gateways without HMAC headers (e.g., YooKassa), validate source IP allowlists **and** re-fetch authoritative payment status directly from the provider API over TLS.
- **Outgoing Idempotency**: Send a deterministic `idempotency_key` (e.g., `order:{order_id}:attempt:{n}`) on every `create_checkout` and `refund` API call.
- **Incoming Deduplication & Row Locking**: Record every processed webhook inside an immutable `payment_events` table with `UNIQUE(provider, provider_event_id)` wrapped in a database transaction (`SELECT ... FOR UPDATE`) to eliminate race conditions and duplicate grants.
- **Background Reconciliation**: Schedule a periodic reconciliation job (e.g., every 15–30 minutes) to query provider status for stale `PENDING` orders whose webhooks may have been delayed or missed.

---

## 5. State Machine, Financial Ledger & Entitlements
- **Strict State Machine**: Enforce valid transitions only:
  - `CREATED -> PENDING -> SUCCEEDED -> (REFUNDED | PARTIALLY_REFUNDED | DISPUTED)`
  - `CREATED | PENDING -> FAILED | EXPIRED`
- **Decouple Ledger from Entitlements**:
  - `payments` (append-only financial ledger: amounts, currency, provider IDs, tax metadata).
  - `entitlements` (user plan, token balance, expiration timestamp).
  - **Dunning & Grace Period**: On recurring `invoice.payment_failed` (e.g., EU 3DS/SCA challenge required), place subscription in `PAST_DUE` with a configurable grace period and notify the user to update payment method.
  - **Chargeback Revocation**: On `charge.dispute.created`, immediately freeze or revoke active entitlements to prevent ongoing service/API abuse.

---

## 6. GDPR Erasure vs. Tax Retention Reconciliation
- Under GDPR / UK GDPR / PDPL (`DELETE /api/privacy/delete`, see `standards/PRIVACY.md`), users may request erasure of personal data, while tax law prohibits deleting financial records (typically retained for 5–10 years).
- **Mandatory Pattern**: On user deletion, **NEVER delete rows from `payments` or `invoices`**. Anonymize/nullify personal identifiers (`user_id = NULL`, scrub `customer_email`, `customer_name`) while preserving `amount_minor`, `currency`, tax fields, provider transaction ID, and timestamps.

---

## 7. Zero-Trust Webhook Ingress
- Never expose unencrypted HTTP ports on production VPS hosts. Route payment webhooks through **Cloudflare Zero-Trust Tunnel** (Topology B in `templates/telegram-rag-bot/deploy/VPS_DEPLOYMENT_GUIDE.md`) or a TLS-hardened reverse proxy.
