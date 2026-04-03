# TrustChain

> **This is a proof-of-concept project built for learning purposes.** It was created to explore how a PKI works in practice — certificate issuance, revocation, CRL generation, and signature validation. It is **not intended for production use**: credentials are hardcoded, there is no authentication between services, and no security hardening has been applied.

A PKI (Public Key Infrastructure) built as a set of microservices. It issues X.509 certificates, handles revocation, generates CRLs, and validates digital signatures — all over HTTP.

## How it works

The system has five services:

| Service | Port | Role |
|---|---|---|
| **Repository** | 8082 | Stores certificates and CRLs in PostgreSQL |
| **Intermediary CA** | 8081 | Issues user certificates and publishes CRLs every 60 s |
| **Root CA** | — | One-shot bootstrap process — signs the Intermediary CA and exits |
| **RA** (Registration Authority) | 8084 | The user-facing door: accepts CSRs and handles revocations |
| **Validation** | 8085 | Verifies CMS/PKCS#7 signed files |

### Bootstrap sequence

When `start.sh` runs, the services come up in order:

```
Repository ──► Intermediary CA ──► Root CA (bootstrap) ──► RA ──► Validation
                    ▲                     │
                    └─── receives signed cert ◄──┘
```

1. Root CA generates its own key pair and self-signed certificate.
2. Root CA signs the Intermediary CA's CSR and delivers the certificate.
3. Intermediary CA starts accepting user CSRs.
4. RA is ready to forward CSRs to the Intermediary CA and to handle revocation requests.

### Certificate issuance

```
User                  RA                Intermediary CA       Repository
 │── POST /ra/sign ──► │── forward CSR ──► │                     │
 │                     │                   │── signed cert ──────► │
 │◄── certificate.pem ─┤◄──────────────────┘                     │
```

### User-initiated revocation

Revocation requires proof of ownership: the user signs a server-issued challenge with their private key.

```
User                        RA
 │── POST /ra/revoke/challenge ──► │  returns a random nonce
 │── sign nonce with private key   │
 │── POST /ra/revoke/confirm ─────► │  verifies signature, marks cert as REVOKED
```

### CRL generation

The Intermediary CA queries the Repository for all revoked certificates every 60 seconds, generates a signed CRL, and publishes it back. The Validation service uses the latest CRL to check signatures.

---

## Project structure

```
trustchain/
├── scripts/
│   ├── start.sh                  # build + start all services
│   ├── stop.sh                   # gracefully stop all services
│   ├── clean.sh                  # stop + wipe DB, keys and logs
│   ├── populate-repository.sh    # issue certs for 5 test users (Bob and Charlie are revoked)
│   ├── test-populated-users.sh   # sign + validate with all test users
│   ├── sign.sh                   # sign any file with a given key/cert
│   ├── revoke.sh                 # revoke a certificate by owner
│   └── verify.sh                 # verify one or more .p7s files
├── trustchain-core/              # shared crypto code (keys, certs, CRL, signatures)
├── trustchain-root-ca/           # one-shot PKI bootstrap
├── trustchain-intermediary-ca/   # CA service + CRL cron job
├── trustchain-repository/        # REST API over PostgreSQL
├── trustchain-ra/                # user-facing API (sign CSR, revoke)
├── trustchain-validation/        # signature verification API
├── docker-compose.yml            # PostgreSQL container
└── pom.xml
```

---

## Requirements

| Tool | Version |
|---|---|
| Java | 21 |
| Maven | 3.9+ (or use `./mvnw`) |
| Docker | 24+ |
| OpenSSL | 3.x |
| curl | any recent version |

Key libraries: Spring Boot 3.2.4 · Bouncy Castle 1.79 · Spring Data JPA · Apache HttpClient 5.

---

## Getting started

```bash
# Start everything (builds, starts DB, boots all services)
./scripts/start.sh

# Populate the repository with test users
./scripts/populate-repository.sh

# Run the full sign + validate test
./scripts/test-populated-users.sh

# Stop all services
./scripts/stop.sh

# Full reset (removes DB data, keys, logs)
./scripts/clean.sh
```

---

## Scripts

### `sign.sh` — sign a file

```bash
./scripts/sign.sh <document> <certificate.pem> <private.key> [output.p7s]
```

```bash
./scripts/sign.sh contract.pdf \
  keys/test-users/Alice/certificate.pem \
  keys/test-users/Alice/private.key \
  contract.p7s
```

### `verify.sh` — verify a signed file

```bash
./scripts/verify.sh <file.p7s> [file2.p7s ...]
```

```bash
./scripts/verify.sh contract.p7s
./scripts/verify.sh signatures/*.p7s
```

### `revoke.sh` — revoke a certificate

Accepts either a certificate file or the serial number directly.

```bash
./scripts/revoke.sh <certificate.pem | serial-hex> <private.key>
```

```bash
# Using the certificate file
./scripts/revoke.sh keys/test-users/Alice/certificate.pem \
  keys/test-users/Alice/private.key

# Using the serial directly
./scripts/revoke.sh cd054f1c6bc1adfa6bbba67da22b7be7 \
  keys/test-users/Alice/private.key
```

---

## API reference

### RA — `localhost:8084`

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/v1/ra/sign` | Submit a CSR (PEM), get a certificate back |
| `POST` | `/api/v1/ra/revoke/challenge` | Request a revocation challenge `{"serialNumber":"..."}` |
| `POST` | `/api/v1/ra/revoke/confirm` | Confirm revocation with signed challenge |

### Validation — `localhost:8085`

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/v1/validation/verify` | Upload a `.p7s` file (`multipart/form-data`, field `file`) |

### Repository — `localhost:8082`

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/repository/certificates/{serial}` | Get a certificate by serial |
| `PATCH` | `/api/v1/repository/certificates/{serial}/revoke` | Revoke `{"reason": 0}` |
| `GET` | `/api/v1/repository/certificates/revoked?issuerDn=...` | List revoked certificates |
| `GET` | `/api/v1/repository/crls/latest?issuerDn=...` | Get the latest CRL |

---

## Keys and certificates

After `start.sh` and `populate-repository.sh`, the following files are created locally (all ignored by git):

```
keys/
├── root/           # Root CA key pair and keystore
├── intermediary/   # Intermediary CA key pair and keystore
└── test-users/
    ├── Alice/      # private.key · certificate.pem · request.csr
    ├── Bob/        # (revoked)
    ├── Charlie/    # (revoked)
    ├── Diana/
    └── Eve/
```

---

## Credentials

All credentials are hardcoded for local development. Do not use these in any shared or public environment.

| What | Value | Where |
|---|---|---|
| Root CA keystore password | `yourpassword` | `trustchain-root-ca/src/main/resources/application.yml` |
| Intermediary CA keystore password | `intermediarypassword` | `trustchain-intermediary-ca/src/main/resources/application.yml` |
| PostgreSQL user | `admin` | `docker-compose.yml` |
| PostgreSQL password | `trustchain_password` | `docker-compose.yml` · `trustchain-repository/src/main/resources/application.yml` |

---

## License

MIT License — see [LICENSE](LICENSE) for details.
