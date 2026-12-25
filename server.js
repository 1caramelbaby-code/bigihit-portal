const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} = require("@simplewebauthn/server");

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, "ledger.json");

const RP_NAME = "Bigihit Secured Portal";
const RP_ID = process.env.RP_ID || "localhost";
const ORIGIN = process.env.ORIGIN || `http://${RP_ID}:${PORT}`;

app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));

const INITIAL_LEDGER = {
  consignment: {
    documentId: "AUTH-2026-MNF1222",
    manifestRef: "MNF-2026-1222-003",
    directiveRef: "DIR-2026-1223-AUTH",
    sessionId: "RUS-2026-9982",
    protocolId: "ID-2026-RUS",
    consignee: "SVETLANA MAMAEVA",
    consignor: "JEON (via Bigihit Secured)",
    sealRef: "SEAL-88419-NX",
    disputeWindowHours: 72,
    fees: { filing: 120, logistics: 1800, handling: 400 },
  },
  webauthn: {
    currentChallenge: null,
    credentials: [],
  },
  livenessChecks: [],
  receipts: [],
  claims: [],
};

function loadLedger() {
  if (!fs.existsSync(DATA_FILE)) {
    fs.writeFileSync(DATA_FILE, JSON.stringify(INITIAL_LEDGER, null, 2));
    return structuredClone(INITIAL_LEDGER);
  }
  const parsed = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
  parsed.webauthn = parsed.webauthn || { currentChallenge: null, credentials: [] };
  return parsed;
}

function saveLedger(ledger) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(ledger, null, 2));
}

function sha256(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

app.get("/api/health", (req, res) => {
  res.json({ ok: true, service: "bigihit-portal-backend", rpId: RP_ID, timestamp: new Date().toISOString() });
});

app.get("/api/consignment", (req, res) => {
  const ledger = loadLedger();
  res.json({
    consignment: ledger.consignment,
    registeredPasskeys: ledger.webauthn.credentials.length,
    counts: {
      livenessChecks: ledger.livenessChecks.length,
      receipts: ledger.receipts.length,
      claims: ledger.claims.length,
    },
    latestReceipt: ledger.receipts[ledger.receipts.length - 1] || null,
    claims: ledger.claims,
  });
});

app.post("/api/webauthn/register/options", async (req, res) => {
  const ledger = loadLedger();
  const options = await generateRegistrationOptions({
    rpName: RP_NAME,
    rpID: RP_ID,
    userName: ledger.consignment.consignee,
    attestationType: "none",
    authenticatorSelection: {
      residentKey: "preferred",
      userVerification: "required",
    },
  });
  ledger.webauthn.currentChallenge = options.challenge;
  saveLedger(ledger);
  res.json(options);
});

app.post("/api/webauthn/register/verify", async (req, res) => {
  const ledger = loadLedger();
  const expectedChallenge = ledger.webauthn.currentChallenge;
  if (!expectedChallenge) return res.status(400).json({ error: "No active registration challenge" });

  const verification = await verifyRegistrationResponse({
    response: req.body,
    expectedChallenge,
    expectedOrigin: ORIGIN,
    expectedRPID: RP_ID,
    requireUserVerification: true,
  });

  if (!verification.verified || !verification.registrationInfo) {
    return res.status(401).json({ error: "Passkey registration failed" });
  }

  const { credential } = verification.registrationInfo;
  ledger.webauthn.credentials.push({
    id: credential.id,
    publicKey: Buffer.from(credential.publicKey).toString("base64url"),
    counter: credential.counter,
  });
  ledger.webauthn.currentChallenge = null;
  saveLedger(ledger);
  res.json({ verified: true, credentialId: credential.id });
});

app.post("/api/webauthn/auth/options", async (req, res) => {
  const ledger = loadLedger();
  if (!ledger.webauthn.credentials.length) {
    return res.status(400).json({ error: "Register a passkey first" });
  }
  const options = await generateAuthenticationOptions({
    rpID: RP_ID,
    userVerification: "required",
    allowCredentials: ledger.webauthn.credentials.map((c) => ({ id: c.id, type: "public-key" })),
  });
  ledger.webauthn.currentChallenge = options.challenge;
  saveLedger(ledger);
  res.json(options);
});

app.post("/api/webauthn/auth/verify", async (req, res) => {
  const ledger = loadLedger();
  const expectedChallenge = ledger.webauthn.currentChallenge;
  const cred = ledger.webauthn.credentials.find((c) => c.id === req.body?.id);
  if (!expectedChallenge || !cred) {
    return res.status(400).json({ error: "Invalid authentication challenge or credential" });
  }

  const verification = await verifyAuthenticationResponse({
    response: req.body,
    expectedChallenge,
    expectedOrigin: ORIGIN,
    expectedRPID: RP_ID,
    requireUserVerification: true,
    credential: {
      id: cred.id,
      publicKey: new Uint8Array(Buffer.from(cred.publicKey, "base64url")),
      counter: cred.counter,
    },
  });

  if (!verification.verified) {
    return res.status(401).json({ error: "Biometric verification failed" });
  }

  cred.counter = verification.authenticationInfo.newCounter;
  ledger.webauthn.currentChallenge = null;

  const challengeId = "WEBAUTHN-" + crypto.randomBytes(6).toString("hex").toUpperCase();
  const issuedAt = new Date().toISOString();
  const proofDigest = sha256(`${ledger.consignment.sessionId}|${cred.id}|${challengeId}|${issuedAt}`);
  const record = { challengeId, credentialId: cred.id, proofDigest, issuedAt };

  ledger.livenessChecks.push(record);
  saveLedger(ledger);
  res.status(201).json(record);
});

app.post("/api/receipts/sign", (req, res) => {
  const { challengeId, verifiedItems } = req.body || {};
  const ledger = loadLedger();
  const check = ledger.livenessChecks.find((c) => c.challengeId === challengeId);
  if (!check) {
    return res.status(400).json({ error: "Valid WebAuthn challengeId is required before signing" });
  }

  const signedAt = new Date().toISOString();
  const prevHash = ledger.receipts.length
    ? ledger.receipts[ledger.receipts.length - 1].chainHash
    : sha256(ledger.consignment.manifestRef);

  const payload = {
    documentId: ledger.consignment.documentId,
    manifestRef: ledger.consignment.manifestRef,
    consignee: ledger.consignment.consignee,
    sealRef: ledger.consignment.sealRef,
    challengeId,
    signedAt,
    verifiedItems: Array.isArray(verifiedItems) ? verifiedItems : [
      "1x USD Cash Pouch ($12,000)",
      "1x Luxury Designer Bag",
      "1x Customized T-Shirt",
      "1x Engagement Ring",
      "1x Marriage Certificate",
    ],
    prevHash,
  };

  const chainHash = sha256(JSON.stringify(payload));
  const token = "SIG-RUS2026-" + chainHash.slice(0, 32).toUpperCase();
  const disputeDeadline = new Date(Date.now() + ledger.consignment.disputeWindowHours * 3600 * 1000).toISOString();

  const receipt = { ...payload, token, chainHash, disputeDeadline };
  ledger.receipts.push(receipt);
  saveLedger(ledger);
  res.status(201).json(receipt);
});

app.post("/api/claims", (req, res) => {
  const { notes, receiptToken } = req.body || {};
  const ledger = loadLedger();
  const latestReceipt = ledger.receipts[ledger.receipts.length - 1] || null;
  const submittedAt = new Date().toISOString();
  const withinWindow = latestReceipt ? new Date(submittedAt) <= new Date(latestReceipt.disputeDeadline) : true;

  const claim = {
    claimId: "CLM-" + crypto.randomBytes(5).toString("hex").toUpperCase(),
    manifestRef: ledger.consignment.manifestRef,
    sealRef: ledger.consignment.sealRef,
    receiptToken: receiptToken || (latestReceipt ? latestReceipt.token : null),
    notes: typeof notes === "string" && notes.trim() ? notes.trim() : "No discrepancies reported.",
    within72HourWindow: withinWindow,
    escalationTier: "Tier 1 Direct Mitigation (10 business days)",
    submittedAt,
  };

  ledger.claims.push(claim);
  saveLedger(ledger);
  res.status(201).json(claim);
});

app.listen(PORT, () => {
  console.log(`Bigihit portal backend listening on ${ORIGIN}`);
});
