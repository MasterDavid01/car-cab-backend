const dotenv = require("dotenv");

// Load local secrets first so they survive template resets of .env.
dotenv.config({ path: ".env.local" });
dotenv.config({ path: ".env" });

const express = require("express");
const stripeSdk = require("stripe");
const crypto = require("crypto");
const app = express();

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, x-firebase-id-token, x-id-token, x-access-token, x-auth-token, x-court-access-token");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,PATCH,PUT,DELETE,OPTIONS");

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  return next();
});

let stripe = null;
let firebaseAdminDb = null;
let firebaseAdminAuth = null;

function getStripeClient() {
  if (stripe) return stripe;

  const apiKey = String(process.env.STRIPE_SECRET_KEY || "").trim();
  if (!apiKey) {
    const error = new Error("Stripe API key not configured");
    error.statusCode = 500;
    throw error;
  }

  stripe = stripeSdk(apiKey);
  return stripe;
}

function initFirebaseAdmin() {
  try {
    const admin = require("firebase-admin");
    const fs = require("fs");
    if (admin.apps.length) {
      firebaseAdminDb = admin.firestore();
      firebaseAdminAuth = admin.auth();
      return;
    }

    const rawJson = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
    const rawBase64 = process.env.FIREBASE_SERVICE_ACCOUNT_BASE64;
    const credentialsPath = asTrimmedString(process.env.GOOGLE_APPLICATION_CREDENTIALS);
    let serviceAccount = null;

    if (rawJson) serviceAccount = JSON.parse(rawJson);
    if (!serviceAccount && rawBase64) {
      const decoded = Buffer.from(rawBase64, "base64").toString("utf8");
      serviceAccount = JSON.parse(decoded);
    }
    if (!serviceAccount && credentialsPath && fs.existsSync(credentialsPath)) {
      serviceAccount = JSON.parse(fs.readFileSync(credentialsPath, "utf8"));
    }

    if (!serviceAccount) {
      console.log("Firebase admin disabled: no service account env provided.");
      return;
    }

    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount),
    });

    firebaseAdminDb = admin.firestore();
    firebaseAdminAuth = admin.auth();
    console.log("Firebase admin initialized for compliance reminders.");
  } catch (error) {
    console.error("Firebase admin init failed:", error.message);
  }
}

function normalizeEmail(value) {
  return String(value || "")
    .trim()
    .toLowerCase();
}

function parseEnvList(...names) {
  return [...new Set(
    names
      .flatMap((name) => String(process.env[name] || "").split(","))
      .map((entry) => String(entry || "").trim())
      .filter(Boolean)
  )];
}

function getAdminAllowlist() {
  return {
    uids: parseEnvList("ADMIN_UIDS", "ADMIN_UID", "EXPO_PUBLIC_ADMIN_UID"),
    emails: parseEnvList("ADMIN_EMAILS", "ADMIN_EMAIL", "EXPO_PUBLIC_ADMIN_EMAIL").map(normalizeEmail),
  };
}

function hasConfiguredAdminAllowlist() {
  const allowlist = getAdminAllowlist();
  return Boolean(allowlist.uids.length || allowlist.emails.length);
}

function readBearerToken(req) {
  const authHeader = String(readRequestHeader(req, "authorization") || "").trim();
  if (/^Bearer\s+/i.test(authHeader)) {
    return authHeader.replace(/^Bearer\s+/i, "").trim();
  }

  return (
    asTrimmedString(readRequestHeader(req, "x-firebase-id-token")) ||
    asTrimmedString(readRequestHeader(req, "x-id-token")) ||
    asTrimmedString(readRequestHeader(req, "x-access-token")) ||
    asTrimmedString(readRequestHeader(req, "x-auth-token")) ||
    asTrimmedString(readRequestHeader(req, "token"))
  );
}

function isAuthorizedAdminIdentity(decodedToken) {
  const allowlist = getAdminAllowlist();
  const uid = asTrimmedString(decodedToken?.uid);
  const email = normalizeEmail(decodedToken?.email);
  const uidMatches = allowlist.uids.length ? allowlist.uids.includes(uid) : false;
  const emailMatches = allowlist.emails.length ? allowlist.emails.includes(email) : false;

  if (allowlist.uids.length && allowlist.emails.length) return uidMatches && emailMatches;
  if (allowlist.uids.length) return uidMatches;
  if (allowlist.emails.length) return emailMatches;
  return false;
}

function isDebugRequestAllowed(req) {
  if (String(process.env.DEBUG_API_ENABLED || "").trim().toLowerCase() === "true") {
    return true;
  }

  const forwarded = String(readRequestHeader(req, "x-forwarded-for") || "")
    .split(",")[0]
    .trim();
  const host = String(req.hostname || "").trim().toLowerCase();
  const remoteAddress = String(forwarded || req.ip || req.socket?.remoteAddress || "").trim().toLowerCase();

  return ["localhost", "127.0.0.1", "::1"].includes(host) || ["127.0.0.1", "::1", "::ffff:127.0.0.1"].includes(remoteAddress);
}

function isPrivateLanAddress(value) {
  const raw = asTrimmedString(value).toLowerCase().replace(/^::ffff:/, "");
  if (!raw) return false;
  if (raw === "localhost" || raw === "127.0.0.1" || raw === "::1") return true;
  if (/^10\./.test(raw)) return true;
  if (/^192\.168\./.test(raw)) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(raw)) return true;
  return false;
}

async function sendThankYouEmail(toEmail, payerName, paymentType) {
  const sendGridKey = process.env.SENDGRID_API_KEY;
  const fromEmail = process.env.SENDGRID_FROM_EMAIL;
  if (!sendGridKey || !fromEmail || !toEmail) {
    console.log("Email skipped: missing SendGrid config or recipient email");
    return;
  }

  const sgMail = require("@sendgrid/mail");
  sgMail.setApiKey(sendGridKey);

  const typeLabel = paymentType === "membership" ? "membership payment" : "donation";
  const safeName = payerName || "Supporter";

  await sgMail.send({
    to: toEmail,
    from: fromEmail,
    subject: "Thank You for Supporting Car Cab Org",
    text:
      `Hi ${safeName},\n\n` +
      `Thank you for your ${typeLabel}. Your support helps Car Cab Org protect our community.\n\n` +
      "We appreciate your support.\n\n" +
      "- Car Cab Org",
  });
  console.log(`Email sent to ${toEmail} for ${typeLabel}`);
}

async function sendComplianceReminderEmail(toEmail, payerName, docLabel, daysBefore, expiryDate) {
  const sendGridKey = process.env.SENDGRID_API_KEY;
  const fromEmail = process.env.SENDGRID_FROM_EMAIL;
  if (!sendGridKey || !fromEmail || !toEmail) {
    console.log("Compliance email skipped: missing SendGrid config or recipient email");
    return false;
  }

  const sgMail = require("@sendgrid/mail");
  sgMail.setApiKey(sendGridKey);

  const safeName = payerName || "Customer";
  await sgMail.send({
    to: toEmail,
    from: fromEmail,
    subject: `Action Required: ${docLabel} expires in ${daysBefore} day(s)`,
    text:
      `Hi ${safeName},\n\n` +
      `Your ${docLabel} is scheduled to expire in ${daysBefore} day(s) on ${expiryDate}.\n` +
      "To avoid suspension of retrieval service, upload valid updated documents in the app before expiry.\n\n" +
      "Policy notice: membership monthly billing continues even when retrieval service is suspended due to non-compliance.\n\n" +
      "- Car Cab Org Compliance Team",
  });

  console.log(`Compliance reminder email sent to ${toEmail} for ${docLabel} (${daysBefore}d)`);
  return true;
}

async function processComplianceReminders() {
  if (!firebaseAdminDb) {
    return { processed: 0, remindersSent: 0, suspensionsUpdated: 0, reason: "firebase-admin-disabled" };
  }

  const now = Date.now();
  const snapshots = await firebaseAdminDb.collection("customerCompliance").get();

  let processed = 0;
  let remindersSent = 0;
  let suspensionsUpdated = 0;

  for (const complianceDoc of snapshots.docs) {
    processed += 1;
    const data = complianceDoc.data() || {};
    const docs = data.docs || {};
    const remindersSentMap = data.remindersSent || {};
    const updates = {};

    const homeAddress = String(data.homeAddress || "").trim().toLowerCase().replace(/\s+/g, " ");
    let shouldSuspend = false;
    let suspensionReason = "";

    for (const docKey of ["license", "insurance", "registration"]) {
      const d = docs[docKey];
      if (!d || !d.expiryDate || !d.addressOnDocument) {
        shouldSuspend = true;
        suspensionReason = "Required compliance document is missing.";
        continue;
      }

      const normalizedDocAddress = String(d.addressOnDocument || "")
        .trim()
        .toLowerCase()
        .replace(/\s+/g, " ");

      if (normalizedDocAddress !== homeAddress) {
        shouldSuspend = true;
        suspensionReason = "Address mismatch across required compliance documents.";
      }

      const expiryMs = new Date(`${d.expiryDate}T23:59:59.000Z`).getTime();
      if (!Number.isFinite(expiryMs) || expiryMs < now) {
        shouldSuspend = true;
        suspensionReason = `${docKey} document expired.`;
      }

      const schedule = Array.isArray(d.reminderSchedule) ? d.reminderSchedule : [];
      for (const item of schedule) {
        const daysBefore = Number(item.daysBefore);
        const sendOnMs = new Date(item.sendOn).getTime();
        const reminderKey = `${docKey}_${daysBefore}`;
        const alreadySent = Boolean(remindersSentMap[reminderKey]);

        if (alreadySent) continue;
        if (!Number.isFinite(sendOnMs) || now < sendOnMs || now > expiryMs) continue;

        try {
          const sent = await sendComplianceReminderEmail(
            data.userEmail,
            data.userName || "Customer",
            docKey,
            daysBefore,
            d.expiryDate
          );
          if (sent) {
            updates[`remindersSent.${reminderKey}`] = new Date().toISOString();
            remindersSent += 1;
          }
        } catch (emailError) {
          console.error(`Reminder send failed for ${complianceDoc.id}/${reminderKey}:`, emailError.message);
        }
      }
    }

    if (shouldSuspend) {
      updates.serviceStatus = "suspended";
      updates.suspensionReason = suspensionReason;
      updates.membershipBillingContinuesWhenSuspended = true;
      suspensionsUpdated += 1;
    } else if (data.serviceStatus !== "active") {
      updates.serviceStatus = "active";
      updates.suspensionReason = null;
    }

    if (Object.keys(updates).length) {
      updates.updatedAt = new Date().toISOString();
      await complianceDoc.ref.set(updates, { merge: true });
    }
  }

  return { processed, remindersSent, suspensionsUpdated, reason: "ok" };
}

function startComplianceReminderJob() {
  if (!firebaseAdminDb) return;
  const intervalMs = 6 * 60 * 60 * 1000;

  const run = async () => {
    try {
      const result = await processComplianceReminders();
      console.log("Compliance reminder job result:", result);
    } catch (error) {
      console.error("Compliance reminder job failed:", error.message);
    }
  };

  setTimeout(run, 20000);
  setInterval(run, intervalMs);
}

async function sendCommunityServiceDocumentReminderEmail(toEmail, workerName, docLabel, daysBefore, expiryDate) {
  const sendGridKey = process.env.SENDGRID_API_KEY;
  const fromEmail = process.env.SENDGRID_FROM_EMAIL;
  if (!sendGridKey || !fromEmail || !toEmail) {
    console.log("Community service reminder email skipped: missing SendGrid config or recipient email");
    return false;
  }

  const copyEmail = asTrimmedString(process.env.COMMUNITY_SERVICE_CONTRACT_COPY_EMAIL || "david@carcab.org");
  const recipients = [...new Set([toEmail, copyEmail].filter(Boolean))];
  const sgMail = require("@sendgrid/mail");
  sgMail.setApiKey(sendGridKey);

  await sgMail.send({
    to: recipients,
    from: fromEmail,
    subject: `Community Service Document Notice: ${docLabel} expires in ${daysBefore} day(s)`,
    text:
      `Hi ${workerName || "Worker"},\n\n` +
      `Your required ${docLabel} document expires in ${daysBefore} day(s) on ${expiryDate}.\n` +
      "Upload an updated valid document before expiration to avoid suspension from community-service shifts.\n\n" +
      "- Car Cab Org Compliance Team",
  });

  return true;
}

async function processCommunityServiceWorkerCompliance() {
  if (!firebaseAdminDb) {
    return { processed: 0, remindersSent: 0, suspensionsUpdated: 0, reason: "firebase-admin-disabled" };
  }

  const now = Date.now();
  const snapshots = await firebaseAdminDb.collection("communityServiceWorkers").get();
  let processed = 0;
  let remindersSent = 0;
  let suspensionsUpdated = 0;

  for (const workerDoc of snapshots.docs) {
    processed += 1;
    const data = workerDoc.data() || {};
    const updates = {};
    const docs = data.documents || {};
    const remindersSentMap = data.documentRemindersSent || {};
    const normalizedHomeAddress = normalizeAddressLine(data.homeAddress);
    const currentStatus = asTrimmedString(data.status).toLowerCase();
    let shouldSuspend = false;
    let suspensionReason = "";

    for (const docKey of ["driversLicense", "insurance", "registration"]) {
      const d = docs[docKey] || {};
      const expiryDate = asTrimmedString(d.expiryDate);
      const addressOnDocument = asTrimmedString(d.addressOnDocument);

      if (!d.documentUrl || !expiryDate || !addressOnDocument) {
        shouldSuspend = true;
        suspensionReason = `Required ${docKey} document information is missing.`;
        continue;
      }

      if (normalizeAddressLine(addressOnDocument) !== normalizedHomeAddress) {
        shouldSuspend = true;
        suspensionReason = `${docKey} address does not match home address.`;
      }

      const expiryMs = new Date(`${expiryDate}T23:59:59.000Z`).getTime();
      if (!Number.isFinite(expiryMs)) {
        shouldSuspend = true;
        suspensionReason = `${docKey} expiry date is invalid.`;
        continue;
      }

      if (expiryMs < now) {
        shouldSuspend = true;
        suspensionReason = `${docKey} document expired.`;
      }

      const daysBefore = Math.ceil((expiryMs - now) / (24 * 60 * 60 * 1000));
      if ([60, 30, 14, 7, 1].includes(daysBefore) && daysBefore >= 0) {
        const reminderKey = `${docKey}_${daysBefore}`;
        if (!remindersSentMap[reminderKey]) {
          try {
            const sent = await sendCommunityServiceDocumentReminderEmail(
              asTrimmedString(data.workerEmail),
              asTrimmedString(data.workerName) || "Worker",
              docKey,
              daysBefore,
              expiryDate
            );
            if (sent) {
              updates[`documentRemindersSent.${reminderKey}`] = new Date().toISOString();
              remindersSent += 1;
            }
          } catch (error) {
            console.error(`Community service reminder send failed for ${workerDoc.id}/${reminderKey}:`, error.message);
          }
        }
      }
    }

    if (shouldSuspend) {
      updates.status = "suspended";
      updates.suspensionReason = suspensionReason || "Community service worker compliance issue.";
      if (currentStatus && currentStatus !== "suspended") {
        updates.previousStatusBeforeSuspension = currentStatus;
      }
      suspensionsUpdated += 1;
    } else if (currentStatus === "suspended") {
      const prior = asTrimmedString(data.previousStatusBeforeSuspension).toLowerCase();
      updates.status = prior || "approved";
      updates.suspensionReason = null;
    }

    if (Object.keys(updates).length) {
      updates.updatedAtIso = getIsoNow();
      await workerDoc.ref.set(updates, { merge: true });
    }
  }

  return { processed, remindersSent, suspensionsUpdated, reason: "ok" };
}

function startCommunityServiceComplianceJob() {
  if (!firebaseAdminDb) return;
  const intervalMs = 6 * 60 * 60 * 1000;

  const run = async () => {
    try {
      const result = await processCommunityServiceWorkerCompliance();
      console.log("Community service compliance job result:", result);
    } catch (error) {
      console.error("Community service compliance job failed:", error.message);
    }
  };

  setTimeout(run, 25000);
  setInterval(run, intervalMs);
}

async function sendThankYouSms(toPhone, payerName, paymentType) {
  const accountSid = process.env.TWILIO_ACCOUNT_SID;
  const authToken = process.env.TWILIO_AUTH_TOKEN;
  const fromPhone = getEnvValue("TWILIO_FROM_NUMBER", "TWILIO_PHONE_NUMBER");
  if (!accountSid || !authToken || !fromPhone || !toPhone) {
    console.log("SMS skipped: missing Twilio config or recipient phone");
    return;
  }

  const twilio = require("twilio")(accountSid, authToken);
  const typeLabel = paymentType === "membership" ? "membership payment" : "donation";
  const safeName = payerName || "Supporter";

  await twilio.messages.create({
    from: fromPhone,
    to: toPhone,
    body: `Thank you, ${safeName}! We received your ${typeLabel}. Your support helps Car Cab Org keep roads safer.`,
  });
  console.log(`SMS sent to ${toPhone} for ${typeLabel}`);
}

function formatUsd(amount) {
  return Number.isFinite(Number(amount)) ? Number(amount).toFixed(2) : "0.00";
}

function asTrimmedString(value) {
  if (value === null || value === undefined) return "";
  return String(value).trim();
}

function getEnvValue(...names) {
  for (const name of names) {
    const value = asTrimmedString(process.env[name]);
    if (value) return value;
  }

  return "";
}

function normalizeProfilePhotoUrl(value) {
  const url = asTrimmedString(value);
  if (!url) return null;
  if (/^https?:\/\//i.test(url)) return url;
  return null;
}

function maskPhone(phone) {
  const raw = asTrimmedString(phone);
  if (!raw) return null;

  const digits = raw.replace(/\D/g, "");
  if (digits.length < 4) return "***";
  const tail = digits.slice(-4);
  return `***-***-${tail}`;
}

function buildRetrievalIdentity(payload) {
  const customerName =
    asTrimmedString(payload?.customerName) ||
    asTrimmedString(payload?.customer?.name) ||
    "Customer";

  const driverName =
    asTrimmedString(payload?.driverName) ||
    asTrimmedString(payload?.driver?.name) ||
    "Driver";

  const customerPhotoUrl = normalizeProfilePhotoUrl(
    payload?.customerProfilePhotoUrl ||
      payload?.customerPhotoUrl ||
      payload?.customer?.profilePhotoUrl ||
      payload?.customer?.photoUrl ||
      payload?.customer?.avatarUrl
  );

  const driverPhotoUrl = normalizeProfilePhotoUrl(
    payload?.driverProfilePhotoUrl ||
      payload?.driverPhotoUrl ||
      payload?.driver?.profilePhotoUrl ||
      payload?.driver?.photoUrl ||
      payload?.driver?.avatarUrl
  );

  const customerPhoneMasked = maskPhone(payload?.customerPhone || payload?.customer?.phone);
  const driverPhoneMasked = maskPhone(payload?.driverPhone || payload?.driver?.phone);

  const identityCard = {
    retrievalId: asTrimmedString(payload?.retrievalId) || null,
    customer: {
      name: customerName,
      phoneMasked: customerPhoneMasked,
      profilePhotoUrl: customerPhotoUrl,
    },
    driver: {
      name: driverName,
      phoneMasked: driverPhoneMasked,
      profilePhotoUrl: driverPhotoUrl,
      vehicleLabel:
        asTrimmedString(payload?.driverVehicleLabel) ||
        asTrimmedString(payload?.driverVehicle) ||
        asTrimmedString(payload?.driver?.vehicleLabel) ||
        asTrimmedString(payload?.driver?.vehicle) ||
        null,
    },
  };

  return {
    identityCard,
    profilePhotosPresent: {
      customer: Boolean(customerPhotoUrl),
      driver: Boolean(driverPhotoUrl),
    },
    missingProfilePhotos: [
      ...(customerPhotoUrl ? [] : ["customer"]),
      ...(driverPhotoUrl ? [] : ["driver"]),
    ],
  };
}

function collectReceiptEvidenceAssets(payload) {
  const retrievalData = payload?.retrievalData || {};
  const evidence = retrievalData?.evidence || {};
  const before = evidence?.vehicle?.before || {};
  const after = evidence?.vehicle?.after || {};
  const keyDrop = evidence?.keyDrop || null;

  const entries = [
    ["before_front", "Before front", before.front?.fileURL || before.front?.downloadURL || null],
    ["before_driver_side", "Before driver side", before.driverSide?.fileURL || before.driverSide?.downloadURL || null],
    ["before_passenger_side", "Before passenger side", before.passengerSide?.fileURL || before.passengerSide?.downloadURL || null],
    ["before_rear", "Before rear", before.rear?.fileURL || before.rear?.downloadURL || null],
    ["after_front", "After front", after.front?.fileURL || after.front?.downloadURL || null],
    ["after_driver_side", "After driver side", after.driverSide?.fileURL || after.driverSide?.downloadURL || null],
    ["after_passenger_side", "After passenger side", after.passengerSide?.fileURL || after.passengerSide?.downloadURL || null],
    ["after_rear", "After rear", after.rear?.fileURL || after.rear?.downloadURL || null],
  ];

  const assets = entries
    .filter(([, , url]) => Boolean(url))
    .map(([key, label, url]) => ({ key, label, url }));

  const keyDropUrl = keyDrop?.fileURL || keyDrop?.downloadURL || null;
  if (keyDropUrl) {
    assets.push({ key: "key_drop", label: "Key-drop photo", url: keyDropUrl });
  }

  return assets;
}

function collectReceiptEvidenceLines(payload) {
  return collectReceiptEvidenceAssets(payload).map((item) => `${item.label}: ${item.url}`);
}

function getStripePaymentProfile(data) {
  const paymentProfile = data?.paymentProfile || {};
  const membershipBilling = data?.membershipBilling || {};
  const retrievalBilling = data?.retrievalBilling || {};

  return {
    stripeCustomerId:
      retrievalBilling.stripeCustomerId ||
      paymentProfile.retrievalStripeCustomerId ||
      membershipBilling.stripeCustomerId ||
      paymentProfile.membershipStripeCustomerId ||
      paymentProfile.stripeCustomerId ||
      data?.stripeCustomerId ||
      null,
    retrievalPaymentMethodId:
      retrievalBilling.defaultPaymentMethodId ||
      paymentProfile.retrievalDefaultPaymentMethodId ||
      null,
    membershipPaymentMethodId:
      membershipBilling.defaultPaymentMethodId ||
      paymentProfile.membershipDefaultPaymentMethodId ||
      paymentProfile.defaultPaymentMethodId ||
      data?.defaultPaymentMethodId ||
      null,
  };
}

function asArray(value) {
  return Array.isArray(value) ? value : value ? [value] : [];
}

function compactStrings(values) {
  return asArray(values)
    .map((value) => asTrimmedString(typeof value === "string" ? value : value?.description || value?.name || value?.reason || value?.code))
    .filter(Boolean);
}

function includesPattern(values, patterns) {
  return values.filter((value) => patterns.some((pattern) => pattern.test(value)));
}

function evaluateBackgroundCheckDecision(payload) {
  const criminalPatterns = [
    /felony/i,
    /violent/i,
    /assault/i,
    /battery/i,
    /homicide/i,
    /murder/i,
    /manslaughter/i,
    /kidnap/i,
    /robbery/i,
    /weapon/i,
    /firearm/i,
    /sex/i,
    /rape/i,
    /abuse/i,
    /human trafficking/i,
    /domestic violence/i,
  ];
  const drivingPatterns = [
    /dui/i,
    /dwi/i,
    /reckless/i,
    /suspend/i,
    /revok/i,
    /hit and run/i,
    /vehicular/i,
    /elud/i,
  ];

  const criminalFindings = compactStrings(
    payload?.criminal?.findings || payload?.criminal?.offenses || payload?.criminalFindings || payload?.criminalOffenses
  );
  const drivingFindings = compactStrings(
    payload?.driving?.findings || payload?.driving?.violations || payload?.drivingRecord || payload?.motorVehicleRecord
  );
  const sexRegistryFindings = compactStrings(
    payload?.sexRegistry?.matches || payload?.sexRegistryFindings || payload?.sexRegistry?.findings
  );

  const seriousCriminalFindings = includesPattern(criminalFindings, criminalPatterns);
  const seriousDrivingFindings = includesPattern(drivingFindings, drivingPatterns);
  const sexRegistryMatched =
    Boolean(payload?.sexRegistry?.match === true) ||
    Boolean(payload?.sexRegistry?.matched === true) ||
    sexRegistryFindings.length > 0;

  const deniedReasons = [];
  if (sexRegistryMatched) {
    deniedReasons.push("Sex offender registry match");
  }
  if (seriousCriminalFindings.length) {
    deniedReasons.push(`Serious criminal history: ${seriousCriminalFindings.join(", ")}`);
  }
  if (seriousDrivingFindings.length) {
    deniedReasons.push(`Serious driving record issues: ${seriousDrivingFindings.join(", ")}`);
  }

  return {
    status: deniedReasons.length ? "denied" : "cleared",
    deniedReasons,
    summary: {
      criminal: {
        status: seriousCriminalFindings.length ? "review_failed" : "clear",
        findings: criminalFindings,
        seriousFindings: seriousCriminalFindings,
      },
      driving: {
        status: seriousDrivingFindings.length ? "review_failed" : "clear",
        findings: drivingFindings,
        seriousFindings: seriousDrivingFindings,
      },
      sexRegistry: {
        status: sexRegistryMatched ? "review_failed" : "clear",
        findings: sexRegistryFindings,
        matched: sexRegistryMatched,
      },
    },
  };
}

async function issueDriverEmployeeNumber() {
  if (!firebaseAdminDb) return null;

  const counterRef = firebaseAdminDb.collection("systemCounters").doc("driverEmployeeNumbers");
  const nextSequence = await firebaseAdminDb.runTransaction(async (transaction) => {
    const snapshot = await transaction.get(counterRef);
    const current = snapshot.exists ? Number(snapshot.data()?.lastIssued || 0) : 0;
    const next = current + 1;
    transaction.set(
      counterRef,
      {
        lastIssued: next,
        updatedAtIso: new Date().toISOString(),
      },
      { merge: true }
    );
    return next;
  });

  return `DRV-${String(nextSequence).padStart(5, "0")}`;
}

async function applyBackgroundCheckDecision(driverId, payload) {
  if (!firebaseAdminDb) {
    throw new Error("firebase_admin_required_for_background_checks");
  }

  const driverRef = firebaseAdminDb.collection("drivers").doc(driverId);
  const driverSnap = await driverRef.get();
  const driverData = driverSnap.exists ? driverSnap.data() || {} : {};
  const decision = evaluateBackgroundCheckDecision(payload);
  const nowIso = new Date().toISOString();

  let employeeDriverNumber = driverData.employeeDriverNumber || driverData.driverNumber || null;
  if (decision.status === "cleared" && !employeeDriverNumber) {
    employeeDriverNumber = await issueDriverEmployeeNumber();
  }

  const update = {
    backgroundCheck: {
      status: decision.status,
      provider: asTrimmedString(payload?.provider || process.env.BACKGROUND_CHECK_PROVIDER || "unconfigured"),
      completedAtIso: nowIso,
      requestedScreenings: {
        criminal: true,
        driving: true,
        sexRegistry: true,
      },
      deniedReasons: decision.deniedReasons,
      summary: decision.summary,
      providerReportId: asTrimmedString(payload?.providerReportId || payload?.reportId) || null,
      updatedAtIso: nowIso,
    },
    eligibility: {
      driverApproved: decision.status === "cleared",
      deniedAsDriver: decision.status === "denied",
      denialReasons: decision.deniedReasons,
      updatedAtIso: nowIso,
    },
    availability: {
      isAvailable: false,
      updatedAtIso: nowIso,
    },
    employeeDriverNumber: employeeDriverNumber || null,
    driverNumber: employeeDriverNumber || null,
    updatedAtIso: nowIso,
  };

  await driverRef.set(update, { merge: true });

  return {
    driverId,
    status: decision.status,
    deniedReasons: decision.deniedReasons,
    employeeDriverNumber: employeeDriverNumber || null,
    summary: decision.summary,
  };
}

async function submitBackgroundCheckRequest(payload) {
  if (!firebaseAdminDb) {
    throw new Error("firebase_admin_required_for_background_checks");
  }

  const driverId = asTrimmedString(payload?.driverId);
  if (!driverId) {
    throw new Error("driverId is required");
  }
  if (!payload?.consentAccepted) {
    throw new Error("background_check_consent_required");
  }

  const driverRef = firebaseAdminDb.collection("drivers").doc(driverId);
  const nowIso = new Date().toISOString();
  await driverRef.set(
    {
      name: asTrimmedString(payload?.driverName) || null,
      email: asTrimmedString(payload?.driverEmail) || null,
      phone: asTrimmedString(payload?.driverPhone) || null,
      profilePhotoUrl: normalizeProfilePhotoUrl(payload?.profilePhotoUrl) || null,
      onboarding: {
        status: "pending_background_check",
        documentsSubmittedAtIso: nowIso,
        backgroundCheckConsentAccepted: true,
        backgroundCheckConsentAtIso: nowIso,
      },
      backgroundCheck: {
        status: "pending",
        provider: asTrimmedString(process.env.BACKGROUND_CHECK_PROVIDER || payload?.provider || "unconfigured"),
        requestedAtIso: nowIso,
        requestedScreenings: {
          criminal: true,
          driving: true,
          sexRegistry: true,
        },
        consentAccepted: true,
      },
      eligibility: {
        driverApproved: false,
        deniedAsDriver: false,
        updatedAtIso: nowIso,
      },
      availability: {
        isAvailable: false,
        updatedAtIso: nowIso,
      },
      updatedAtIso: nowIso,
    },
    { merge: true }
  );

  const mockMode = asTrimmedString(process.env.BACKGROUND_CHECK_MODE || payload?.mockMode).toLowerCase();
  if (mockMode === "mock_auto_clear") {
    return applyBackgroundCheckDecision(driverId, {
      provider: "mock_auto_clear",
      criminalFindings: [],
      drivingRecord: [],
      sexRegistryFindings: [],
      providerReportId: `mock-clear-${Date.now()}`,
    });
  }

  if (mockMode === "mock_auto_deny") {
    return applyBackgroundCheckDecision(driverId, {
      provider: "mock_auto_deny",
      criminalFindings: ["violent felony assault"],
      drivingRecord: ["DUI conviction"],
      sexRegistryFindings: ["registered offender match"],
      providerReportId: `mock-deny-${Date.now()}`,
    });
  }

  const providerUrl = asTrimmedString(process.env.BACKGROUND_CHECK_PROVIDER_URL);
  if (!providerUrl) {
    return {
      driverId,
      status: "pending",
      providerConfigured: false,
      message: "Background check request stored. Set BACKGROUND_CHECK_PROVIDER_URL or BACKGROUND_CHECK_MODE to automate vendor screening.",
    };
  }

  const providerHeaders = {
    "Content-Type": "application/json",
  };
  const providerKey = asTrimmedString(process.env.BACKGROUND_CHECK_PROVIDER_API_KEY);
  if (providerKey) {
    providerHeaders.Authorization = `Bearer ${providerKey}`;
  }

  const response = await fetch(providerUrl, {
    method: "POST",
    headers: providerHeaders,
    body: JSON.stringify({
      driverId,
      driverName: payload?.driverName || null,
      driverEmail: payload?.driverEmail || null,
      driverPhone: payload?.driverPhone || null,
      screenings: {
        criminal: true,
        driving: true,
        sexRegistry: true,
      },
      webhookUrl: asTrimmedString(process.env.BACKGROUND_CHECK_WEBHOOK_URL) || null,
    }),
  });

  const providerResult = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(providerResult?.error || `background_provider_request_failed_${response.status}`);
  }

  await driverRef.set(
    {
      backgroundCheck: {
        status: "pending",
        providerSubmission: providerResult,
        providerReportId: asTrimmedString(providerResult?.reportId || providerResult?.id) || null,
        updatedAtIso: new Date().toISOString(),
      },
      updatedAtIso: new Date().toISOString(),
    },
    { merge: true }
  );

  return {
    driverId,
    status: "pending",
    providerConfigured: true,
    providerResult,
  };
}

function getIsoNow() {
  return new Date().toISOString();
}

function ensureFirebaseAdmin() {
  if (!firebaseAdminDb) {
    const error = new Error("firebase_admin_unavailable");
    error.statusCode = 503;
    throw error;
  }

  return firebaseAdminDb;
}

function readRequestHeader(req, name) {
  const value = req.headers ? req.headers[name] : undefined;
  return Array.isArray(value) ? value[0] : value;
}

function isLocalAdminBypassAllowed(req) {
  const explicitDebug = asTrimmedString(process.env.DEBUG_API_ENABLED).toLowerCase() === "true";
  const forwarded = String(readRequestHeader(req, "x-forwarded-for") || "").split(",")[0].trim();
  const host = String(req.hostname || "").trim().toLowerCase();
  const remoteAddress = String(forwarded || req.ip || req.socket?.remoteAddress || "").trim().toLowerCase();
  const privateLan = isPrivateLanAddress(host) || isPrivateLanAddress(remoteAddress);

  if (!privateLan) return false;
  return explicitDebug || !hasConfiguredAdminAllowlist();
}

async function requireAdminAccess(req, res) {
  if (!firebaseAdminDb || !firebaseAdminAuth) {
    res.status(503).json({
      success: false,
      error: "firebase_admin_unavailable",
    });
    return false;
  }

  if (!hasConfiguredAdminAllowlist() && !isLocalAdminBypassAllowed(req)) {
    res.status(503).json({
      success: false,
      error: "admin_allowlist_not_configured",
    });
    return false;
  }

  const idToken = readBearerToken(req);
  if (!idToken) {
    if (isLocalAdminBypassAllowed(req)) {
      req.adminIdentity = {
        uid: "local-admin",
        email: "local-admin@localhost",
        authMode: "local_bypass",
      };
      return true;
    }

    res.status(401).json({
      success: false,
      error: "admin_token_missing",
    });
    return false;
  }

  try {
    const decodedToken = await firebaseAdminAuth.verifyIdToken(idToken);
    if (!isAuthorizedAdminIdentity(decodedToken) && !isLocalAdminBypassAllowed(req)) {
      res.status(403).json({
        success: false,
        error: "admin_not_authorized",
      });
      return false;
    }

    req.adminIdentity = {
      uid: asTrimmedString(decodedToken.uid),
      email: normalizeEmail(decodedToken.email),
      authMode: isAuthorizedAdminIdentity(decodedToken) ? "firebase_admin_token" : "local_bypass",
    };
  } catch (error) {
    if (isLocalAdminBypassAllowed(req)) {
      req.adminIdentity = {
        uid: "local-admin",
        email: "local-admin@localhost",
        authMode: "local_bypass",
      };
      return true;
    }

    res.status(401).json({
      success: false,
      error: "admin_token_invalid",
    });
    return false;
  }

  return true;
}

async function requireAuthenticatedUser(req, res) {
  if (!firebaseAdminAuth) {
    res.status(503).json({
      success: false,
      error: "firebase_admin_unavailable",
    });
    return false;
  }

  const idToken = readBearerToken(req);
  if (!idToken) {
    res.status(401).json({
      success: false,
      error: "auth_token_missing",
    });
    return false;
  }

  try {
    const decodedToken = await firebaseAdminAuth.verifyIdToken(idToken);
    req.authIdentity = {
      uid: asTrimmedString(decodedToken.uid),
      email: normalizeEmail(decodedToken.email),
    };
  } catch (error) {
    res.status(401).json({
      success: false,
      error: "auth_token_invalid",
    });
    return false;
  }

  return true;
}

function getAdminActor(req) {
  return (
    asTrimmedString(req.adminIdentity?.email) ||
    asTrimmedString(req.adminIdentity?.uid) ||
    asTrimmedString(readRequestHeader(req, "x-admin-user")) ||
    asTrimmedString(req.body?.adminUser) ||
    asTrimmedString(req.query?.adminUser) ||
    "admin"
  );
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype;
}

function serializeFirestoreValue(value) {
  if (value === undefined || value === null) return null;
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) return value.map((entry) => serializeFirestoreValue(entry));

  if (value && typeof value.toDate === "function") {
    try {
      return value.toDate().toISOString();
    } catch (error) {
      return null;
    }
  }

  if (value && typeof value === "object" && "latitude" in value && "longitude" in value) {
    return {
      latitude: Number(value.latitude),
      longitude: Number(value.longitude),
    };
  }

  if (isPlainObject(value)) {
    return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, serializeFirestoreValue(entry)]));
  }

  return value;
}

function getListLimit(rawValue, fallback = 25, max = 200) {
  const parsed = Number(rawValue);
  if (!Number.isFinite(parsed) || parsed <= 0) return fallback;
  return Math.min(Math.floor(parsed), max);
}

function getSortTimestamp(data, candidateKeys) {
  for (const key of candidateKeys) {
    const value = data?.[key];
    if (typeof value === "number" && Number.isFinite(value)) return value;

    if (typeof value === "string") {
      const parsed = Date.parse(value);
      if (Number.isFinite(parsed)) return parsed;
    }
  }

  return 0;
}

function toSafeNumber(value, fallback = 0) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function normalizeCoordinate(value) {
  if (!value) return null;

  const latitude = Number(value.latitude ?? value.lat ?? value._latitude);
  const longitude = Number(value.longitude ?? value.lng ?? value.lon ?? value._longitude);
  if (!Number.isFinite(latitude) || !Number.isFinite(longitude)) return null;

  return {
    latitude,
    longitude,
  };
}

function normalizeRetrievalRecord(id, data) {
  const safe = serializeFirestoreValue(data) || {};

  return {
    id,
    status: asTrimmedString(safe.status || safe.retrievalStatus || safe.adminStatus || "unknown"),
    customerId: asTrimmedString(safe.customerId) || null,
    customerName: asTrimmedString(safe.customerName || safe.customer?.name) || null,
    assignedDriverId: asTrimmedString(safe.assignedDriverId || safe.driverId) || null,
    assignedDriverName: asTrimmedString(safe.assignedDriverName || safe.driverName || safe.driver?.name) || null,
    assignedDriverNumber:
      asTrimmedString(safe.assignedDriverNumber || safe.employeeDriverNumber || safe.driverNumber || safe.driver?.driverNumber) ||
      null,
    chargeStatus: asTrimmedString(safe.chargeStatus || safe.charge?.status || safe.payment?.status) || null,
    adminReviewRequired: Boolean(safe.adminReviewRequired || safe.needsAdminReview || safe.adminOverride?.reviewRequired),
    detourStatus: asTrimmedString(safe.detour?.status || safe.detourStatus) || null,
    liveMileageMiles: toSafeNumber(safe.tracking?.liveMileageMiles || safe.liveMileageMiles || safe.distanceMiles),
    totalCharge: toSafeNumber(safe.totalCharge || safe.chargeAmount || safe.pricing?.totalCharge),
    updatedAtIso: asTrimmedString(safe.updatedAtIso || safe.updatedAt) || null,
    createdAtIso: asTrimmedString(safe.createdAtIso || safe.createdAt) || null,
    raw: safe,
  };
}

function normalizeDriverRecord(id, data) {
  const safe = serializeFirestoreValue(data) || {};

  return {
    id,
    name: asTrimmedString(safe.name) || null,
    email: asTrimmedString(safe.email) || null,
    phone: asTrimmedString(safe.phone) || null,
    employeeDriverNumber: asTrimmedString(safe.employeeDriverNumber || safe.driverNumber) || null,
    backgroundStatus: asTrimmedString(safe.backgroundCheck?.status || safe.onboarding?.status || "unknown"),
    driverApproved: Boolean(safe.eligibility?.driverApproved),
    deniedAsDriver: Boolean(safe.eligibility?.deniedAsDriver),
    availability: Boolean(safe.availability?.isAvailable),
    active: safe.active !== false,
    updatedAtIso: asTrimmedString(safe.updatedAtIso || safe.updatedAt) || null,
    raw: safe,
  };
}

function normalizeCustomerRecord(id, data) {
  const safe = serializeFirestoreValue(data) || {};
  const docs = safe.docs || {};
  const requiredDocs = ["license", "insurance", "registration"];
  const missingDocs = requiredDocs.filter((key) => !docs[key] || !docs[key].expiryDate || !docs[key].addressOnDocument);

  return {
    id,
    userName: asTrimmedString(safe.userName || safe.customerName) || null,
    userEmail: asTrimmedString(safe.userEmail || safe.email) || null,
    serviceStatus: asTrimmedString(safe.serviceStatus || "unknown"),
    suspensionReason: asTrimmedString(safe.suspensionReason) || null,
    billingHold: Boolean(safe.billingHold?.active),
    paymentProfileStored: Boolean(
      safe.paymentProfile?.stripeCustomerId ||
        safe.membershipBilling?.stripeCustomerId ||
        safe.paymentProfile?.defaultPaymentMethodId ||
        safe.membershipBilling?.defaultPaymentMethodId
    ),
    missingDocs,
    updatedAtIso: asTrimmedString(safe.updatedAtIso || safe.updatedAt) || null,
    raw: safe,
  };
}

function normalizeSettingsRecord(id, data) {
  return {
    id,
    ...(serializeFirestoreValue(data) || {}),
  };
}

function toIsoOrNull(value) {
  const raw = asTrimmedString(value);
  if (!raw) return null;

  const parsed = Date.parse(raw);
  if (!Number.isFinite(parsed)) return null;
  return new Date(parsed).toISOString();
}

function addDaysToIso(startIso, days) {
  const parsed = Date.parse(startIso);
  if (!Number.isFinite(parsed)) return null;
  return new Date(parsed + days * 24 * 60 * 60 * 1000).toISOString();
}

function deriveMembershipProgram(customerData) {
  const membershipProgram = customerData?.membershipProgram || {};
  const membershipBilling = customerData?.membershipBilling || {};
  const paymentProfile = customerData?.paymentProfile || {};

  const startedAtIso =
    toIsoOrNull(
      membershipProgram.startedAtIso ||
      membershipBilling.startedAtIso ||
      membershipBilling.updatedAt ||
      paymentProfile.updatedAt
    ) || null;

  const contractMonths = Math.max(
    1,
    Math.floor(toSafeNumber(membershipProgram.contractMonths || membershipProgram.minimumContractMonths, 12))
  );

  const hasStoredMembership = Boolean(
    membershipBilling.stripeCustomerId ||
    membershipBilling.defaultPaymentMethodId ||
    paymentProfile.membershipStripeCustomerId ||
    paymentProfile.membershipDefaultPaymentMethodId ||
    paymentProfile.stripeCustomerId
  );

  const active = membershipProgram.active === false ? false : Boolean(membershipProgram.active || hasStoredMembership);
  const cancellationLockedUntilIso =
    toIsoOrNull(membershipProgram.cancellationLockedUntilIso) ||
    addDaysToIso(startedAtIso, contractMonths * 30) ||
    null;

  return {
    active,
    contractMonths,
    startedAtIso,
    cancellationLockedUntilIso,
    duiClassIncluded: membershipProgram.duiClassIncluded !== false,
  };
}

function evaluateDuiClassEligibility(customerData) {
  const membership = deriveMembershipProgram(customerData || {});

  if (!membership.active) {
    return {
      eligible: false,
      reason: "Active membership not found.",
      membership,
    };
  }

  if (!membership.duiClassIncluded) {
    return {
      eligible: false,
      reason: "DUI class benefit is not enabled for this membership.",
      membership,
    };
  }

  if (membership.contractMonths < 12) {
    return {
      eligible: false,
      reason: "A 12-month membership is required for DUI class access.",
      membership,
    };
  }

  return {
    eligible: true,
    reason: null,
    membership,
  };
}

function evaluateCustomerComplianceStatus(customerData) {
  const safe = customerData || {};
  const explicitStatus = asTrimmedString(safe.status || "").toLowerCase();
  const explicitReason = asTrimmedString(safe.suspensionReason || safe.reason || "");

  if (explicitStatus === "suspended") {
    return {
      status: "suspended",
      reason: explicitReason || "Compliance documents require updates.",
    };
  }

  const docs = safe.docs || {};
  const homeAddress = normalizeAddressLine(safe.homeAddress || "");
  const required = ["license", "insurance", "registration"];

  if (!homeAddress) {
    return {
      status: "suspended",
      reason: "Home address is missing for compliance verification.",
    };
  }

  for (const key of required) {
    const item = docs[key] || {};
    if (!item.expiryDate || !item.addressOnDocument) {
      return {
        status: "suspended",
        reason: "A required document is missing required verification fields.",
      };
    }

    const expiry = new Date(`${item.expiryDate}T23:59:59.000Z`);
    if (Number.isNaN(expiry.getTime()) || expiry.getTime() < Date.now()) {
      return {
        status: "suspended",
        reason: "One or more compliance documents are expired.",
      };
    }

    if (normalizeAddressLine(item.addressOnDocument) !== homeAddress) {
      return {
        status: "suspended",
        reason: "Address mismatch across required compliance documents.",
      };
    }
  }

  return {
    status: "active",
    reason: "",
  };
}

function normalizeDuiClassRecord(id, data) {
  const safe = serializeFirestoreValue(data) || {};
  const stats = safe.stats || {};

  return {
    id,
    title: asTrimmedString(safe.title) || "DUI Class",
    description: asTrimmedString(safe.description) || null,
    status: asTrimmedString(safe.status || "scheduled") || "scheduled",
    deliveryMode: asTrimmedString(safe.deliveryMode || "hybrid") || "hybrid",
    startsAtIso: toIsoOrNull(safe.startsAtIso) || null,
    endsAtIso: toIsoOrNull(safe.endsAtIso) || null,
    requiredAttendanceMinutes: Math.max(
      15,
      Math.floor(toSafeNumber(safe.requiredAttendanceMinutes || safe.durationMinutes, 60))
    ),
    locationName: asTrimmedString(safe.location?.name || safe.locationName) || null,
    locationAddress: asTrimmedString(safe.location?.address || safe.locationAddress) || null,
    onlineJoinUrl: asTrimmedString(safe.onlineMeeting?.joinUrl || safe.onlineJoinUrl) || null,
    participantCount: Math.max(0, Math.floor(toSafeNumber(stats.participantCount, 0))),
    activeParticipantCount: Math.max(0, Math.floor(toSafeNumber(stats.activeParticipantCount, 0))),
    certificateEligibleCount: Math.max(0, Math.floor(toSafeNumber(stats.certificateEligibleCount, 0))),
    raw: safe,
  };
}

async function sendDuiCertificateEmail(toEmail, customerName, attendeeId, classTitle, achievedAtIso) {
  const sendGridKey = process.env.SENDGRID_API_KEY;
  const fromEmail = process.env.SENDGRID_FROM_EMAIL;
  if (!sendGridKey || !fromEmail || !toEmail) {
    console.log("Certificate email skipped: missing SendGrid config or recipient email");
    return;
  }
  const sgMail = require("@sendgrid/mail");
  sgMail.setApiKey(sendGridKey);
  const safeName = customerName || "Participant";
  const dateStr = achievedAtIso ? new Date(achievedAtIso).toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric" }) : "today";
  await sgMail.send({
    to: toEmail,
    from: fromEmail,
    subject: `Your Car Cab Org DUI Class Certificate — ${classTitle}`,
    text:
      `Hi ${safeName},\n\n` +
      `Congratulations! You have successfully completed the "${classTitle}" DUI education session on ${dateStr}.\n\n` +
      `Your Attendee ID: ${attendeeId}\n\n` +
      `This certificate confirms your commitment to a safer community.\n\n` +
      `Resources:\n` +
      `- SAMHSA National Helpline: 1-800-662-4357 (free, confidential, 24/7)\n` +
      `- Alcoholics Anonymous: aa.org\n` +
      `- Crisis Text Line: Text HOME to 741741\n\n` +
      `Thank you for taking this important step.\n\n` +
      `- Car Cab Org`,
  });
  console.log(`Certificate email sent to ${toEmail} for class ${classTitle}`);
}

function generateAttendeeId() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let code = "";
  for (let i = 0; i < 6; i++) code += chars[Math.floor(Math.random() * chars.length)];
  return `CCO-${new Date().getFullYear()}-${code}`;
}

function normalizeDuiAttendanceRecord(id, data) {
  const safe = serializeFirestoreValue(data) || {};
  const sessions = Array.isArray(safe.sessions) ? safe.sessions : [];
  const activeSession = isPlainObject(safe.activeSession) ? safe.activeSession : null;
  const activeSeconds =
    activeSession?.checkedInAtIso && !activeSession?.checkedOutAtIso
      ? Math.max(0, Math.floor((Date.now() - Date.parse(activeSession.checkedInAtIso)) / 1000))
      : 0;
  const closedSeconds = Math.max(0, Math.floor(toSafeNumber(safe.totalTrackedSeconds, 0)));
  const totalTrackedSeconds = closedSeconds + activeSeconds;

  return {
    id,
    classId: asTrimmedString(safe.classId) || null,
    userId: asTrimmedString(safe.userId) || null,
    customerName: asTrimmedString(safe.customerName) || null,
    customerEmail: asTrimmedString(safe.customerEmail) || null,
    lastStatus: activeSession ? "checked_in" : asTrimmedString(safe.lastStatus || "not_started"),
    attendanceMode:
      asTrimmedString(activeSession?.attendanceMode || safe.lastAttendanceMode || safe.attendanceMode || "unknown") || "unknown",
    totalTrackedSeconds,
    totalTrackedMinutes: Math.floor(totalTrackedSeconds / 60),
    sessionCount: sessions.length + (activeSession ? 1 : 0),
    certificateEligible: Boolean(safe.certificateEligible),
    lastSeenAtIso: asTrimmedString(activeSession?.lastSeenAtIso || safe.lastSeenAtIso) || null,
    activeSession,
    sessions,
    attendeeId: asTrimmedString(safe.attendeeId) || null,
    membershipSnapshot: safe.membershipSnapshot || null,
    raw: safe,
  };
}

function normalizeCommunityServiceRole(value) {
  const role = asTrimmedString(value).toLowerCase();
  if (["support_vehicle", "follow_vehicle", "observer", "other"].includes(role)) {
    return role;
  }
  return "support_vehicle";
}

function normalizeCommunityServiceShiftRecord(id, data) {
  const safe = serializeFirestoreValue(data) || {};
  const sessions = Array.isArray(safe.sessions) ? safe.sessions : [];
  const activeSession = isPlainObject(safe.activeSession) ? safe.activeSession : null;
  const activeSeconds =
    activeSession?.checkedInAtIso && !activeSession?.checkedOutAtIso
      ? Math.max(0, Math.floor((Date.now() - Date.parse(activeSession.checkedInAtIso)) / 1000))
      : 0;
  const closedSeconds = Math.max(0, Math.floor(toSafeNumber(safe.totalTrackedSeconds, 0)));
  const totalTrackedSeconds = closedSeconds + activeSeconds;
  const role = normalizeCommunityServiceRole(safe.role || safe.shiftRole || safe.serviceRole);

  return {
    id,
    userId: asTrimmedString(safe.userId) || null,
    offenderName: asTrimmedString(safe.offenderName || safe.customerName) || null,
    offenderEmail: asTrimmedString(safe.offenderEmail || safe.customerEmail) || null,
    role,
    status: asTrimmedString(safe.status || (activeSession ? "active" : "completed") || "completed") || "completed",
    courtCaseNumber: asTrimmedString(safe.courtCaseNumber) || null,
    courtName: asTrimmedString(safe.courtName) || null,
    assignedVehicleLabel: asTrimmedString(safe.assignedVehicleLabel) || null,
    assignmentNote: asTrimmedString(safe.assignmentNote) || null,
    sentenceHoursOrdered: Math.max(0, toSafeNumber(safe.sentenceHoursOrdered, 0)),
    totalTrackedSeconds,
    totalTrackedMinutes: Math.floor(totalTrackedSeconds / 60),
    totalTrackedHours: Number((totalTrackedSeconds / 3600).toFixed(2)),
    sessionCount: sessions.length + (activeSession ? 1 : 0),
    lastSeenAtIso: asTrimmedString(activeSession?.lastSeenAtIso || safe.lastSeenAtIso) || null,
    checkedInAtIso: asTrimmedString(activeSession?.checkedInAtIso || safe.checkedInAtIso) || null,
    checkedOutAtIso: asTrimmedString(activeSession?.checkedOutAtIso || safe.checkedOutAtIso) || null,
    activeSession,
    sessions,
    raw: safe,
  };
}

function normalizeCommunityServiceWorkerRecord(id, data) {
  const safe = serializeFirestoreValue(data) || {};

  return {
    id,
    workerName: asTrimmedString(safe.workerName) || null,
    workerEmail: asTrimmedString(safe.workerEmail) || null,
    courtCaseNumber: asTrimmedString(safe.courtCaseNumber) || null,
    courtName: asTrimmedString(safe.courtName) || null,
    status: asTrimmedString(safe.status || "unknown") || "unknown",
    sentenceHoursOrdered: Math.max(0, toSafeNumber(safe.sentenceHoursOrdered, 0)),
    addressMatchVerified: Boolean(safe.addressMatchVerified),
    contractSignedAtIso: asTrimmedString(safe.contract?.signedAtIso) || null,
    approvedAtIso: asTrimmedString(safe.approvedAtIso) || null,
    suspensionReason: asTrimmedString(safe.suspensionReason) || null,
    updatedAtIso: asTrimmedString(safe.updatedAtIso || safe.updatedAt) || null,
    raw: safe,
  };
}

function normalizeAddressLine(value) {
  return asTrimmedString(value).toLowerCase().replace(/\s+/g, " ");
}

function sanitizeCommunityServiceRegistrationPayload(body) {
  const source = isPlainObject(body?.registration) ? body.registration : isPlainObject(body) ? body : {};

  const homeAddress = asTrimmedString(source.homeAddress || source.address);
  const documents = {
    driversLicense: {
      documentUrl: asTrimmedString(source.documents?.driversLicense?.documentUrl || source.driversLicenseDocumentUrl),
      addressOnDocument: asTrimmedString(
        source.documents?.driversLicense?.addressOnDocument || source.driversLicenseAddressOnDocument
      ),
      licenseNumber: asTrimmedString(source.documents?.driversLicense?.licenseNumber || source.driversLicenseNumber),
      expiryDate: asTrimmedString(source.documents?.driversLicense?.expiryDate || source.driversLicenseExpiryDate),
    },
    insurance: {
      documentUrl: asTrimmedString(source.documents?.insurance?.documentUrl || source.insuranceDocumentUrl),
      addressOnDocument: asTrimmedString(source.documents?.insurance?.addressOnDocument || source.insuranceAddressOnDocument),
      policyNumber: asTrimmedString(source.documents?.insurance?.policyNumber || source.insurancePolicyNumber),
      expiryDate: asTrimmedString(source.documents?.insurance?.expiryDate || source.insuranceExpiryDate),
    },
    registration: {
      documentUrl: asTrimmedString(source.documents?.registration?.documentUrl || source.registrationDocumentUrl),
      addressOnDocument: asTrimmedString(
        source.documents?.registration?.addressOnDocument || source.registrationAddressOnDocument
      ),
      registrationNumber: asTrimmedString(
        source.documents?.registration?.registrationNumber || source.vehicleRegistrationNumber
      ),
      expiryDate: asTrimmedString(source.documents?.registration?.expiryDate || source.registrationExpiryDate),
    },
  };

  const contract = {
    accepted: source.contract?.accepted === true || source.contractAccepted === true,
    signedName: asTrimmedString(source.contract?.signedName || source.signedName),
    signedAtIso: toIsoOrNull(source.contract?.signedAtIso || source.signedAtIso) || getIsoNow(),
    version: asTrimmedString(source.contract?.version || source.contractVersion || "1.0"),
    liabilityStatement:
      asTrimmedString(source.contract?.liabilityStatement) ||
      "I understand and agree that Car Cab Org is not liable for any damages or injuries that may occur while performing community service.",
  };

  return {
    workerName: asTrimmedString(source.workerName || source.fullName),
    workerEmail: asTrimmedString(source.workerEmail || source.email),
    workerPhone: asTrimmedString(source.workerPhone || source.phone),
    courtCaseNumber: asTrimmedString(source.courtCaseNumber || source.caseId || source.caseNumber),
    courtName: asTrimmedString(source.courtName),
    courtContactEmail: normalizeCourtEmail(source.courtContactEmail || source.courtEmail),
    sentenceHoursOrdered: Math.max(0, toSafeNumber(source.sentenceHoursOrdered, 0)),
    hasValidDriverPrivileges:
      source.hasValidDriverPrivileges === true ||
      source.hasDriverPrivileges === true ||
      source.driverPrivilegesConfirmed === true,
    homeAddress,
    documents,
    contract,
  };
}

function validateCommunityServiceRegistration(payload) {
  if (!payload.workerName) {
    const error = new Error("workerName is required");
    error.statusCode = 400;
    throw error;
  }

  if (!payload.workerEmail) {
    const error = new Error("workerEmail is required");
    error.statusCode = 400;
    throw error;
  }

  if (!payload.courtCaseNumber) {
    const error = new Error("courtCaseNumber is required");
    error.statusCode = 400;
    throw error;
  }

  if (!payload.courtContactEmail) {
    const error = new Error("courtContactEmail is required");
    error.statusCode = 400;
    throw error;
  }

  if (!isAllowedCourtEmail(payload.courtContactEmail)) {
    const error = new Error("courtContactEmail_domain_not_allowed");
    error.statusCode = 400;
    throw error;
  }

  if (!payload.hasValidDriverPrivileges) {
    const error = new Error("valid_driver_privileges_required");
    error.statusCode = 400;
    throw error;
  }

  if (!payload.homeAddress) {
    const error = new Error("homeAddress is required");
    error.statusCode = 400;
    throw error;
  }

  const requiredDocKeys = ["driversLicense", "insurance", "registration"];
  for (const docKey of requiredDocKeys) {
    const doc = payload.documents?.[docKey] || {};
    if (!doc.documentUrl) {
      const error = new Error(`${docKey}_document_url_required`);
      error.statusCode = 400;
      throw error;
    }
    if (!doc.addressOnDocument) {
      const error = new Error(`${docKey}_address_required`);
      error.statusCode = 400;
      throw error;
    }
  }

  const normalizedHomeAddress = normalizeAddressLine(payload.homeAddress);
  for (const docKey of requiredDocKeys) {
    const normalizedDocAddress = normalizeAddressLine(payload.documents?.[docKey]?.addressOnDocument);
    if (normalizedDocAddress !== normalizedHomeAddress) {
      const error = new Error(`${docKey}_address_must_match_home_address`);
      error.statusCode = 400;
      throw error;
    }
  }

  if (!payload.contract.accepted) {
    const error = new Error("contract_acceptance_required");
    error.statusCode = 400;
    throw error;
  }

  if (!payload.contract.signedName) {
    const error = new Error("contract_signed_name_required");
    error.statusCode = 400;
    throw error;
  }
}

async function sendCommunityServiceContractEmail(workerEmail, payload) {
  const sendGridKey = process.env.SENDGRID_API_KEY;
  const fromEmail = process.env.SENDGRID_FROM_EMAIL;
  if (!sendGridKey || !fromEmail) {
    console.log("Community service contract email skipped: missing SendGrid config");
    return { attempted: false, accepted: false, skipped: true, reason: "missing_sendgrid_config" };
  }

  const toWorker = asTrimmedString(workerEmail);
  const adminCopyEmail = asTrimmedString(process.env.COMMUNITY_SERVICE_CONTRACT_COPY_EMAIL || "david@carcab.org");
  const recipients = [...new Set([toWorker, adminCopyEmail].filter(Boolean))];
  if (!recipients.length) {
    return { attempted: false, accepted: false, skipped: true, reason: "missing_recipients" };
  }

  const sgMail = require("@sendgrid/mail");
  sgMail.setApiKey(sendGridKey);

  const subject = `Car Cab Org Community Service Contract - ${payload.workerName}`;
  await sgMail.send({
    to: recipients,
    from: fromEmail,
    subject,
    text:
      `Worker: ${payload.workerName}\n` +
      `Email: ${payload.workerEmail}\n` +
      `Phone: ${payload.workerPhone || "N/A"}\n` +
      `Signed Name: ${payload.contract.signedName}\n` +
      `Signed At: ${payload.contract.signedAtIso}\n` +
      `Contract Version: ${payload.contract.version}\n` +
      `Liability Statement: ${payload.contract.liabilityStatement}\n\n` +
      `Home Address: ${payload.homeAddress}\n` +
      `Driver License Address: ${payload.documents.driversLicense.addressOnDocument}\n` +
      `Insurance Address: ${payload.documents.insurance.addressOnDocument}\n` +
      `Registration Address: ${payload.documents.registration.addressOnDocument}\n\n` +
      `Drivers License Document: ${payload.documents.driversLicense.documentUrl}\n` +
      `Insurance Document: ${payload.documents.insurance.documentUrl}\n` +
      `Registration Document: ${payload.documents.registration.documentUrl}\n`,
  });

  return {
    attempted: true,
    accepted: true,
    recipients,
    subject,
  };
}

function generateCourtAccessCode() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let code = "";
  for (let i = 0; i < 8; i++) code += chars[Math.floor(Math.random() * chars.length)];
  return code;
}

function hashCourtAccessCode(code) {
  const normalized = asTrimmedString(code).toUpperCase();
  return crypto.createHash("sha256").update(normalized).digest("hex");
}

function createAdminSignatureToken(actor, payload) {
  const serialized = JSON.stringify(payload || {});
  const raw = `${asTrimmedString(actor)}|${serialized}`;
  return crypto.createHash("sha256").update(raw).digest("hex").slice(0, 24).toUpperCase();
}

function csvEscape(value) {
  const text = String(value === undefined || value === null ? "" : value);
  if (/[",\n]/.test(text)) return `"${text.replace(/"/g, '""')}"`;
  return text;
}

function buildCommunityServiceHoursSummary(shifts, sentenceHoursOrdered = 0) {
  const totalTrackedSeconds = shifts.reduce(
    (sum, item) => sum + Math.max(0, Math.floor(toSafeNumber(item.totalTrackedSeconds, 0))),
    0
  );

  return {
    shiftCount: shifts.length,
    totalTrackedSeconds,
    totalTrackedMinutes: Math.floor(totalTrackedSeconds / 60),
    totalTrackedHours: Number((totalTrackedSeconds / 3600).toFixed(2)),
    sentenceHoursOrdered: Math.max(0, toSafeNumber(sentenceHoursOrdered, 0)),
    remainingHours: Math.max(
      0,
      Number((Math.max(0, toSafeNumber(sentenceHoursOrdered, 0)) - totalTrackedSeconds / 3600).toFixed(2))
    ),
  };
}

function buildCommunityServiceShiftCsv(worker, shifts, signedBy, signedAtIso, signatureToken) {
  const rows = [
    ["Worker Name", worker.workerName || ""],
    ["Worker Email", worker.workerEmail || ""],
    ["Court Name", worker.courtName || ""],
    ["Court Case Number", worker.courtCaseNumber || ""],
    ["Signed By Admin", signedBy || ""],
    ["Signed At", signedAtIso || ""],
    ["Signature Token", signatureToken || ""],
    [],
    [
      "Shift ID",
      "Role",
      "Status",
      "Checked In",
      "Checked Out",
      "Hours",
      "Vehicle",
      "Case Number",
      "Court",
    ],
  ];

  for (const shift of shifts) {
    rows.push([
      shift.id,
      shift.role || "",
      shift.status || "",
      shift.checkedInAtIso || "",
      shift.checkedOutAtIso || "",
      Number((toSafeNumber(shift.totalTrackedSeconds, 0) / 3600).toFixed(2)),
      shift.assignedVehicleLabel || "",
      shift.courtCaseNumber || "",
      shift.courtName || "",
    ]);
  }

  return rows.map((row) => row.map(csvEscape).join(",")).join("\n");
}

async function buildCommunityServiceWorkerReport(workerId, actor) {
  const db = ensureFirebaseAdmin();
  const workerSnap = await getRequiredDoc("communityServiceWorkers", workerId, "community_service_worker_not_found");
  const worker = serializeFirestoreValue(workerSnap.data() || {});
  const shiftsSnap = await db.collection("communityServiceShifts").where("userId", "==", workerId).get();
  const shifts = sortRecordsDescending(
    shiftsSnap.docs.map((doc) => normalizeCommunityServiceShiftRecord(doc.id, doc.data() || {}))
  );

  const summary = buildCommunityServiceHoursSummary(shifts, worker.sentenceHoursOrdered);
  const signedAtIso = getIsoNow();
  const signaturePayload = {
    workerId,
    signedAtIso,
    totalTrackedSeconds: summary.totalTrackedSeconds,
    shiftCount: summary.shiftCount,
    sentenceHoursOrdered: summary.sentenceHoursOrdered,
  };
  const signatureToken = createAdminSignatureToken(actor, signaturePayload);

  return {
    workerId,
    worker,
    summary,
    shifts,
    signedBy: actor,
    signedAtIso,
    signatureToken,
  };
}

function buildCommunityServiceReportHtml(report) {
  const worker = report.worker || {};
  const rows = report.shifts
    .map(
      (shift) =>
        `<tr><td>${shift.id}</td><td>${shift.role || ""}</td><td>${shift.status || ""}</td><td>${shift.checkedInAtIso || ""}</td><td>${shift.checkedOutAtIso || ""}</td><td>${Number((toSafeNumber(shift.totalTrackedSeconds, 0) / 3600).toFixed(2))}</td></tr>`
    )
    .join("");

  return (
    "<!doctype html><html><head><meta charset=\"utf-8\"/>" +
    "<title>Community Service Report</title>" +
    "<style>body{font-family:Arial,sans-serif;padding:20px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #999;padding:8px;font-size:12px}h1,h2{margin:0 0 10px 0}</style>" +
    "</head><body>" +
    `<h1>Car Cab Org Community Service Work Record</h1>` +
    `<p>Worker: ${worker.workerName || ""} (${worker.workerEmail || ""})</p>` +
    `<p>Court: ${worker.courtName || ""} | Case: ${worker.courtCaseNumber || ""}</p>` +
    `<p>Total Hours Worked: ${report.summary.totalTrackedHours} | Ordered Hours: ${report.summary.sentenceHoursOrdered} | Remaining: ${report.summary.remainingHours}</p>` +
    "<h2>Shift Log</h2>" +
    "<table><thead><tr><th>Shift ID</th><th>Role</th><th>Status</th><th>Check-In</th><th>Check-Out</th><th>Hours</th></tr></thead><tbody>" +
    rows +
    "</tbody></table>" +
    `<p>Signed by Admin: ${report.signedBy}</p>` +
    `<p>Signed at: ${report.signedAtIso}</p>` +
    `<p>Signature Token: ${report.signatureToken}</p>` +
    "</body></html>"
  );
}

function normalizeCourtEmail(value) {
  return normalizeEmail(value);
}

function getCourtLookupAllowedEmailDomains() {
  const configured = parseEnvList("COURT_LOOKUP_ALLOWED_EMAIL_DOMAINS")
    .map((entry) => normalizeEmail(entry).replace(/^@/, ""))
    .filter(Boolean);

  if (configured.length) return configured;

  // Safe default: require government-style court domains when env is not set.
  return ["gov"];
}

function getCourtLookupAllowedEmails() {
  return parseEnvList("COURT_LOOKUP_ALLOWED_EMAILS").map(normalizeCourtEmail).filter(Boolean);
}

function isAllowedCourtEmail(email) {
  const normalized = normalizeCourtEmail(email);
  if (!normalized || !normalized.includes("@")) return false;

  const allowedEmails = getCourtLookupAllowedEmails();
  if (allowedEmails.includes(normalized)) return true;

  const domain = normalized.split("@")[1] || "";
  const allowedDomains = getCourtLookupAllowedEmailDomains();
  return allowedDomains.some((allowed) => domain === allowed || domain.endsWith(`.${allowed}`));
}

function generateSixDigitCode() {
  const n = crypto.randomInt(0, 1000000);
  return String(n).padStart(6, "0");
}

function hashVerificationCode(value) {
  return crypto.createHash("sha256").update(asTrimmedString(value)).digest("hex");
}

function isCourtLookupOtpRequired() {
  const raw = asTrimmedString(process.env.COURT_LOOKUP_REQUIRE_OTP).toLowerCase();
  if (!raw) return true;
  return !["false", "0", "off", "no"].includes(raw);
}

function getCourtLookupToken(req) {
  return (
    asTrimmedString(readRequestHeader(req, "x-court-access-token")) ||
    asTrimmedString(req.query?.accessToken) ||
    asTrimmedString(req.query?.courtAccessToken)
  );
}

async function validateCourtLookupToken(caseId, token) {
  if (!token) return { ok: false, error: "court_access_token_missing" };
  const db = ensureFirebaseAdmin();
  const snap = await db.collection("courtLookupSessions").doc(token).get();
  if (!snap.exists) return { ok: false, error: "court_access_token_invalid" };

  const data = snap.data() || {};
  const expiresAtIso = asTrimmedString(data.expiresAtIso);
  const expiresAtMs = Date.parse(expiresAtIso);
  if (!Number.isFinite(expiresAtMs) || expiresAtMs < Date.now()) {
    return { ok: false, error: "court_access_token_expired" };
  }

  if (asTrimmedString(data.caseId) !== asTrimmedString(caseId)) {
    return { ok: false, error: "court_access_token_case_mismatch" };
  }

  if (asTrimmedString(data.authMethod) !== "email_otp") {
    return { ok: false, error: "court_access_token_auth_method_invalid" };
  }

  return { ok: true, session: data };
}

function buildPrintableDailyComplianceCalendar(caseId, items) {
  const lines = [];
  lines.push(`Car Cab Org Daily Compliance Calendar`);
  lines.push(`Case ID: ${caseId}`);
  lines.push(`Generated: ${getIsoNow()}`);
  lines.push("");

  for (const entry of items) {
    const worker = entry.worker || {};
    lines.push(`Worker: ${worker.workerName || "N/A"} (${worker.workerEmail || "N/A"})`);
    lines.push(`Court: ${worker.courtName || "N/A"} | Status: ${worker.status || "N/A"}`);
    lines.push("Date       | Community Service Hrs | DUI Class Hrs | Total Hrs | Activity");
    lines.push("-----------|------------------------|---------------|-----------|---------");

    for (const row of entry.dailyTracking || []) {
      const activity = row.didAnyRequiredActivity ? "YES" : "NO";
      lines.push(
        `${row.date} | ${String(row.communityServiceHours).padEnd(22, " ")} | ${String(row.duiClassHours).padEnd(13, " ")} | ${String(row.totalHours).padEnd(9, " ")} | ${activity}`
      );
    }

    lines.push("");
  }

  return lines.join("\n");
}

function getUtcDateKey(input) {
  const date = input instanceof Date ? input : new Date(input);
  if (!Number.isFinite(date.getTime())) return null;
  return date.toISOString().slice(0, 10);
}

function buildUtcDateRangeKeys(fromIso, toIso) {
  const start = new Date(fromIso);
  const end = new Date(toIso);
  if (!Number.isFinite(start.getTime()) || !Number.isFinite(end.getTime()) || start > end) return [];

  const keys = [];
  const cursor = new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), start.getUTCDate()));
  const endDay = new Date(Date.UTC(end.getUTCFullYear(), end.getUTCMonth(), end.getUTCDate()));

  while (cursor <= endDay) {
    keys.push(cursor.toISOString().slice(0, 10));
    cursor.setUTCDate(cursor.getUTCDate() + 1);
  }

  return keys;
}

function buildCommunityServiceDailyTotals(shifts, fromIso, toIso) {
  const totals = {};

  for (const shift of shifts) {
    const sessions = Array.isArray(shift.sessions) ? shift.sessions : [];
    for (const session of sessions) {
      const key = getUtcDateKey(session.checkedInAtIso || session.lastSeenAtIso || session.checkedOutAtIso);
      if (!key) continue;
      const seconds = Math.max(0, Math.floor(toSafeNumber(session.durationSeconds, 0)));
      totals[key] = (totals[key] || 0) + seconds;
    }

    const active = isPlainObject(shift.activeSession) ? shift.activeSession : null;
    if (active?.checkedInAtIso && !active?.checkedOutAtIso) {
      const key = getUtcDateKey(active.checkedInAtIso || active.lastSeenAtIso);
      if (key) {
        const seconds = Math.max(0, Math.floor((Date.now() - Date.parse(active.checkedInAtIso)) / 1000));
        totals[key] = (totals[key] || 0) + seconds;
      }
    }
  }

  const rows = [];
  for (const key of buildUtcDateRangeKeys(fromIso, toIso)) {
    const seconds = totals[key] || 0;
    rows.push({
      date: key,
      communityServiceSeconds: seconds,
      communityServiceHours: Number((seconds / 3600).toFixed(2)),
      didCommunityService: seconds > 0,
    });
  }

  return rows;
}

function buildDuiDailyTotals(attendanceItems, fromIso, toIso) {
  const totals = {};

  for (const attendance of attendanceItems) {
    const sessions = Array.isArray(attendance.sessions) ? attendance.sessions : [];
    for (const session of sessions) {
      const key = getUtcDateKey(session.checkedInAtIso || session.lastSeenAtIso || session.checkedOutAtIso);
      if (!key) continue;
      const seconds = Math.max(0, Math.floor(toSafeNumber(session.durationSeconds, 0)));
      totals[key] = (totals[key] || 0) + seconds;
    }

    const active = isPlainObject(attendance.activeSession) ? attendance.activeSession : null;
    if (active?.checkedInAtIso && !active?.checkedOutAtIso) {
      const key = getUtcDateKey(active.checkedInAtIso || active.lastSeenAtIso);
      if (key) {
        const seconds = Math.max(0, Math.floor((Date.now() - Date.parse(active.checkedInAtIso)) / 1000));
        totals[key] = (totals[key] || 0) + seconds;
      }
    }
  }

  const rows = [];
  for (const key of buildUtcDateRangeKeys(fromIso, toIso)) {
    const seconds = totals[key] || 0;
    rows.push({
      date: key,
      duiClassSeconds: seconds,
      duiClassHours: Number((seconds / 3600).toFixed(2)),
      didDuiClass: seconds > 0,
    });
  }

  return rows;
}

async function buildCourtCaseTrackingResponse(workerDoc, options = {}) {
  const db = ensureFirebaseAdmin();
  const workerId = workerDoc.id;
  const workerData = serializeFirestoreValue(workerDoc.data() || {});

  const toIso =
    toIsoOrNull(options.toIso) ||
    new Date(Date.UTC(new Date().getUTCFullYear(), new Date().getUTCMonth(), new Date().getUTCDate(), 23, 59, 59, 999)).toISOString();
  const days = Math.max(1, Math.min(365, Math.floor(toSafeNumber(options.days, 31))));
  const fromIso = toIsoOrNull(options.fromIso) || new Date(Date.parse(toIso) - (days - 1) * 24 * 60 * 60 * 1000).toISOString();

  const [shiftsSnap, attendanceSnap] = await Promise.all([
    db.collection("communityServiceShifts").where("userId", "==", workerId).get(),
    db.collection("duiClassAttendance").where("userId", "==", workerId).get(),
  ]);

  const shifts = sortRecordsDescending(
    shiftsSnap.docs.map((doc) => normalizeCommunityServiceShiftRecord(doc.id, doc.data() || {}))
  );
  const duiAttendanceItems = sortRecordsDescending(
    attendanceSnap.docs.map((doc) => normalizeDuiAttendanceRecord(doc.id, doc.data() || {}))
  );

  const communitySummary = buildCommunityServiceHoursSummary(shifts, workerData.sentenceHoursOrdered || 0);
  const duiTrackedSeconds = duiAttendanceItems.reduce(
    (sum, item) => sum + Math.max(0, Math.floor(toSafeNumber(item.totalTrackedSeconds, 0))),
    0
  );

  const communityDaily = buildCommunityServiceDailyTotals(shifts, fromIso, toIso);
  const duiDaily = buildDuiDailyTotals(duiAttendanceItems, fromIso, toIso);
  const byDate = new Map();
  for (const row of communityDaily) byDate.set(row.date, { ...row, duiClassSeconds: 0, duiClassHours: 0, didDuiClass: false });
  for (const row of duiDaily) {
    const current = byDate.get(row.date) || { date: row.date, communityServiceSeconds: 0, communityServiceHours: 0, didCommunityService: false };
    byDate.set(row.date, {
      ...current,
      duiClassSeconds: row.duiClassSeconds,
      duiClassHours: row.duiClassHours,
      didDuiClass: row.didDuiClass,
    });
  }

  const dailyTracking = [...byDate.values()].sort((a, b) => (a.date < b.date ? -1 : 1)).map((row) => ({
    ...row,
    totalSeconds: row.communityServiceSeconds + row.duiClassSeconds,
    totalHours: Number(((row.communityServiceSeconds + row.duiClassSeconds) / 3600).toFixed(2)),
    didAnyRequiredActivity: row.didCommunityService || row.didDuiClass,
  }));

  return {
    worker: {
      workerId,
      workerName: asTrimmedString(workerData.workerName),
      workerEmail: asTrimmedString(workerData.workerEmail),
      courtCaseNumber: asTrimmedString(workerData.courtCaseNumber),
      courtName: asTrimmedString(workerData.courtName),
      status: asTrimmedString(workerData.status),
      sentenceHoursOrdered: Math.max(0, toSafeNumber(workerData.sentenceHoursOrdered, 0)),
      contractSignedAtIso: asTrimmedString(workerData.contract?.signedAtIso) || null,
      contractVersion: asTrimmedString(workerData.contract?.version) || null,
    },
    range: {
      fromIso,
      toIso,
      days,
    },
    summary: {
      communityService: communitySummary,
      duiClass: {
        attendanceRecordCount: duiAttendanceItems.length,
        totalTrackedSeconds: duiTrackedSeconds,
        totalTrackedMinutes: Math.floor(duiTrackedSeconds / 60),
        totalTrackedHours: Number((duiTrackedSeconds / 3600).toFixed(2)),
        certificateEligibleClasses: duiAttendanceItems.filter((item) => item.certificateEligible).length,
      },
      combined: {
        totalTrackedSeconds: communitySummary.totalTrackedSeconds + duiTrackedSeconds,
        totalTrackedHours: Number(((communitySummary.totalTrackedSeconds + duiTrackedSeconds) / 3600).toFixed(2)),
      },
    },
    dailyTracking,
    communityServiceShifts: shifts,
    duiClassAttendance: duiAttendanceItems,
  };
}

function sanitizeDuiClassPayload(body) {
  const source = isPlainObject(body?.classData) ? body.classData : isPlainObject(body) ? body : {};
  const deliveryMode = asTrimmedString(source.deliveryMode || "hybrid").toLowerCase();
  const normalizedDeliveryMode = ["in_person", "online", "hybrid"].includes(deliveryMode) ? deliveryMode : "hybrid";
  const locationCoordinate = normalizeCoordinate(source.location?.coordinate || source.coordinate);

  return {
    title: asTrimmedString(source.title) || "DUI Class",
    description:
      asTrimmedString(source.description) ||
      "Court-support DUI education session included at no additional tuition for active 12-month members.",
    status: asTrimmedString(source.status || "scheduled").toLowerCase() || "scheduled",
    deliveryMode: normalizedDeliveryMode,
    startsAtIso: toIsoOrNull(source.startsAtIso) || getIsoNow(),
    endsAtIso: toIsoOrNull(source.endsAtIso) || null,
    requiredAttendanceMinutes: Math.max(
      15,
      Math.floor(toSafeNumber(source.requiredAttendanceMinutes || source.durationMinutes, 60))
    ),
    location: {
      name: asTrimmedString(source.location?.name || source.locationName) || null,
      address: asTrimmedString(source.location?.address || source.locationAddress) || null,
      coordinate: locationCoordinate,
      geoFenceRadiusMeters: Math.max(
        25,
        Math.floor(toSafeNumber(source.location?.geoFenceRadiusMeters || source.geoFenceRadiusMeters, 100))
      ),
    },
    onlineMeeting: {
      platform: asTrimmedString(source.onlineMeeting?.platform || source.onlinePlatform) || null,
      joinUrl: asTrimmedString(source.onlineMeeting?.joinUrl || source.onlineJoinUrl) || null,
      instructions: asTrimmedString(source.onlineMeeting?.instructions || source.onlineInstructions) || null,
    },
    attendancePolicy: {
      allowOnline: source.attendancePolicy?.allowOnline !== false,
      allowInPerson: source.attendancePolicy?.allowInPerson !== false,
      requireGpsEvidence: source.attendancePolicy?.requireGpsEvidence !== false,
      heartbeatMinutes: Math.max(1, Math.floor(toSafeNumber(source.attendancePolicy?.heartbeatMinutes, 5))),
    },
    membershipRequirement: {
      activeMembershipRequired: true,
      minimumContractMonths: Math.max(
        12,
        Math.floor(toSafeNumber(source.membershipRequirement?.minimumContractMonths, 12))
      ),
    },
    certification: {
      title: asTrimmedString(source.certification?.title) || "Certification of Attendance",
      issuer: asTrimmedString(source.certification?.issuer) || "Car Cab Org",
      notes:
        asTrimmedString(source.certification?.notes) ||
        "Attendance must be supported by retained sign-in, time, and GPS or online evidence.",
    },
  };
}

function buildAttendanceSample(body, phase) {
  const attendanceMode = asTrimmedString(body?.attendanceMode || body?.mode || "in_person").toLowerCase() || "in_person";
  const coordinate = normalizeCoordinate(body?.coordinate || body?.currentLocation || body?.location);
  const accuracyMeters = toSafeNumber(body?.accuracyMeters || body?.location?.accuracy || body?.accuracy, 0);

  return {
    phase,
    capturedAtIso: getIsoNow(),
    attendanceMode,
    coordinate,
    accuracyMeters: accuracyMeters > 0 ? accuracyMeters : null,
    locationLabel: asTrimmedString(body?.locationLabel || body?.address) || null,
    source: asTrimmedString(body?.source) || "mobile_app",
    onlineProof: isPlainObject(body?.onlineProof) ? serializeFirestoreValue(body.onlineProof) : null,
  };
}

function limitEvidenceSamples(items, max = 60) {
  return Array.isArray(items) ? items.slice(Math.max(0, items.length - max)) : [];
}

function buildDuiAttendanceDocId(classId, userId) {
  return `${asTrimmedString(classId)}__${asTrimmedString(userId)}`.replace(/[^a-z0-9_-]/gi, "_");
}

function isAttendanceModeAllowed(classData, attendanceMode) {
  const mode = asTrimmedString(attendanceMode || "in_person").toLowerCase() || "in_person";
  const deliveryMode = asTrimmedString(classData?.deliveryMode || "hybrid").toLowerCase() || "hybrid";
  const allowOnline = classData?.attendancePolicy?.allowOnline !== false;
  const allowInPerson = classData?.attendancePolicy?.allowInPerson !== false;

  if (mode === "online") {
    return allowOnline && ["online", "hybrid"].includes(deliveryMode);
  }

  return allowInPerson && ["in_person", "hybrid"].includes(deliveryMode);
}

async function getDuiClassContext(userId, classId) {
  const db = ensureFirebaseAdmin();
  const [classSnap, customerSnap] = await Promise.all([
    getRequiredDoc("duiClasses", classId, "dui_class_not_found"),
    db.collection("customerCompliance").doc(userId).get(),
  ]);

  const classData = classSnap.data() || {};
  const customerData = customerSnap.exists ? customerSnap.data() || {} : {};
  const eligibility = evaluateDuiClassEligibility(customerData);

  return {
    db,
    classSnap,
    classData,
    customerSnap,
    customerData,
    eligibility,
  };
}

async function refreshDuiClassStats(classId) {
  const db = ensureFirebaseAdmin();
  const attendanceSnap = await db.collection("duiClassAttendance").where("classId", "==", classId).get();
  const participants = attendanceSnap.docs.map((doc) => normalizeDuiAttendanceRecord(doc.id, doc.data() || {}));

  const stats = {
    participantCount: participants.length,
    activeParticipantCount: participants.filter((item) => item.lastStatus === "checked_in").length,
    completedParticipantCount: participants.filter((item) => item.totalTrackedSeconds > 0).length,
    certificateEligibleCount: participants.filter((item) => item.certificateEligible).length,
    updatedAtIso: getIsoNow(),
  };

  await db.collection("duiClasses").doc(classId).set(
    {
      stats,
      updatedAtIso: getIsoNow(),
    },
    { merge: true }
  );

  return stats;
}

function sortRecordsDescending(records) {
  return [...records].sort((left, right) => {
    const rightTs = getSortTimestamp(right.raw || right, ["updatedAtIso", "updatedAt", "createdAtIso", "createdAt"]);
    const leftTs = getSortTimestamp(left.raw || left, ["updatedAtIso", "updatedAt", "createdAtIso", "createdAt"]);
    return rightTs - leftTs;
  });
}

function extractUpdatePayload(body) {
  if (isPlainObject(body?.updates)) return body.updates;
  if (isPlainObject(body?.patch)) return body.patch;
  if (isPlainObject(body)) {
    const clone = { ...body };
    delete clone.adminUser;
    delete clone.action;
    delete clone.note;
    delete clone.reason;
    delete clone.driverId;
    delete clone.driverName;
    delete clone.driverNumber;
    delete clone.driverProfilePhotoUrl;
    delete clone.driverVehicleLabel;
    delete clone.driverVehicle;
    delete clone.customerId;
    delete clone.sendReceipt;
    delete clone.chargeCustomer;
    delete clone.chargeAmount;
    delete clone.currency;
    delete clone.markAssignedDriverAvailable;
    return clone;
  }

  return null;
}

function createAdminControlUpdate(actor, action, note) {
  const nowIso = getIsoNow();
  return {
    updatedAtIso: nowIso,
    adminControl: {
      lastAction: action,
      lastActionBy: actor,
      lastActionAtIso: nowIso,
      note: note || null,
    },
  };
}

async function getRequiredDoc(collectionName, documentId, missingError) {
  const db = ensureFirebaseAdmin();
  const snapshot = await db.collection(collectionName).doc(documentId).get();
  if (!snapshot.exists) {
    const error = new Error(missingError);
    error.statusCode = 404;
    throw error;
  }

  return snapshot;
}

async function applyRetrievalAdminAction(retrievalId, action, body, actor) {
  const db = ensureFirebaseAdmin();
  const retrievalSnap = await getRequiredDoc("retrieval", retrievalId, "retrieval_not_found");
  const retrievalData = retrievalSnap.data() || {};
  const note = asTrimmedString(body?.note || body?.reason || body?.adminReason) || null;
  const baseUpdate = createAdminControlUpdate(actor, action, note);
  const requestedUpdates = extractUpdatePayload(body);
  const retrievalRef = retrievalSnap.ref;
  const batch = db.batch();
  let update = { ...baseUpdate };

  if (requestedUpdates && !isPlainObject(requestedUpdates)) {
    const error = new Error("updates_must_be_object");
    error.statusCode = 400;
    throw error;
  }

  switch (action) {
    case "monitor":
    case "mark_review":
      update = {
        ...update,
        adminReviewRequired: true,
      };
      break;
    case "hold":
      update = {
        ...update,
        status: "admin_hold",
        adminReviewRequired: true,
        adminHold: {
          active: true,
          reason: note || "admin_hold",
          updatedAtIso: getIsoNow(),
        },
      };
      break;
    case "release":
      update = {
        ...update,
        adminReviewRequired: false,
        adminHold: {
          active: false,
          reason: note || null,
          updatedAtIso: getIsoNow(),
        },
      };
      break;
    case "divert":
      update = {
        ...update,
        adminReviewRequired: true,
        detour: {
          ...(serializeFirestoreValue(retrievalData.detour) || {}),
          status: "diverted",
          approvedByAdmin: true,
          reason: note || "admin_diverted",
          updatedAtIso: getIsoNow(),
        },
      };
      break;
    case "resume":
      update = {
        ...update,
        adminReviewRequired: false,
        detour: {
          ...(serializeFirestoreValue(retrievalData.detour) || {}),
          status: "active",
          resumedByAdmin: true,
          reason: note || null,
          updatedAtIso: getIsoNow(),
        },
      };
      break;
    case "violence_hold":
      update = {
        ...update,
        status: "violence_hold",
        adminReviewRequired: true,
        safety: {
          ...(serializeFirestoreValue(retrievalData.safety) || {}),
          violenceHoldActive: true,
          updatedAtIso: getIsoNow(),
          reason: note || "violence_hold",
        },
      };
      break;
    case "cancel":
      update = {
        ...update,
        status: "cancelled",
        cancelledAtIso: getIsoNow(),
        adminOverride: {
          ...(serializeFirestoreValue(retrievalData.adminOverride) || {}),
          cancelledByAdmin: true,
          reason: note || "cancelled_by_admin",
          updatedAtIso: getIsoNow(),
        },
      };
      break;
    case "complete":
    case "waive_charge": {
      const chargeResult = body?.chargeCustomer
        ? await chargeRetrievalPayment({
            ...serializeFirestoreValue(retrievalData),
            ...body,
            retrievalId,
          })
        : null;

      update = {
        ...update,
        status: "completed",
        completedAtIso: getIsoNow(),
        chargeStatus:
          action === "waive_charge"
            ? "waived"
            : chargeResult?.succeeded
              ? "charged"
              : chargeResult?.attempted
                ? "charge_failed"
                : retrievalData.chargeStatus || "pending",
        adminOverride: {
          ...(serializeFirestoreValue(retrievalData.adminOverride) || {}),
          completedByAdmin: true,
          reason: note || (action === "waive_charge" ? "charge_waived" : "completed_by_admin"),
          chargeWaived: action === "waive_charge",
          chargeResult,
          updatedAtIso: getIsoNow(),
        },
      };

      if (body?.markAssignedDriverAvailable !== false && retrievalData.assignedDriverId) {
        batch.set(
          db.collection("drivers").doc(String(retrievalData.assignedDriverId)),
          {
            availability: {
              isAvailable: true,
              updatedAtIso: getIsoNow(),
            },
            updatedAtIso: getIsoNow(),
          },
          { merge: true }
        );
      }
      break;
    }
    case "reassign": {
      const nextDriverId = asTrimmedString(body?.driverId);
      if (!nextDriverId) {
        const error = new Error("driverId is required for reassign");
        error.statusCode = 400;
        throw error;
      }

      const nextDriverSnap = await getRequiredDoc("drivers", nextDriverId, "driver_not_found");
      const nextDriver = nextDriverSnap.data() || {};
      const nextDriverNumber =
        asTrimmedString(body?.driverNumber) ||
        asTrimmedString(nextDriver.employeeDriverNumber || nextDriver.driverNumber) ||
        null;

      update = {
        ...update,
        assignedDriverId: nextDriverId,
        assignedDriverName: asTrimmedString(body?.driverName) || asTrimmedString(nextDriver.name) || null,
        assignedDriverNumber: nextDriverNumber,
        assignedDriverProfilePhotoUrl:
          normalizeProfilePhotoUrl(body?.driverProfilePhotoUrl) || normalizeProfilePhotoUrl(nextDriver.profilePhotoUrl) || null,
        driverVehicleLabel:
          asTrimmedString(body?.driverVehicleLabel || body?.driverVehicle) ||
          asTrimmedString(nextDriver.vehicleLabel || nextDriver.vehicle) ||
          null,
        adminReviewRequired: true,
      };

      batch.set(
        nextDriverSnap.ref,
        {
          availability: {
            isAvailable: false,
            updatedAtIso: getIsoNow(),
          },
          updatedAtIso: getIsoNow(),
        },
        { merge: true }
      );

      const previousDriverId = asTrimmedString(retrievalData.assignedDriverId);
      if (previousDriverId && previousDriverId !== nextDriverId) {
        batch.set(
          db.collection("drivers").doc(previousDriverId),
          {
            availability: {
              isAvailable: true,
              updatedAtIso: getIsoNow(),
            },
            updatedAtIso: getIsoNow(),
          },
          { merge: true }
        );
      }
      break;
    }
    default: {
      const error = new Error("unsupported_retrieval_action");
      error.statusCode = 400;
      throw error;
    }
  }

  batch.set(retrievalRef, requestedUpdates ? { ...update, ...requestedUpdates } : update, { merge: true });
  await batch.commit();

  const updatedSnap = await retrievalRef.get();
  return normalizeRetrievalRecord(retrievalId, updatedSnap.data() || {});
}

async function applyDriverAdminAction(driverId, action, body, actor) {
  const driverSnap = await getRequiredDoc("drivers", driverId, "driver_not_found");
  const driverData = driverSnap.data() || {};
  const note = asTrimmedString(body?.note || body?.reason || body?.adminReason) || null;
  const update = createAdminControlUpdate(actor, action, note);
  const nowIso = getIsoNow();
  let employeeDriverNumber = asTrimmedString(driverData.employeeDriverNumber || driverData.driverNumber) || null;
  let actionUpdate = { ...update };

  switch (action) {
    case "clear_background":
      if (!employeeDriverNumber) {
        employeeDriverNumber = await issueDriverEmployeeNumber();
      }
      actionUpdate = {
        ...actionUpdate,
        backgroundCheck: {
          ...(serializeFirestoreValue(driverData.backgroundCheck) || {}),
          status: "cleared",
          completedAtIso: nowIso,
          deniedReasons: [],
          updatedAtIso: nowIso,
        },
        eligibility: {
          driverApproved: true,
          deniedAsDriver: false,
          denialReasons: [],
          updatedAtIso: nowIso,
        },
        onboarding: {
          ...(serializeFirestoreValue(driverData.onboarding) || {}),
          status: "cleared",
          updatedAtIso: nowIso,
        },
        employeeDriverNumber,
        driverNumber: employeeDriverNumber,
      };
      break;
    case "hold":
      actionUpdate = {
        ...actionUpdate,
        backgroundCheck: {
          ...(serializeFirestoreValue(driverData.backgroundCheck) || {}),
          status: "manual_review",
          deniedReasons: [],
          updatedAtIso: nowIso,
        },
        eligibility: {
          driverApproved: false,
          deniedAsDriver: false,
          denialReasons: [],
          updatedAtIso: nowIso,
        },
        availability: {
          isAvailable: false,
          updatedAtIso: nowIso,
        },
      };
      break;
    case "deny":
      actionUpdate = {
        ...actionUpdate,
        backgroundCheck: {
          ...(serializeFirestoreValue(driverData.backgroundCheck) || {}),
          status: "denied",
          deniedReasons: note ? [note] : ["denied_by_admin"],
          completedAtIso: nowIso,
          updatedAtIso: nowIso,
        },
        eligibility: {
          driverApproved: false,
          deniedAsDriver: true,
          denialReasons: note ? [note] : ["denied_by_admin"],
          updatedAtIso: nowIso,
        },
        availability: {
          isAvailable: false,
          updatedAtIso: nowIso,
        },
        active: false,
      };
      break;
    case "activate":
      actionUpdate = {
        ...actionUpdate,
        active: true,
      };
      break;
    case "deactivate":
      actionUpdate = {
        ...actionUpdate,
        active: false,
        availability: {
          isAvailable: false,
          updatedAtIso: nowIso,
        },
      };
      break;
    case "set_available":
      if (!driverData.eligibility?.driverApproved || driverData.eligibility?.deniedAsDriver || driverData.active === false) {
        const error = new Error("driver_must_be_active_and_cleared_before_available");
        error.statusCode = 400;
        throw error;
      }
      actionUpdate = {
        ...actionUpdate,
        availability: {
          isAvailable: true,
          updatedAtIso: nowIso,
        },
      };
      break;
    case "set_unavailable":
      actionUpdate = {
        ...actionUpdate,
        availability: {
          isAvailable: false,
          updatedAtIso: nowIso,
        },
      };
      break;
    default: {
      const error = new Error("unsupported_driver_action");
      error.statusCode = 400;
      throw error;
    }
  }

  await driverSnap.ref.set(actionUpdate, { merge: true });
  const updatedSnap = await driverSnap.ref.get();
  return normalizeDriverRecord(driverId, updatedSnap.data() || {});
}

async function applyCustomerAdminAction(customerId, action, body, actor) {
  const customerSnap = await getRequiredDoc("customerCompliance", customerId, "customer_not_found");
  const customerData = customerSnap.data() || {};
  const note = asTrimmedString(body?.note || body?.reason || body?.adminReason) || null;
  const nowIso = getIsoNow();
  let update = createAdminControlUpdate(actor, action, note);

  switch (action) {
    case "activate":
      update = {
        ...update,
        serviceStatus: "active",
        suspensionReason: null,
      };
      break;
    case "suspend":
      update = {
        ...update,
        serviceStatus: "suspended",
        suspensionReason: note || customerData.suspensionReason || "suspended_by_admin",
        membershipBillingContinuesWhenSuspended: true,
      };
      break;
    case "unsuspend":
      update = {
        ...update,
        serviceStatus: "active",
        suspensionReason: null,
      };
      break;
    case "hold_billing":
      update = {
        ...update,
        billingHold: {
          active: true,
          reason: note || "billing_hold",
          updatedAtIso: nowIso,
        },
      };
      break;
    case "release_billing":
      update = {
        ...update,
        billingHold: {
          active: false,
          reason: note || null,
          updatedAtIso: nowIso,
        },
      };
      break;
    case "flag_docs_review":
      update = {
        ...update,
        adminDocsReview: {
          active: true,
          reason: note || "review_requested",
          updatedAtIso: nowIso,
        },
      };
      break;
    case "clear_docs_review":
      update = {
        ...update,
        adminDocsReview: {
          active: false,
          reason: note || null,
          updatedAtIso: nowIso,
        },
      };
      break;
    default: {
      const error = new Error("unsupported_customer_action");
      error.statusCode = 400;
      throw error;
    }
  }

  await customerSnap.ref.set(update, { merge: true });
  const updatedSnap = await customerSnap.ref.get();
  return normalizeCustomerRecord(customerId, updatedSnap.data() || {});
}

async function listCollectionRecords(collectionName, normalizer) {
  const db = ensureFirebaseAdmin();
  const snapshot = await db.collection(collectionName).get();
  return sortRecordsDescending(snapshot.docs.map((doc) => normalizer(doc.id, doc.data() || {})));
}

function getSystemHealthSummary() {
  const twilioVerifySid = getEnvValue("TWILIO_VERIFY_SID", "TWILIO_VERIFY_SERVICE_SID");
  const twilioFromPhone = getEnvValue("TWILIO_FROM_NUMBER", "TWILIO_PHONE_NUMBER");

  return {
    firebaseAdmin: Boolean(firebaseAdminDb),
    stripe: Boolean(process.env.STRIPE_SECRET_KEY),
    twilioVerify: Boolean(process.env.TWILIO_ACCOUNT_SID && twilioVerifySid),
    twilioMessaging: Boolean(process.env.TWILIO_ACCOUNT_SID && (twilioFromPhone || process.env.TWILIO_MESSAGING_SERVICE_SID)),
    sendGrid: Boolean(process.env.SENDGRID_API_KEY && process.env.SENDGRID_FROM_EMAIL),
    backgroundCheckAutomation: Boolean(process.env.BACKGROUND_CHECK_PROVIDER_URL || process.env.BACKGROUND_CHECK_MODE),
    communityServiceComplianceAutomation: Boolean(firebaseAdminDb),
    adminTokenProtected: hasConfiguredAdminAllowlist(),
  };
}

function maskValueTail(value, visibleTail = 4) {
  const raw = asTrimmedString(value);
  if (!raw) return null;
  if (raw.length <= visibleTail) return "*".repeat(raw.length);
  return `${"*".repeat(Math.max(0, raw.length - visibleTail))}${raw.slice(-visibleTail)}`;
}

function toErrorMessage(error) {
  return asTrimmedString(error?.message || error) || "unknown_error";
}

async function runFirebaseDiagnostics() {
  if (!firebaseAdminDb) {
    return {
      configured: false,
      ok: false,
      error: "firebase_admin_unavailable",
    };
  }

  try {
    const [retrievalSnap, driversSnap, customersSnap] = await Promise.all([
      firebaseAdminDb.collection("retrieval").limit(1).get(),
      firebaseAdminDb.collection("drivers").limit(1).get(),
      firebaseAdminDb.collection("customerCompliance").limit(1).get(),
    ]);

    return {
      configured: true,
      ok: true,
      samples: {
        retrievalDocsVisible: retrievalSnap.size,
        driverDocsVisible: driversSnap.size,
        customerDocsVisible: customersSnap.size,
      },
    };
  } catch (error) {
    return {
      configured: true,
      ok: false,
      error: toErrorMessage(error),
    };
  }
}

async function runStripeDiagnostics() {
  if (!process.env.STRIPE_SECRET_KEY) {
    return {
      configured: false,
      ok: false,
      error: "stripe_secret_key_missing",
    };
  }

  try {
    const client = getStripeClient();
    const [account, balance] = await Promise.all([client.accounts.retrieve(), client.balance.retrieve()]);
    return {
      configured: true,
      ok: true,
      mode: account?.charges_enabled ? "live_or_enabled" : "restricted_or_test",
      accountIdTail: maskValueTail(account?.id, 6),
      availableBalanceEntries: Array.isArray(balance?.available) ? balance.available.length : 0,
    };
  } catch (error) {
    return {
      configured: true,
      ok: false,
      error: toErrorMessage(error),
    };
  }
}

async function runTwilioDiagnostics(options = {}) {
  const accountSid = asTrimmedString(process.env.TWILIO_ACCOUNT_SID);
  const authToken = asTrimmedString(process.env.TWILIO_AUTH_TOKEN);
  const verifySid = getEnvValue("TWILIO_VERIFY_SID", "TWILIO_VERIFY_SERVICE_SID");
  const fromPhone = getEnvValue("TWILIO_FROM_NUMBER", "TWILIO_PHONE_NUMBER");
  const messagingServiceSid = asTrimmedString(process.env.TWILIO_MESSAGING_SERVICE_SID);

  if (!accountSid || !authToken) {
    return {
      configured: false,
      ok: false,
      verifyConfigured: Boolean(verifySid),
      messagingConfigured: Boolean(fromPhone || messagingServiceSid),
      error: "twilio_credentials_missing",
    };
  }

  try {
    const twilio = require("twilio")(accountSid, authToken);
    const account = await twilio.api.accounts(accountSid).fetch();

    const result = {
      configured: true,
      ok: true,
      accountFriendlyName: account?.friendlyName || null,
      accountStatus: account?.status || null,
      accountSidTail: maskValueTail(accountSid, 6),
      verifyConfigured: Boolean(verifySid),
      messagingConfigured: Boolean(fromPhone || messagingServiceSid),
      verifyServiceStatus: null,
      liveMessageProbe: null,
    };

    if (verifySid) {
      try {
        const verifyService = await twilio.verify.v2.services(verifySid).fetch();
        result.verifyServiceStatus = verifyService?.status || "ok";
      } catch (verifyError) {
        result.verifyServiceStatus = `verify_probe_failed:${toErrorMessage(verifyError)}`;
      }
    }

    if (options.sendLiveMessages === true) {
      const testPhone = asTrimmedString(options.testPhone);
      if (testPhone && (fromPhone || messagingServiceSid)) {
        try {
          const createPayload = {
            to: testPhone,
            body: `Car Cab Org admin integration test ${new Date().toISOString()}`,
          };
          if (messagingServiceSid) {
            createPayload.messagingServiceSid = messagingServiceSid;
          } else {
            createPayload.from = fromPhone;
          }

          const created = await twilio.messages.create(createPayload);
          const finalStatus = await waitForTwilioFinalStatus(created.sid, 12000);
          result.liveMessageProbe = {
            attempted: true,
            sid: created.sid,
            initialStatus: created.status || null,
            finalStatus: finalStatus?.status || null,
            errorCode: finalStatus?.errorCode || null,
            errorMessage: finalStatus?.errorMessage || null,
          };
        } catch (messageError) {
          result.liveMessageProbe = {
            attempted: true,
            failed: true,
            error: toErrorMessage(messageError),
          };
          result.liveMessageWarning = "live_send_failed";
        }
      } else {
        result.liveMessageProbe = {
          attempted: false,
          reason: "missing_test_phone_or_sender",
        };
      }
    }

    return result;
  } catch (error) {
    return {
      configured: true,
      ok: false,
      verifyConfigured: Boolean(verifySid),
      messagingConfigured: Boolean(fromPhone || messagingServiceSid),
      error: toErrorMessage(error),
    };
  }
}

async function runSendGridDiagnostics(options = {}) {
  const key = asTrimmedString(process.env.SENDGRID_API_KEY);
  const fromEmail = asTrimmedString(process.env.SENDGRID_FROM_EMAIL);

  if (!key || !fromEmail) {
    return {
      configured: false,
      ok: false,
      error: "sendgrid_config_missing",
    };
  }

  const result = {
    configured: true,
    ok: true,
    fromEmail,
    profileEmail: null,
    liveEmailProbe: null,
  };

  try {
    const profileResponse = await fetch("https://api.sendgrid.com/v3/user/profile", {
      method: "GET",
      headers: {
        Authorization: `Bearer ${key}`,
      },
    });

    if (profileResponse.ok) {
      const profile = await profileResponse.json().catch(() => ({}));
      result.profileEmail = profile?.email || null;
    } else {
      result.ok = false;
      result.profileProbeError = `sendgrid_profile_probe_failed_${profileResponse.status}`;
    }
  } catch (error) {
    result.ok = false;
    result.profileProbeError = toErrorMessage(error);
  }

  if (options.sendLiveMessages === true) {
    const testEmail = asTrimmedString(options.testEmail);
    if (!testEmail) {
      result.liveEmailProbe = {
        attempted: false,
        reason: "missing_test_email",
      };
    } else {
      try {
        const sgMail = require("@sendgrid/mail");
        sgMail.setApiKey(key);
        const subject = `Car Cab Org admin integration test ${new Date().toISOString()}`;
        await sgMail.send({
          to: testEmail,
          from: fromEmail,
          subject,
          text: "This is a live SendGrid integration test from the admin control diagnostics endpoint.",
        });

        result.liveEmailProbe = {
          attempted: true,
          accepted: true,
          to: testEmail,
          subject,
        };
      } catch (error) {
        result.liveEmailProbe = {
          attempted: true,
          accepted: false,
          error: toErrorMessage(error),
        };
        result.liveEmailWarning = "live_send_failed";
      }
    }
  }

  return result;
}

function runRetrievalPipelineDiagnostics() {
  const sample = buildRetrievalIdentity({
    retrievalId: "diagnostic",
    customerName: "Test Customer",
    driverName: "Test Driver",
    customerProfilePhotoUrl: "https://example.com/customer.jpg",
    driverProfilePhotoUrl: "https://example.com/driver.jpg",
    customerPhone: "+14025550100",
    driverPhone: "+14025550101",
  });

  return {
    configured: true,
    ok: sample.missingProfilePhotos.length === 0,
    missingProfilePhotos: sample.missingProfilePhotos,
  };
}

async function runAdminSystemDiagnostics(options = {}) {
  const systemHealth = getSystemHealthSummary();
  const [firebase, stripe, twilio, sendGrid] = await Promise.all([
    runFirebaseDiagnostics(),
    runStripeDiagnostics(),
    runTwilioDiagnostics(options),
    runSendGridDiagnostics(options),
  ]);

  const retrievalPipeline = runRetrievalPipelineDiagnostics();

  const integrations = {
    firebase,
    stripe,
    twilio,
    sendGrid,
    retrievalPipeline,
  };

  const overallOk = Object.values(integrations).every((entry) => entry && entry.ok !== false);

  return {
    generatedAtIso: getIsoNow(),
    sendLiveMessages: Boolean(options.sendLiveMessages),
    systemHealth,
    integrations,
    overallOk,
  };
}

async function saveMembershipBillingProfile(metadata, session) {
  if (!firebaseAdminDb) return null;

  const customerId = String(metadata?.customerId || "").trim();
  if (!customerId) return null;

  const stripeCustomerId = session.customer || null;
  let defaultPaymentMethodId = null;

  try {
    const customerRef = firebaseAdminDb.collection("customerCompliance").doc(customerId);
    const existingSnap = await customerRef.get();
    const existingData = existingSnap.exists ? existingSnap.data() || {} : {};

    if (session.mode === "subscription" && session.subscription) {
      const subscription = await getStripeClient().subscriptions.retrieve(session.subscription, {
        expand: ["default_payment_method"],
      });

      defaultPaymentMethodId =
        subscription.default_payment_method?.id ||
        subscription.default_payment_method ||
        null;
    }

    if (!defaultPaymentMethodId && session.payment_intent) {
      const paymentIntent = await getStripeClient().paymentIntents.retrieve(session.payment_intent);
      defaultPaymentMethodId = paymentIntent.payment_method || null;
    }

    const membershipStartedAtIso =
      toIsoOrNull(existingData?.membershipProgram?.startedAtIso) ||
      getIsoNow();
    const cancellationLockedUntilIso =
      toIsoOrNull(existingData?.membershipProgram?.cancellationLockedUntilIso) ||
      addDaysToIso(membershipStartedAtIso, 365);

    await customerRef.set(
      {
        paymentProfile: {
          stripeCustomerId,
          membershipStripeCustomerId: stripeCustomerId,
          defaultPaymentMethodId,
          membershipDefaultPaymentMethodId: defaultPaymentMethodId,
          updatedAt: new Date().toISOString(),
        },
        membershipBilling: {
          stripeCustomerId,
          defaultPaymentMethodId,
          source: "stripe_checkout_membership",
          startedAtIso: membershipStartedAtIso,
          updatedAt: new Date().toISOString(),
        },
        membershipProgram: {
          active: true,
          contractMonths: 12,
          duiClassIncluded: true,
          startedAtIso: membershipStartedAtIso,
          cancellationLockedUntilIso,
          updatedAtIso: new Date().toISOString(),
        },
        updatedAt: new Date().toISOString(),
      },
      { merge: true }
    );

    return {
      customerId,
      stripeCustomerId,
      defaultPaymentMethodId,
    };
  } catch (error) {
    console.error("Failed to save membership billing profile:", error.message);
    return {
      customerId,
      stripeCustomerId,
      defaultPaymentMethodId,
      error: error.message,
    };
  }
}

async function chargeRetrievalPayment(payload) {
  if (!payload || !payload.chargeCustomer) {
    return {
      attempted: false,
      succeeded: false,
      skipped: true,
      reason: "charge_not_requested",
    };
  }

  const customerId = String(payload.customerId || "").trim();
  const customerEmail = String(payload.customerEmail || "").trim();
  if (!customerId) {
    if (!customerEmail) {
      return {
        attempted: false,
        succeeded: false,
        skipped: true,
        reason: "missing_customer_identity",
      };
    }
  }

  const amount = Math.round(Number(payload.chargeAmount || payload.totalCharge || 0) * 100);
  if (!Number.isFinite(amount) || amount <= 0) {
    return {
      attempted: false,
      succeeded: false,
      skipped: true,
      reason: "invalid_charge_amount",
    };
  }

  let paymentProfile = {
    stripeCustomerId: null,
    retrievalPaymentMethodId: null,
    membershipPaymentMethodId: null,
  };

  if (firebaseAdminDb && customerId) {
    const complianceSnap = await firebaseAdminDb.collection("customerCompliance").doc(customerId).get();
    if (complianceSnap.exists) {
      paymentProfile = getStripePaymentProfile(complianceSnap.data() || {});
    }
  }

  if (!paymentProfile.stripeCustomerId && customerEmail) {
    try {
      const customers = await getStripeClient().customers.list({ email: customerEmail, limit: 10 });
      const stripeCustomer = customers.data.find((item) => !item.deleted) || null;

      if (stripeCustomer) {
        paymentProfile.stripeCustomerId = stripeCustomer.id;
        paymentProfile.membershipPaymentMethodId =
          stripeCustomer.invoice_settings?.default_payment_method || paymentProfile.membershipPaymentMethodId;

        if (!paymentProfile.membershipPaymentMethodId) {
          const subscriptions = await getStripeClient().subscriptions.list({ customer: stripeCustomer.id, limit: 10, status: "all" });
          const activeSubscription = subscriptions.data.find((item) => ["active", "trialing", "past_due"].includes(item.status));
          if (activeSubscription?.default_payment_method) {
            paymentProfile.membershipPaymentMethodId = activeSubscription.default_payment_method;
          }
        }
      }
    } catch (error) {
      return {
        attempted: false,
        succeeded: false,
        skipped: true,
        reason: "stripe_customer_lookup_failed",
        errorMessage: error.message,
      };
    }
  }

  const selectedPaymentMethodId =
    paymentProfile.retrievalPaymentMethodId || paymentProfile.membershipPaymentMethodId || null;

  if (!paymentProfile.stripeCustomerId || !selectedPaymentMethodId) {
    return {
      attempted: false,
      succeeded: false,
      skipped: true,
      reason: "missing_saved_payment_method",
      fallbackRule: "membership_method_if_retrieval_method_missing",
      requiresOnboardingPaymentMethod: true,
    };
  }

  try {
    const intent = await getStripeClient().paymentIntents.create({
      amount,
      currency: String(payload.currency || "usd").toLowerCase(),
      customer: paymentProfile.stripeCustomerId,
      payment_method: selectedPaymentMethodId,
      confirm: true,
      off_session: true,
      description: `Car Cab Org retrieval ${payload.retrievalId || "N/A"}`,
      metadata: {
        paymentType: "retrieval",
        retrievalId: String(payload.retrievalId || ""),
        customerId,
      },
    });

    return {
      attempted: true,
      succeeded: ["succeeded", "processing", "requires_capture"].includes(String(intent.status || "")),
      paymentIntentId: intent.id,
      status: intent.status,
      amount,
      currency: intent.currency,
      customer: paymentProfile.stripeCustomerId,
      paymentMethodUsed: selectedPaymentMethodId,
      fallbackRule: "membership_method_if_retrieval_method_missing",
    };
  } catch (error) {
    return {
      attempted: true,
      succeeded: false,
      errorCode: error.code || null,
      errorMessage: error.message,
      type: error.type || null,
      paymentMethodTried: selectedPaymentMethodId,
      fallbackRule: "membership_method_if_retrieval_method_missing",
    };
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchTwilioMessageStatus(messageSid) {
  const accountSid = process.env.TWILIO_ACCOUNT_SID;
  const authToken = process.env.TWILIO_AUTH_TOKEN;
  if (!accountSid || !authToken || !messageSid) return null;

  const twilio = require("twilio")(accountSid, authToken);
  try {
    const message = await twilio.messages(messageSid).fetch();
    return {
      sid: message.sid,
      status: message.status,
      errorCode: message.errorCode || null,
      errorMessage: message.errorMessage || null,
      to: message.to || null,
      from: message.from || null,
      dateSent: message.dateSent || null,
    };
  } catch (error) {
    return {
      sid: messageSid,
      status: "status_lookup_failed",
      errorCode: error.code || null,
      errorMessage: error.message,
    };
  }
}

async function waitForTwilioFinalStatus(messageSid, timeoutMs = 15000) {
  const startedAt = Date.now();
  let last = null;

  while (Date.now() - startedAt < timeoutMs) {
    last = await fetchTwilioMessageStatus(messageSid);
    if (!last) break;

    if (["delivered", "undelivered", "failed"].includes(String(last.status || ""))) {
      return last;
    }

    await sleep(2500);
  }

  return last;
}

async function fetchSendGridRecentMessageBySubject(toEmail, subject) {
  const key = process.env.SENDGRID_API_KEY;
  if (!key || !toEmail || !subject) return null;

  const query = encodeURIComponent(`to_email = '${toEmail}' AND subject = '${subject}'`);
  const url = `https://api.sendgrid.com/v3/messages?limit=1&query=${query}`;

  try {
    const response = await fetch(url, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${key}`,
      },
    });

    if (!response.ok) return null;
    const data = await response.json();
    const first = data && Array.isArray(data.messages) ? data.messages[0] : null;
    if (!first) return null;

    return {
      status: first.status || null,
      messageId: first.msg_id || null,
      lastEventTime: first.last_event_time || null,
      toEmail: first.to_email || toEmail,
    };
  } catch (error) {
    return null;
  }
}

async function sendRetrievalReceiptEmail(toEmail, payload) {
  const sendGridKey = process.env.SENDGRID_API_KEY;
  const fromEmail = process.env.SENDGRID_FROM_EMAIL;
  if (!sendGridKey || !fromEmail || !toEmail) {
    console.log("Retrieval receipt email skipped: missing SendGrid config or recipient email");
    return false;
  }

  const sgMail = require("@sendgrid/mail");
  sgMail.setApiKey(sendGridKey);

  const taxId = payload.taxId || process.env.NONPROFIT_TAX_ID || "Not provided";
  const safeName = payload.customerName || "Customer";
  const receiptId = payload.retrievalId || "N/A";
  const currency = payload.currency || "USD";
  const distanceMiles = Number(payload.distanceMiles || 0).toFixed(2);
  const mileageCharge = formatUsd(payload.mileageCharge || payload.baseCharge);
  const originalEstimatedMinutes = Number(payload.originalEstimatedMinutes || payload?.lineItems?.originalEstimatedMinutes || 0);
  const actualDurationMinutes = Number(payload?.lineItems?.actualDurationMinutes || 0);
  const detourMinutes = Number(payload?.lineItems?.detourMinutes || 0);
  const detourMinuteRate = formatUsd(payload?.lineItems?.detourMinuteRate || 3);
  const detourTimeCharge = formatUsd(payload?.lineItems?.detourTimeCharge || 0);
  const tipCharge = formatUsd(payload.tipCharge);
  const totalCharge = formatUsd(payload.totalCharge);
  const evidenceLines = collectReceiptEvidenceLines(payload);
  const evidenceAssets = collectReceiptEvidenceAssets(payload);
  const adminOverrideNote = payload?.adminOverride?.completedByAdmin
    ? `Admin override: ${payload.adminOverride.reason || "completed by admin"}`
    : null;
  const chargeStatus = payload?.chargeResult?.succeeded
    ? "Payment was charged immediately to the saved membership payment method on file."
    : payload?.chargeResult?.requiresOnboardingPaymentMethod
      ? "Payment charge could not be completed automatically because no saved membership payment method is currently stored for this customer."
      : payload?.chargeResult?.attempted
        ? `Payment charge attempt failed: ${payload.chargeResult.errorMessage || "Unknown error"}`
        : "Payment charge was not attempted.";
  const subject = `Car Cab Org Retrieval Receipt ${receiptId}`;

  const recipients = [toEmail];
  const auditEmail = process.env.RECEIPT_AUDIT_EMAIL;
  if (auditEmail && auditEmail !== toEmail) {
    recipients.push(auditEmail);
  }

  const attachments = [];
  for (const asset of evidenceAssets) {
    try {
      const response = await fetch(asset.url);
      if (!response.ok) continue;

      const contentType = response.headers.get("content-type") || "image/jpeg";
      const arrayBuffer = await response.arrayBuffer();
      const content = Buffer.from(arrayBuffer).toString("base64");
      attachments.push({
        content,
        filename: `${receiptId}-${asset.key}.jpg`,
        type: contentType,
        disposition: "attachment",
      });
    } catch (error) {
      console.error(`Receipt evidence attachment fetch failed for ${asset.key}:`, error.message);
    }
  }

  await sgMail.send({
    to: recipients,
    from: fromEmail,
    subject,
    attachments,
    text:
      `Hi ${safeName},\n\n` +
      "Your vehicle retrieval is complete. Here is your receipt summary:\n\n" +
      `Receipt ID: ${receiptId}\n` +
      `Mileage: ${distanceMiles} miles\n` +
      `Mileage charge: ${currency} ${mileageCharge}\n` +
      `Original route time estimate: ${originalEstimatedMinutes} minutes\n` +
      `Actual retrieval time: ${actualDurationMinutes} minutes\n` +
      `Detour time minutes: ${detourMinutes} minutes\n` +
      `Detour time charge @ ${currency} ${detourMinuteRate}/minute: ${currency} ${detourTimeCharge}\n` +
      `Mandatory tip (20%): ${currency} ${tipCharge}\n` +
      `Total paid: ${currency} ${totalCharge}\n\n` +
      `${chargeStatus}\n\n` +
      "Car Cab Org is a nonprofit organization. This receipt may support tax-deductible treatment where allowed by law. Please keep this receipt for your records and consult your tax advisor for eligibility.\n" +
      `Nonprofit Tax ID (EIN): ${taxId}\n\n` +
        (adminOverrideNote ? `${adminOverrideNote}\n\n` : "") +
        (evidenceLines.length ? `Vehicle evidence photos:\n${evidenceLines.join("\n")}\n\n` : "") +
      "Thank you for supporting safer communities.\n\n" +
      "- Car Cab Org",
  });

  console.log(`Retrieval receipt email sent to ${toEmail} for receipt ${receiptId}`);

  const activity = await fetchSendGridRecentMessageBySubject(toEmail, subject);
  return {
    attempted: true,
    accepted: true,
    to: toEmail,
    auditEmail: auditEmail || null,
    subject,
    activity,
  };
}

async function sendRetrievalReceiptSms(toPhone, payload) {
  const accountSid = process.env.TWILIO_ACCOUNT_SID;
  const authToken = process.env.TWILIO_AUTH_TOKEN;
  const fromPhone = getEnvValue("TWILIO_FROM_NUMBER", "TWILIO_PHONE_NUMBER");
  const messagingServiceSid = process.env.TWILIO_MESSAGING_SERVICE_SID;
  if (!accountSid || !authToken || (!fromPhone && !messagingServiceSid) || !toPhone) {
    console.log("Retrieval receipt SMS skipped: missing Twilio config or recipient phone");
    return {
      attempted: false,
      accepted: false,
      skipped: true,
      reason: "missing_twilio_config_or_phone",
    };
  }

  const twilio = require("twilio")(accountSid, authToken);
  const receiptId = payload.retrievalId || "N/A";
  const totalCharge = formatUsd(payload.totalCharge);
  const currency = payload.currency || "USD";

  try {
    const msgPayload = {
      to: toPhone,
      body:
        `Car Cab Org receipt ${receiptId}: total ${currency} ${totalCharge}. ` +
        "A full receipt with nonprofit tax-deduction notice was sent to your email.",
    };

    if (messagingServiceSid) {
      msgPayload.messagingServiceSid = messagingServiceSid;
    } else {
      msgPayload.from = fromPhone;
    }

    const created = await twilio.messages.create(msgPayload);
    const finalStatus = await waitForTwilioFinalStatus(created.sid, 15000);
    console.log(`Retrieval receipt SMS attempted to ${toPhone} for receipt ${receiptId}; sid=${created.sid}`);

    return {
      attempted: true,
      accepted: true,
      sid: created.sid,
      initialStatus: created.status || null,
      finalStatus,
      a2pCampaignHint:
        finalStatus && Number(finalStatus.errorCode) === 30034
          ? "US A2P 10DLC registration is required for this sender path."
          : null,
    };
  } catch (error) {
    return {
      attempted: true,
      accepted: false,
      sid: error && error.moreInfo ? error.moreInfo : null,
      errorCode: error.code || null,
      errorMessage: error.message,
      a2pCampaignHint:
        Number(error.code) === 30034
          ? "US A2P 10DLC registration is required for this sender path."
          : null,
    };
  }
}

app.post("/stripe-webhook", express.raw({ type: "application/json" }), async (req, res) => {
  try {
    const signature = req.headers["stripe-signature"];
    const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;

    if (!signature || !webhookSecret) {
      return res.status(400).send("Missing webhook signature or STRIPE_WEBHOOK_SECRET");
    }

    const event = getStripeClient().webhooks.constructEvent(req.body, signature, webhookSecret);
    console.log(`Webhook received: ${event.type}`);

    if (event.type === "checkout.session.completed") {
      const session = event.data.object;
      const metadata = session.metadata || {};
      const paymentType = metadata.paymentType || "donation";

      const payerName =
        metadata.payerName ||
        (session.customer_details && session.customer_details.name) ||
        "Supporter";

      const payerEmail =
        metadata.payerEmail ||
        (session.customer_details && session.customer_details.email) ||
        null;

      const payerPhone =
        metadata.payerPhone ||
        (session.customer_details && session.customer_details.phone) ||
        null;

      const membershipBillingProfile =
        paymentType === "membership"
          ? await saveMembershipBillingProfile(metadata, session)
          : null;

      await Promise.all([
        sendThankYouEmail(payerEmail, payerName, paymentType),
        sendThankYouSms(payerPhone, payerName, paymentType),
      ]);
      if (membershipBillingProfile) {
        console.log("Membership billing profile saved:", membershipBillingProfile);
      }
      console.log(`Webhook processed for paymentType=${paymentType}`);
    }

    return res.json({ received: true });
  } catch (err) {
    console.error("Stripe webhook error:", err.message);
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }
});

app.use(express.json());
app.get("/debug", (req, res) => {
  if (!isDebugRequestAllowed(req)) {
    return res.status(404).json({ success: false, error: "not_found" });
  }

  res.json({
    TWILIO_API_KEY_SID: process.env.TWILIO_API_KEY_SID ? "SET" : "MISSING",
    TWILIO_API_KEY_SECRET: process.env.TWILIO_API_KEY_SECRET ? "SET" : "MISSING",
    TWILIO_ACCOUNT_SID: process.env.TWILIO_ACCOUNT_SID ? "SET" : "MISSING",
    TWILIO_VERIFY_SID: getEnvValue("TWILIO_VERIFY_SID", "TWILIO_VERIFY_SERVICE_SID") ? "SET" : "MISSING",
    TWILIO_FROM_NUMBER: getEnvValue("TWILIO_FROM_NUMBER", "TWILIO_PHONE_NUMBER") ? "SET" : "MISSING",
    SENDGRID_API_KEY: process.env.SENDGRID_API_KEY ? "SET" : "MISSING",
    SENDGRID_FROM_EMAIL: process.env.SENDGRID_FROM_EMAIL ? "SET" : "MISSING",
    STRIPE_WEBHOOK_SECRET: process.env.STRIPE_WEBHOOK_SECRET ? "SET" : "MISSING",
    FIREBASE_SERVICE_ACCOUNT_JSON: process.env.FIREBASE_SERVICE_ACCOUNT_JSON ? "SET" : "MISSING",
    FIREBASE_SERVICE_ACCOUNT_BASE64: process.env.FIREBASE_SERVICE_ACCOUNT_BASE64 ? "SET" : "MISSING",
    BACKGROUND_CHECK_PROVIDER_URL: process.env.BACKGROUND_CHECK_PROVIDER_URL ? "SET" : "MISSING",
    BACKGROUND_CHECK_PROVIDER_API_KEY: process.env.BACKGROUND_CHECK_PROVIDER_API_KEY ? "SET" : "MISSING",
    BACKGROUND_CHECK_MODE: process.env.BACKGROUND_CHECK_MODE || "unset",
    NONPROFIT_TAX_ID: process.env.NONPROFIT_TAX_ID ? "SET" : "MISSING",
    COMPLIANCE_REMINDER_JOB: firebaseAdminDb ? "ENABLED" : "DISABLED",
    COMMUNITY_SERVICE_COMPLIANCE_JOB: firebaseAdminDb ? "ENABLED" : "DISABLED",
  });
});

app.get("/healthz", (req, res) => {
  return res.json({
    success: true,
    status: "ok",
    timestamp: getIsoNow(),
    firebaseAdmin: Boolean(firebaseAdminDb),
  });
});

app.get("/health", (req, res) => {
  return res.json({
    success: true,
    status: "ok",
    timestamp: getIsoNow(),
    firebaseAdmin: Boolean(firebaseAdminDb),
  });
});

app.get("/admin", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;
  return res.redirect(302, "/admin/dashboard");
});

app.get("/admin/dashboard", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const limit = getListLimit(req.query.limit, 25, 100);
    const [retrievals, drivers, customers, settings, communityServiceWorkers, communityServiceShifts, duiAttendance] = await Promise.all([
      listCollectionRecords("retrieval", normalizeRetrievalRecord),
      listCollectionRecords("drivers", normalizeDriverRecord),
      listCollectionRecords("customerCompliance", normalizeCustomerRecord),
      listCollectionRecords("systemSettings", normalizeSettingsRecord),
      listCollectionRecords("communityServiceWorkers", normalizeCommunityServiceWorkerRecord),
      listCollectionRecords("communityServiceShifts", normalizeCommunityServiceShiftRecord),
      listCollectionRecords("duiClassAttendance", normalizeDuiAttendanceRecord),
    ]);

    const communityServiceTrackedSeconds = communityServiceShifts.reduce(
      (sum, item) => sum + Math.max(0, Math.floor(toSafeNumber(item.totalTrackedSeconds, 0))),
      0
    );
    const duiTrackedSeconds = duiAttendance.reduce(
      (sum, item) => sum + Math.max(0, Math.floor(toSafeNumber(item.totalTrackedSeconds, 0))),
      0
    );

    return res.json({
      success: true,
      generatedAtIso: getIsoNow(),
      adminAuthMode: asTrimmedString(req.adminIdentity?.authMode) || "unknown",
      systemHealth: getSystemHealthSummary(),
      collections: {
        retrievals: retrievals.length,
        drivers: drivers.length,
        customers: customers.length,
        settings: settings.length,
        communityServiceWorkers: communityServiceWorkers.length,
        communityServiceShifts: communityServiceShifts.length,
        duiClassAttendance: duiAttendance.length,
      },
      summary: {
        retrievalsActive: retrievals.filter((item) => ["assigned", "in_progress", "retrieval_mode", "detour", "admin_hold", "violence_hold"].includes(item.status)).length,
        retrievalsNeedingReview: retrievals.filter((item) => item.adminReviewRequired).length,
        retrievalsBlockedCharges: retrievals.filter((item) => ["charge_failed", "waived"].includes(item.chargeStatus)).length,
        driversApproved: drivers.filter((item) => item.driverApproved && !item.deniedAsDriver).length,
        driversPending: drivers.filter((item) => !item.driverApproved && !item.deniedAsDriver).length,
        driversDenied: drivers.filter((item) => item.deniedAsDriver).length,
        driversAvailable: drivers.filter((item) => item.availability).length,
        customersActive: customers.filter((item) => item.serviceStatus === "active").length,
        customersSuspended: customers.filter((item) => item.serviceStatus === "suspended").length,
        customersBillingHold: customers.filter((item) => item.billingHold).length,
        communityServiceWorkersPendingReview: communityServiceWorkers.filter((item) => item.status === "pending_review").length,
        communityServiceWorkersApproved: communityServiceWorkers.filter((item) => item.status === "approved").length,
        communityServiceWorkersSuspended: communityServiceWorkers.filter((item) => item.status === "suspended").length,
        communityServiceActiveShifts: communityServiceShifts.filter((item) => item.status === "active").length,
        communityServiceTrackedHours: Number((communityServiceTrackedSeconds / 3600).toFixed(2)),
        duiClassTrackedHours: Number((duiTrackedSeconds / 3600).toFixed(2)),
      },
      recent: {
        retrievals: retrievals.slice(0, limit),
        drivers: drivers.slice(0, limit),
        customers: customers.slice(0, limit),
        communityServiceWorkers: communityServiceWorkers.slice(0, limit),
        communityServiceShifts: communityServiceShifts.slice(0, limit),
        duiClassAttendance: duiAttendance.slice(0, limit),
      },
      settings: settings.slice(0, limit),
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/admin/retrievals", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const limit = getListLimit(req.query.limit, 50, 200);
    const statusFilter = asTrimmedString(req.query.status).toLowerCase();
    const retrievals = await listCollectionRecords("retrieval", normalizeRetrievalRecord);
    const filtered = statusFilter ? retrievals.filter((item) => String(item.status).toLowerCase() === statusFilter) : retrievals;
    return res.json({ success: true, items: filtered.slice(0, limit), total: filtered.length });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/admin/drivers", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const limit = getListLimit(req.query.limit, 50, 200);
    const statusFilter = asTrimmedString(req.query.status).toLowerCase();
    const drivers = await listCollectionRecords("drivers", normalizeDriverRecord);
    const filtered = statusFilter
      ? drivers.filter((item) => String(item.backgroundStatus || "").toLowerCase() === statusFilter)
      : drivers;
    return res.json({ success: true, items: filtered.slice(0, limit), total: filtered.length });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/admin/customers", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const limit = getListLimit(req.query.limit, 50, 200);
    const statusFilter = asTrimmedString(req.query.status).toLowerCase();
    const customers = await listCollectionRecords("customerCompliance", normalizeCustomerRecord);
    const filtered = statusFilter
      ? customers.filter((item) => String(item.serviceStatus || "").toLowerCase() === statusFilter)
      : customers;
    return res.json({ success: true, items: filtered.slice(0, limit), total: filtered.length });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/admin/settings", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const db = ensureFirebaseAdmin();
    const [settingsSnap, countersSnap] = await Promise.all([
      db.collection("systemSettings").get(),
      db.collection("systemCounters").get(),
    ]);

    return res.json({
      success: true,
      systemHealth: getSystemHealthSummary(),
      settings: sortRecordsDescending(settingsSnap.docs.map((doc) => normalizeSettingsRecord(doc.id, doc.data() || {}))),
      counters: sortRecordsDescending(countersSnap.docs.map((doc) => normalizeSettingsRecord(doc.id, doc.data() || {}))),
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/admin/testing/health", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const diagnostics = await runAdminSystemDiagnostics({
      sendLiveMessages: false,
    });
    return res.json({ success: true, ...diagnostics });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/admin/testing/run", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const body = req.body || {};
    const diagnostics = await runAdminSystemDiagnostics({
      sendLiveMessages: body.sendLiveMessages === true,
      testEmail: asTrimmedString(body.testEmail),
      testPhone: asTrimmedString(body.testPhone),
    });

    return res.json({
      success: true,
      ...diagnostics,
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.patch("/admin/retrievals/:retrievalId", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const retrievalId = asTrimmedString(req.params?.retrievalId);
    const updates = extractUpdatePayload(req.body);
    if (!retrievalId) {
      return res.status(400).json({ success: false, error: "retrievalId is required" });
    }
    if (!isPlainObject(updates) || !Object.keys(updates).length) {
      return res.status(400).json({ success: false, error: "updates_must_be_object" });
    }

    const actor = getAdminActor(req);
    const retrievalRef = ensureFirebaseAdmin().collection("retrieval").doc(retrievalId);
    await retrievalRef.set(
      {
        ...updates,
        ...createAdminControlUpdate(actor, "patch_retrieval", asTrimmedString(req.body?.note || req.body?.reason) || null),
      },
      { merge: true }
    );

    const updatedSnap = await retrievalRef.get();
    return res.json({ success: true, item: normalizeRetrievalRecord(retrievalId, updatedSnap.data() || {}) });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/admin/retrievals/:retrievalId/action", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const retrievalId = asTrimmedString(req.params?.retrievalId);
    const action = asTrimmedString(req.body?.action).toLowerCase();
    if (!retrievalId || !action) {
      return res.status(400).json({ success: false, error: "retrievalId and action are required" });
    }

    const item = await applyRetrievalAdminAction(retrievalId, action, req.body || {}, getAdminActor(req));
    return res.json({ success: true, item });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.patch("/admin/drivers/:driverId", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const driverId = asTrimmedString(req.params?.driverId);
    const updates = extractUpdatePayload(req.body);
    if (!driverId) {
      return res.status(400).json({ success: false, error: "driverId is required" });
    }
    if (!isPlainObject(updates) || !Object.keys(updates).length) {
      return res.status(400).json({ success: false, error: "updates_must_be_object" });
    }

    const actor = getAdminActor(req);
    const driverRef = ensureFirebaseAdmin().collection("drivers").doc(driverId);
    await driverRef.set(
      {
        ...updates,
        ...createAdminControlUpdate(actor, "patch_driver", asTrimmedString(req.body?.note || req.body?.reason) || null),
      },
      { merge: true }
    );

    const updatedSnap = await driverRef.get();
    return res.json({ success: true, item: normalizeDriverRecord(driverId, updatedSnap.data() || {}) });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/admin/drivers/:driverId/action", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const driverId = asTrimmedString(req.params?.driverId);
    const action = asTrimmedString(req.body?.action).toLowerCase();
    if (!driverId || !action) {
      return res.status(400).json({ success: false, error: "driverId and action are required" });
    }

    const item = await applyDriverAdminAction(driverId, action, req.body || {}, getAdminActor(req));
    return res.json({ success: true, item });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.patch("/admin/customers/:customerId", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const customerId = asTrimmedString(req.params?.customerId);
    const updates = extractUpdatePayload(req.body);
    if (!customerId) {
      return res.status(400).json({ success: false, error: "customerId is required" });
    }
    if (!isPlainObject(updates) || !Object.keys(updates).length) {
      return res.status(400).json({ success: false, error: "updates_must_be_object" });
    }

    const actor = getAdminActor(req);
    const customerRef = ensureFirebaseAdmin().collection("customerCompliance").doc(customerId);
    await customerRef.set(
      {
        ...updates,
        ...createAdminControlUpdate(actor, "patch_customer", asTrimmedString(req.body?.note || req.body?.reason) || null),
      },
      { merge: true }
    );

    const updatedSnap = await customerRef.get();
    return res.json({ success: true, item: normalizeCustomerRecord(customerId, updatedSnap.data() || {}) });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/admin/customers/:customerId/action", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const customerId = asTrimmedString(req.params?.customerId);
    const action = asTrimmedString(req.body?.action).toLowerCase();
    if (!customerId || !action) {
      return res.status(400).json({ success: false, error: "customerId and action are required" });
    }

    const item = await applyCustomerAdminAction(customerId, action, req.body || {}, getAdminActor(req));
    return res.json({ success: true, item });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.patch("/admin/settings/:settingId", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const settingId = asTrimmedString(req.params?.settingId);
    const updates = extractUpdatePayload(req.body);
    if (!settingId) {
      return res.status(400).json({ success: false, error: "settingId is required" });
    }
    if (!isPlainObject(updates) || !Object.keys(updates).length) {
      return res.status(400).json({ success: false, error: "updates_must_be_object" });
    }

    const actor = getAdminActor(req);
    const settingsRef = ensureFirebaseAdmin().collection("systemSettings").doc(settingId);
    await settingsRef.set(
      {
        ...updates,
        ...createAdminControlUpdate(actor, "patch_setting", asTrimmedString(req.body?.note || req.body?.reason) || null),
      },
      { merge: true }
    );

    const updatedSnap = await settingsRef.get();
    return res.json({ success: true, item: normalizeSettingsRecord(settingId, updatedSnap.data() || {}) });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/admin/dui-classes", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const limit = getListLimit(req.query.limit, 25, 100);
    const statusFilter = asTrimmedString(req.query.status).toLowerCase();
    const classes = await listCollectionRecords("duiClasses", normalizeDuiClassRecord);
    const filtered = statusFilter ? classes.filter((item) => String(item.status || "").toLowerCase() === statusFilter) : classes;
    return res.json({ success: true, items: filtered.slice(0, limit), total: filtered.length });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/admin/dui-classes", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const payload = sanitizeDuiClassPayload(req.body || {});
    const actor = getAdminActor(req);
    const nowIso = getIsoNow();
    const classRef = ensureFirebaseAdmin().collection("duiClasses").doc();

    await classRef.set({
      ...payload,
      stats: {
        participantCount: 0,
        activeParticipantCount: 0,
        completedParticipantCount: 0,
        certificateEligibleCount: 0,
        updatedAtIso: nowIso,
      },
      createdAtIso: nowIso,
      updatedAtIso: nowIso,
      createdBy: actor,
      updatedBy: actor,
    });

    const createdSnap = await classRef.get();
    return res.status(201).json({ success: true, item: normalizeDuiClassRecord(classRef.id, createdSnap.data() || {}) });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.patch("/admin/dui-classes/:classId", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const classId = asTrimmedString(req.params?.classId);
    if (!classId) {
      return res.status(400).json({ success: false, error: "classId is required" });
    }

    const payload = sanitizeDuiClassPayload(req.body || {});
    const actor = getAdminActor(req);
    const classRef = ensureFirebaseAdmin().collection("duiClasses").doc(classId);
    await classRef.set(
      {
        ...payload,
        updatedAtIso: getIsoNow(),
        updatedBy: actor,
        ...createAdminControlUpdate(actor, "patch_dui_class", asTrimmedString(req.body?.note || req.body?.reason) || null),
      },
      { merge: true }
    );

    const updatedSnap = await classRef.get();
    return res.json({ success: true, item: normalizeDuiClassRecord(classId, updatedSnap.data() || {}) });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/admin/dui-classes/:classId/participants", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const classId = asTrimmedString(req.params?.classId);
    if (!classId) {
      return res.status(400).json({ success: false, error: "classId is required" });
    }

    const classSnap = await getRequiredDoc("duiClasses", classId, "dui_class_not_found");
    const attendanceSnap = await ensureFirebaseAdmin().collection("duiClassAttendance").where("classId", "==", classId).get();
    const items = sortRecordsDescending(attendanceSnap.docs.map((doc) => normalizeDuiAttendanceRecord(doc.id, doc.data() || {})));
    const totalTrackedMinutes = items.reduce((sum, item) => sum + Math.floor(toSafeNumber(item.totalTrackedSeconds, 0) / 60), 0);

    return res.json({
      success: true,
      classItem: normalizeDuiClassRecord(classId, classSnap.data() || {}),
      summary: {
        participantCount: items.length,
        checkedInNow: items.filter((item) => item.lastStatus === "checked_in").length,
        certificateEligibleCount: items.filter((item) => item.certificateEligible).length,
        totalTrackedMinutes,
      },
      certificationRoster: items
        .filter((item) => item.certificateEligible)
        .map((item) => ({
          name: item.customerName,
          email: item.customerEmail,
          totalTrackedMinutes: item.totalTrackedMinutes,
          sessionCount: item.sessionCount,
          lastSeenAtIso: item.lastSeenAtIso,
        })),
      items,
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/admin/community-service/workers", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const limit = getListLimit(req.query.limit, 50, 500);
    const statusFilter = asTrimmedString(req.query.status).toLowerCase();
    const snapshots = await ensureFirebaseAdmin().collection("communityServiceWorkers").get();

    let items = sortRecordsDescending(
      snapshots.docs.map((doc) => ({ id: doc.id, ...(serializeFirestoreValue(doc.data() || {})) }))
    );

    if (statusFilter) {
      items = items.filter((item) => asTrimmedString(item.status).toLowerCase() === statusFilter);
    }

    return res.json({
      success: true,
      total: items.length,
      items: items.slice(0, limit),
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/admin/community-service/workers/:workerId", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const workerId = asTrimmedString(req.params?.workerId);
    if (!workerId) {
      return res.status(400).json({ success: false, error: "workerId is required" });
    }

    const workerSnap = await getRequiredDoc("communityServiceWorkers", workerId, "community_service_worker_not_found");
    const shiftsSnap = await ensureFirebaseAdmin().collection("communityServiceShifts").where("userId", "==", workerId).get();
    const shifts = sortRecordsDescending(
      shiftsSnap.docs.map((doc) => normalizeCommunityServiceShiftRecord(doc.id, doc.data() || {}))
    );

    return res.json({
      success: true,
      item: serializeFirestoreValue(workerSnap.data() || {}),
      summary: buildCommunityServiceHoursSummary(shifts, workerSnap.data()?.sentenceHoursOrdered || 0),
      shifts,
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/admin/community-service/workers/:workerId/action", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const workerId = asTrimmedString(req.params?.workerId);
    const action = asTrimmedString(req.body?.action).toLowerCase();
    if (!workerId) {
      return res.status(400).json({ success: false, error: "workerId is required" });
    }
    if (!action) {
      return res.status(400).json({ success: false, error: "action is required" });
    }

    const workerRef = ensureFirebaseAdmin().collection("communityServiceWorkers").doc(workerId);
    const existingSnap = await workerRef.get();
    if (!existingSnap.exists) {
      return res.status(404).json({ success: false, error: "community_service_worker_not_found" });
    }

    const actor = getAdminActor(req);
    const note = asTrimmedString(req.body?.note || req.body?.reason) || null;
    const nowIso = getIsoNow();
    const update = {
      ...createAdminControlUpdate(actor, `community_service_${action}`, note),
      updatedAtIso: nowIso,
    };

    switch (action) {
      case "approve":
        update.status = "approved";
        update.approvedBy = actor;
        update.approvedAtIso = nowIso;
        update.rejectionReason = null;
        update.suspensionReason = null;
        break;
      case "reject":
        update.status = "rejected";
        update.rejectedBy = actor;
        update.rejectedAtIso = nowIso;
        update.rejectionReason = note || "rejected_by_admin";
        break;
      case "suspend":
        update.status = "suspended";
        update.suspendedBy = actor;
        update.suspendedAtIso = nowIso;
        update.suspensionReason = note || "suspended_by_admin";
        break;
      case "unsuspend": {
        const prior = asTrimmedString(existingSnap.data()?.previousStatusBeforeSuspension).toLowerCase() || "approved";
        update.status = prior;
        update.suspensionReason = null;
        break;
      }
      default:
        return res.status(400).json({ success: false, error: "unsupported_worker_action" });
    }

    await workerRef.set(update, { merge: true });
    const updatedSnap = await workerRef.get();
    return res.json({ success: true, item: serializeFirestoreValue(updatedSnap.data() || {}) });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/admin/community-service/workers/:workerId/court-access", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const workerId = asTrimmedString(req.params?.workerId);
    if (!workerId) {
      return res.status(400).json({ success: false, error: "workerId is required" });
    }

    const workerRef = ensureFirebaseAdmin().collection("communityServiceWorkers").doc(workerId);
    const existingSnap = await workerRef.get();
    if (!existingSnap.exists) {
      return res.status(404).json({ success: false, error: "community_service_worker_not_found" });
    }

    const actor = getAdminActor(req);
    const accessCode = asTrimmedString(req.body?.accessCode).toUpperCase() || generateCourtAccessCode();
    const accessCodeHash = hashCourtAccessCode(accessCode);
    await workerRef.set(
      {
        courtAccess: {
          accessCodeHash,
          accessCodeLast4: accessCode.slice(-4),
          generatedBy: actor,
          generatedAtIso: getIsoNow(),
        },
        updatedAtIso: getIsoNow(),
      },
      { merge: true }
    );

    return res.json({
      success: true,
      workerId,
      accessCode,
      accessCodeLast4: accessCode.slice(-4),
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/admin/community-service/workers/:workerId/report", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const workerId = asTrimmedString(req.params?.workerId);
    if (!workerId) {
      return res.status(400).json({ success: false, error: "workerId is required" });
    }

    const actor = getAdminActor(req);
    const report = await buildCommunityServiceWorkerReport(workerId, actor);
    const format = asTrimmedString(req.query.format || "json").toLowerCase();

    if (format === "csv") {
      const csv = buildCommunityServiceShiftCsv(report.worker, report.shifts, report.signedBy, report.signedAtIso, report.signatureToken);
      res.setHeader("Content-Type", "text/csv; charset=utf-8");
      res.setHeader("Content-Disposition", `attachment; filename=community-service-${workerId}.csv`);
      return res.status(200).send(csv);
    }

    if (format === "pdf") {
      const html = buildCommunityServiceReportHtml(report);
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      return res.status(200).send(html);
    }

    return res.json({ success: true, report });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/court/access/request-code", async (req, res) => {
  try {
    const caseId = asTrimmedString(req.body?.caseId || req.body?.caseNumber || req.body?.courtCaseNumber);
    const email = normalizeCourtEmail(req.body?.email || req.body?.courtEmail || req.body?.courtContactEmail);

    if (!caseId) {
      return res.status(400).json({ success: false, error: "caseId is required" });
    }
    if (!email) {
      return res.status(400).json({ success: false, error: "email is required" });
    }
    if (!isAllowedCourtEmail(email)) {
      return res.status(403).json({ success: false, error: "court_email_domain_not_allowed" });
    }

    const db = ensureFirebaseAdmin();
    const workersSnap = await db.collection("communityServiceWorkers").where("courtCaseNumber", "==", caseId).get();
    if (workersSnap.empty) {
      return res.status(404).json({ success: false, error: "record_not_found" });
    }

    const isAllowedByWorker = workersSnap.docs.some((doc) => normalizeCourtEmail(doc.data()?.courtContactEmail) === email);
    const isAllowedByEnv = getCourtLookupAllowedEmails().includes(email);
    if (!isAllowedByWorker && !isAllowedByEnv) {
      return res.status(403).json({ success: false, error: "court_email_not_authorized_for_case" });
    }

    const sendGridKey = process.env.SENDGRID_API_KEY;
    const fromEmail = process.env.SENDGRID_FROM_EMAIL;
    if (!sendGridKey || !fromEmail) {
      return res.status(503).json({ success: false, error: "sendgrid_not_configured" });
    }

    const code = generateSixDigitCode();
    const codeHash = hashVerificationCode(code);
    const sgMail = require("@sendgrid/mail");
    sgMail.setApiKey(sendGridKey);
    await sgMail.send({
      to: email,
      from: fromEmail,
      subject: `Car Cab Org Court Portal Verification Code`,
      text:
        `Your Car Cab Org court portal verification code is: ${code}\n\n` +
        `Case ID: ${caseId}\n` +
        "This code expires in 10 minutes. If you did not request this, ignore this message.",
    });

    const challengeId = crypto.randomUUID();
    const nowIso = getIsoNow();
    const expiresAtIso = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    await db.collection("courtLookupChallenges").doc(challengeId).set({
      challengeId,
      caseId,
      email,
      codeHash,
      status: "pending",
      createdAtIso: nowIso,
      expiresAtIso,
      attempts: 0,
    });

    return res.json({
      success: true,
      challengeId,
      caseId,
      emailMasked: email.replace(/(^.).*(@.*$)/, "$1***$2"),
      expiresAtIso,
      message: "Verification code sent by email.",
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/court/access/verify-code", async (req, res) => {
  try {
    const challengeId = asTrimmedString(req.body?.challengeId);
    const code = asTrimmedString(req.body?.code || req.body?.verificationCode);
    if (!challengeId) {
      return res.status(400).json({ success: false, error: "challengeId is required" });
    }
    if (!code) {
      return res.status(400).json({ success: false, error: "verification code is required" });
    }

    const db = ensureFirebaseAdmin();
    const challengeRef = db.collection("courtLookupChallenges").doc(challengeId);
    const challengeSnap = await challengeRef.get();
    if (!challengeSnap.exists) {
      return res.status(404).json({ success: false, error: "challenge_not_found" });
    }

    const challenge = challengeSnap.data() || {};
    const expiresAtMs = Date.parse(asTrimmedString(challenge.expiresAtIso));
    if (!Number.isFinite(expiresAtMs) || expiresAtMs < Date.now()) {
      return res.status(400).json({ success: false, error: "challenge_expired" });
    }

    const attempts = Math.max(0, Math.floor(toSafeNumber(challenge.attempts, 0)));
    if (attempts >= 5) {
      return res.status(429).json({ success: false, error: "challenge_attempt_limit_reached" });
    }

    if (hashVerificationCode(code) !== asTrimmedString(challenge.codeHash)) {
      await challengeRef.set(
        {
          attempts: attempts + 1,
          updatedAtIso: getIsoNow(),
        },
        { merge: true }
      );
      return res.status(400).json({ success: false, error: "invalid_verification_code" });
    }

    const accessToken = crypto.randomBytes(24).toString("hex");
    const nowIso = getIsoNow();
    const sessionExpiresAtIso = new Date(Date.now() + 12 * 60 * 60 * 1000).toISOString();
    await db.collection("courtLookupSessions").doc(accessToken).set({
      accessToken,
      challengeId,
      caseId: asTrimmedString(challenge.caseId),
      email: normalizeCourtEmail(challenge.email),
      authMethod: "email_otp",
      createdAtIso: nowIso,
      expiresAtIso: sessionExpiresAtIso,
    });

    await challengeRef.set(
      {
        status: "verified",
        verifiedAtIso: nowIso,
        updatedAtIso: nowIso,
      },
      { merge: true }
    );

    return res.json({
      success: true,
      caseId: asTrimmedString(challenge.caseId),
      accessToken,
      expiresAtIso: sessionExpiresAtIso,
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/court/community-service/record", async (req, res) => {
  return res.status(410).json({
    success: false,
    error: "legacy_endpoint_retired",
    message: "Use dedicated court portal flow: POST /court/access/request-code, POST /court/access/verify-code, then GET /court/tracking-by-case/:caseId with x-court-access-token.",
  });
});

app.get("/dui-classes/active", async (req, res) => {
  if (!(await requireAuthenticatedUser(req, res))) return;

  try {
    const userId = asTrimmedString(req.authIdentity?.uid);
    const db = ensureFirebaseAdmin();
    const [classes, customerSnap, attendanceSnap] = await Promise.all([
      listCollectionRecords("duiClasses", normalizeDuiClassRecord),
      db.collection("customerCompliance").doc(userId).get(),
      db.collection("duiClassAttendance").where("userId", "==", userId).get(),
    ]);

    const customerData = customerSnap.exists ? customerSnap.data() || {} : {};
    const eligibility = evaluateDuiClassEligibility(customerData);
    const attendanceByClassId = new Map(
      attendanceSnap.docs.map((doc) => {
        const item = normalizeDuiAttendanceRecord(doc.id, doc.data() || {});
        return [item.classId, item];
      })
    );

    const items = classes
      .filter((item) => !["archived", "cancelled"].includes(String(item.status || "").toLowerCase()))
      .map((item) => ({
        ...item,
        myAttendance: attendanceByClassId.get(item.id) || null,
      }));

    return res.json({
      success: true,
      eligibility,
      customer: normalizeCustomerRecord(userId, customerData),
      items,
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/customer/compliance-status", async (req, res) => {
  if (!(await requireAuthenticatedUser(req, res))) return;

  try {
    const userId = asTrimmedString(req.authIdentity?.uid);
    const db = ensureFirebaseAdmin();
    const customerSnap = await db.collection("customerCompliance").doc(userId).get();

    if (!customerSnap.exists) {
      return res.json({
        success: true,
        status: "suspended",
        reason: "Required compliance documents are missing.",
        checkedAtIso: getIsoNow(),
        customer: null,
      });
    }

    const customerData = customerSnap.data() || {};
    const evaluated = evaluateCustomerComplianceStatus(customerData);

    return res.json({
      success: true,
      status: evaluated.status,
      reason: evaluated.reason,
      checkedAtIso: getIsoNow(),
      customer: normalizeCustomerRecord(userId, customerData),
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/dui-classes/:classId/check-in", async (req, res) => {
  if (!(await requireAuthenticatedUser(req, res))) return;

  try {
    const classId = asTrimmedString(req.params?.classId);
    const userId = asTrimmedString(req.authIdentity?.uid);
    if (!classId) {
      return res.status(400).json({ success: false, error: "classId is required" });
    }

    const { db, classData, customerData, eligibility } = await getDuiClassContext(userId, classId);
    if (!eligibility.eligible) {
      return res.status(403).json({ success: false, error: "dui_class_membership_required", reason: eligibility.reason });
    }

    const classStatus = asTrimmedString(classData.status || "scheduled").toLowerCase();
    if (!["open", "active"].includes(classStatus)) {
      return res.status(400).json({ success: false, error: "dui_class_not_open" });
    }

    const sample = buildAttendanceSample(req.body || {}, "check_in");
    if (!isAttendanceModeAllowed(classData, sample.attendanceMode)) {
      return res.status(400).json({ success: false, error: "attendance_mode_not_allowed" });
    }

    if (sample.attendanceMode === "in_person" && classData?.attendancePolicy?.requireGpsEvidence !== false && !sample.coordinate) {
      return res.status(400).json({ success: false, error: "gps_required_for_in_person_check_in" });
    }

    const docId = buildDuiAttendanceDocId(classId, userId);
    const attendanceRef = db.collection("duiClassAttendance").doc(docId);
    const existingSnap = await attendanceRef.get();
    const existingData = existingSnap.exists ? existingSnap.data() || {} : {};
    if (existingData?.activeSession?.checkedInAtIso && !existingData?.activeSession?.checkedOutAtIso) {
      return res.json({ success: true, item: normalizeDuiAttendanceRecord(docId, existingData) });
    }

    const nowIso = getIsoNow();
    const attendeeId = asTrimmedString(existingData?.attendeeId) || generateAttendeeId();
    const nextData = {
      classId,
      userId,
      attendeeId,
      customerName:
        asTrimmedString(customerData?.userName || customerData?.customerName || req.authIdentity?.email) || "Customer",
      customerEmail: asTrimmedString(customerData?.userEmail || customerData?.email || req.authIdentity?.email) || null,
      membershipSnapshot: eligibility.membership,
      attendanceMode: sample.attendanceMode,
      lastAttendanceMode: sample.attendanceMode,
      lastStatus: "checked_in",
      lastSeenAtIso: nowIso,
      totalTrackedSeconds: Math.max(0, Math.floor(toSafeNumber(existingData?.totalTrackedSeconds, 0))),
      sessions: Array.isArray(existingData?.sessions) ? existingData.sessions : [],
      activeSession: {
        checkedInAtIso: nowIso,
        checkedOutAtIso: null,
        attendanceMode: sample.attendanceMode,
        lastSeenAtIso: nowIso,
        lastCoordinate: sample.coordinate,
        locationLabel: sample.locationLabel,
        gpsSamples: limitEvidenceSamples(sample.coordinate ? [sample] : []),
        onlineSamples: limitEvidenceSamples(sample.attendanceMode === "online" ? [sample] : []),
      },
      certificateEligible: Boolean(existingData?.certificateEligible),
      createdAtIso: asTrimmedString(existingData?.createdAtIso) || nowIso,
      updatedAtIso: nowIso,
    };

    await attendanceRef.set(nextData, { merge: true });
    await refreshDuiClassStats(classId);

    const updatedSnap = await attendanceRef.get();
    return res.json({ success: true, item: normalizeDuiAttendanceRecord(docId, updatedSnap.data() || {}) });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/dui-classes/:classId/heartbeat", async (req, res) => {
  if (!(await requireAuthenticatedUser(req, res))) return;

  try {
    const classId = asTrimmedString(req.params?.classId);
    const userId = asTrimmedString(req.authIdentity?.uid);
    if (!classId) {
      return res.status(400).json({ success: false, error: "classId is required" });
    }

    const { db, classData } = await getDuiClassContext(userId, classId);
    const sample = buildAttendanceSample(req.body || {}, "heartbeat");
    if (!isAttendanceModeAllowed(classData, sample.attendanceMode)) {
      return res.status(400).json({ success: false, error: "attendance_mode_not_allowed" });
    }

    if (sample.attendanceMode === "in_person" && classData?.attendancePolicy?.requireGpsEvidence !== false && !sample.coordinate) {
      return res.status(400).json({ success: false, error: "gps_required_for_in_person_heartbeat" });
    }

    const docId = buildDuiAttendanceDocId(classId, userId);
    const attendanceRef = db.collection("duiClassAttendance").doc(docId);
    const existingSnap = await attendanceRef.get();
    if (!existingSnap.exists) {
      return res.status(404).json({ success: false, error: "attendance_record_not_found" });
    }

    const existingData = existingSnap.data() || {};
    const activeSession = isPlainObject(existingData.activeSession) ? existingData.activeSession : null;
    if (!activeSession?.checkedInAtIso || activeSession?.checkedOutAtIso) {
      return res.status(400).json({ success: false, error: "attendance_not_checked_in" });
    }

    const nextActiveSession = {
      ...serializeFirestoreValue(activeSession),
      attendanceMode: sample.attendanceMode,
      lastSeenAtIso: sample.capturedAtIso,
      lastCoordinate: sample.coordinate,
      locationLabel: sample.locationLabel || activeSession.locationLabel || null,
      gpsSamples: limitEvidenceSamples([...(Array.isArray(activeSession.gpsSamples) ? activeSession.gpsSamples : []), ...(sample.coordinate ? [sample] : [])]),
      onlineSamples: limitEvidenceSamples([
        ...(Array.isArray(activeSession.onlineSamples) ? activeSession.onlineSamples : []),
        ...(sample.attendanceMode === "online" ? [sample] : []),
      ]),
    };

    await attendanceRef.set(
      {
        activeSession: nextActiveSession,
        lastAttendanceMode: sample.attendanceMode,
        lastSeenAtIso: sample.capturedAtIso,
        updatedAtIso: sample.capturedAtIso,
      },
      { merge: true }
    );
    await refreshDuiClassStats(classId);

    const updatedSnap = await attendanceRef.get();
    return res.json({ success: true, item: normalizeDuiAttendanceRecord(docId, updatedSnap.data() || {}) });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/dui-classes/:classId/check-out", async (req, res) => {
  if (!(await requireAuthenticatedUser(req, res))) return;

  try {
    const classId = asTrimmedString(req.params?.classId);
    const userId = asTrimmedString(req.authIdentity?.uid);
    if (!classId) {
      return res.status(400).json({ success: false, error: "classId is required" });
    }

    const { db, classData } = await getDuiClassContext(userId, classId);
    const sample = buildAttendanceSample(req.body || {}, "check_out");
    const docId = buildDuiAttendanceDocId(classId, userId);
    const attendanceRef = db.collection("duiClassAttendance").doc(docId);
    const existingSnap = await attendanceRef.get();
    if (!existingSnap.exists) {
      return res.status(404).json({ success: false, error: "attendance_record_not_found" });
    }

    const existingData = existingSnap.data() || {};
    const activeSession = isPlainObject(existingData.activeSession) ? existingData.activeSession : null;
    if (!activeSession?.checkedInAtIso || activeSession?.checkedOutAtIso) {
      return res.status(400).json({ success: false, error: "attendance_not_checked_in" });
    }

    const checkedOutAtIso = sample.capturedAtIso;
    const durationSeconds = Math.max(0, Math.floor((Date.parse(checkedOutAtIso) - Date.parse(activeSession.checkedInAtIso)) / 1000));
    const closedSession = {
      ...serializeFirestoreValue(activeSession),
      checkedOutAtIso,
      lastSeenAtIso: checkedOutAtIso,
      lastCoordinate: sample.coordinate || activeSession.lastCoordinate || null,
      gpsSamples: limitEvidenceSamples([
        ...(Array.isArray(activeSession.gpsSamples) ? activeSession.gpsSamples : []),
        ...(sample.coordinate ? [sample] : []),
      ]),
      onlineSamples: limitEvidenceSamples([
        ...(Array.isArray(activeSession.onlineSamples) ? activeSession.onlineSamples : []),
        ...(sample.attendanceMode === "online" ? [sample] : []),
      ]),
      durationSeconds,
    };

    const totalTrackedSeconds = Math.max(0, Math.floor(toSafeNumber(existingData.totalTrackedSeconds, 0))) + durationSeconds;
    const certificateEligible = totalTrackedSeconds >= Math.max(15, Math.floor(toSafeNumber(classData.requiredAttendanceMinutes, 60))) * 60;

    await attendanceRef.set(
      {
        activeSession: null,
        sessions: [...(Array.isArray(existingData.sessions) ? existingData.sessions : []), closedSession],
        totalTrackedSeconds,
        certificateEligible,
        lastAttendanceMode: sample.attendanceMode,
        lastSeenAtIso: checkedOutAtIso,
        lastStatus: "checked_out",
        updatedAtIso: checkedOutAtIso,
      },
      { merge: true }
    );
    await refreshDuiClassStats(classId);

    // Send certificate email if participant just became eligible
    const wasEligible = Boolean(existingData.certificateEligible);
    if (certificateEligible && !wasEligible) {
      const customerEmail = asTrimmedString(existingData.customerEmail);
      const customerName = asTrimmedString(existingData.customerName);
      const attendeeId = asTrimmedString(existingData.attendeeId) || "N/A";
      const classTitle = asTrimmedString(classData.title) || "DUI Class";
      sendDuiCertificateEmail(customerEmail, customerName, attendeeId, classTitle, checkedOutAtIso).catch((err) =>
        console.error("Certificate email error:", err?.message || err)
      );
    }

    const updatedSnap = await attendanceRef.get();
    return res.json({ success: true, item: normalizeDuiAttendanceRecord(docId, updatedSnap.data() || {}) });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/court/tracking-by-case/:caseId", async (req, res) => {
  try {
    const caseId = asTrimmedString(req.params?.caseId || req.query.caseId || req.query.caseNumber || req.query.courtCaseNumber);
    if (!caseId) {
      return res.status(400).json({ success: false, error: "caseId is required" });
    }

    if (isCourtLookupOtpRequired()) {
      const token = getCourtLookupToken(req);
      const tokenValidation = await validateCourtLookupToken(caseId, token);
      if (!tokenValidation.ok) {
        return res.status(401).json({ success: false, error: tokenValidation.error });
      }
    }

    const days = Math.max(1, Math.min(365, Math.floor(toSafeNumber(req.query.days, 31))));
    const fromIso = toIsoOrNull(req.query.fromIso || req.query.from);
    const toIso = toIsoOrNull(req.query.toIso || req.query.to);

    const workersSnap = await ensureFirebaseAdmin()
      .collection("communityServiceWorkers")
      .where("courtCaseNumber", "==", caseId)
      .get();

    if (workersSnap.empty) {
      return res.status(404).json({ success: false, error: "record_not_found" });
    }

    const items = [];
    for (const workerDoc of workersSnap.docs) {
      const tracking = await buildCourtCaseTrackingResponse(workerDoc, { days, fromIso, toIso });
      items.push(tracking);
    }

    return res.json({
      success: true,
      caseId,
      totalIndividuals: items.length,
      items,
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/court/tracking-by-case/:caseId/calendar", async (req, res) => {
  try {
    const caseId = asTrimmedString(req.params?.caseId || req.query.caseId || req.query.caseNumber || req.query.courtCaseNumber);
    if (!caseId) {
      return res.status(400).json({ success: false, error: "caseId is required" });
    }

    if (isCourtLookupOtpRequired()) {
      const token = getCourtLookupToken(req);
      const tokenValidation = await validateCourtLookupToken(caseId, token);
      if (!tokenValidation.ok) {
        return res.status(401).json({ success: false, error: tokenValidation.error });
      }
    }

    const days = Math.max(1, Math.min(365, Math.floor(toSafeNumber(req.query.days, 31))));
    const fromIso = toIsoOrNull(req.query.fromIso || req.query.from);
    const toIso = toIsoOrNull(req.query.toIso || req.query.to);

    const workersSnap = await ensureFirebaseAdmin()
      .collection("communityServiceWorkers")
      .where("courtCaseNumber", "==", caseId)
      .get();

    if (workersSnap.empty) {
      return res.status(404).json({ success: false, error: "record_not_found" });
    }

    const items = [];
    for (const workerDoc of workersSnap.docs) {
      const tracking = await buildCourtCaseTrackingResponse(workerDoc, { days, fromIso, toIso });
      items.push(tracking);
    }

    const printable = buildPrintableDailyComplianceCalendar(caseId, items);
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    return res.status(200).send(printable);
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/admin/community-service/case/:caseId", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const caseId = asTrimmedString(req.params?.caseId);
    if (!caseId) {
      return res.status(400).json({ success: false, error: "caseId is required" });
    }

    const days = Math.max(1, Math.min(365, Math.floor(toSafeNumber(req.query.days, 31))));
    const fromIso = toIsoOrNull(req.query.fromIso || req.query.from);
    const toIso = toIsoOrNull(req.query.toIso || req.query.to);

    const workersSnap = await ensureFirebaseAdmin()
      .collection("communityServiceWorkers")
      .where("courtCaseNumber", "==", caseId)
      .get();

    if (workersSnap.empty) {
      return res.status(404).json({ success: false, error: "record_not_found" });
    }

    const items = [];
    for (const workerDoc of workersSnap.docs) {
      const tracking = await buildCourtCaseTrackingResponse(workerDoc, { days, fromIso, toIso });
      items.push(tracking);
    }

    return res.json({
      success: true,
      caseId,
      totalIndividuals: items.length,
      items,
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/community-service/my-shifts", async (req, res) => {
  if (!(await requireAuthenticatedUser(req, res))) return;

  try {
    const userId = asTrimmedString(req.authIdentity?.uid);
    const statusFilter = asTrimmedString(req.query.status).toLowerCase();
    const limit = getListLimit(req.query.limit, 25, 200);
    const fromIso = toIsoOrNull(req.query.fromIso || req.query.from);
    const toIso = toIsoOrNull(req.query.toIso || req.query.to);

    const shiftsSnap = await ensureFirebaseAdmin().collection("communityServiceShifts").where("userId", "==", userId).get();
    let items = sortRecordsDescending(
      shiftsSnap.docs.map((doc) => normalizeCommunityServiceShiftRecord(doc.id, doc.data() || {}))
    );

    if (statusFilter) {
      items = items.filter((item) => String(item.status || "").toLowerCase() === statusFilter);
    }

    if (fromIso || toIso) {
      const fromMs = fromIso ? Date.parse(fromIso) : null;
      const toMs = toIso ? Date.parse(toIso) : null;
      items = items.filter((item) => {
        const ts = Date.parse(item.checkedInAtIso || item.raw?.createdAtIso || "");
        if (!Number.isFinite(ts)) return false;
        if (Number.isFinite(fromMs) && ts < fromMs) return false;
        if (Number.isFinite(toMs) && ts > toMs) return false;
        return true;
      });
    }

    return res.json({
      success: true,
      total: items.length,
      items: items.slice(0, limit),
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/community-service/my-registration", async (req, res) => {
  if (!(await requireAuthenticatedUser(req, res))) return;

  try {
    const userId = asTrimmedString(req.authIdentity?.uid);
    const snap = await ensureFirebaseAdmin().collection("communityServiceWorkers").doc(userId).get();
    const data = snap.exists ? serializeFirestoreValue(snap.data() || {}) : null;
    return res.json({
      success: true,
      registered: Boolean(data),
      item: data,
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/community-service/register", async (req, res) => {
  if (!(await requireAuthenticatedUser(req, res))) return;

  try {
    const userId = asTrimmedString(req.authIdentity?.uid);
    const registration = sanitizeCommunityServiceRegistrationPayload(req.body || {});
    validateCommunityServiceRegistration(registration);

    const nowIso = getIsoNow();
    const workerRef = ensureFirebaseAdmin().collection("communityServiceWorkers").doc(userId);
    await workerRef.set(
      {
        userId,
        workerName: registration.workerName,
        workerEmail: registration.workerEmail,
        workerPhone: registration.workerPhone || null,
        hasValidDriverPrivileges: true,
        status: "pending_review",
        homeAddress: registration.homeAddress,
        courtCaseNumber: registration.courtCaseNumber,
        courtName: registration.courtName || null,
        courtContactEmail: registration.courtContactEmail,
        sentenceHoursOrdered: registration.sentenceHoursOrdered,
        documents: registration.documents,
        contract: {
          accepted: true,
          signedName: registration.contract.signedName,
          signedAtIso: registration.contract.signedAtIso,
          version: registration.contract.version,
          liabilityStatement: registration.contract.liabilityStatement,
        },
        addressMatchVerified: true,
        registeredAtIso: nowIso,
        updatedAtIso: nowIso,
      },
      { merge: true }
    );

    const emailDelivery = await sendCommunityServiceContractEmail(registration.workerEmail, registration);
    await workerRef.set(
      {
        contractEmailDelivery: {
          ...emailDelivery,
          sentAtIso: getIsoNow(),
        },
        updatedAtIso: getIsoNow(),
      },
      { merge: true }
    );

    const updatedSnap = await workerRef.get();
    return res.status(201).json({
      success: true,
      item: serializeFirestoreValue(updatedSnap.data() || {}),
      contractEmailDelivery: emailDelivery,
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/community-service/my-hours", async (req, res) => {
  if (!(await requireAuthenticatedUser(req, res))) return;

  try {
    const userId = asTrimmedString(req.authIdentity?.uid);
    const fromIso = toIsoOrNull(req.query.fromIso || req.query.from);
    const toIso = toIsoOrNull(req.query.toIso || req.query.to);
    const limit = getListLimit(req.query.limit, 50, 500);

    const shiftsSnap = await ensureFirebaseAdmin().collection("communityServiceShifts").where("userId", "==", userId).get();
    let items = sortRecordsDescending(
      shiftsSnap.docs.map((doc) => normalizeCommunityServiceShiftRecord(doc.id, doc.data() || {}))
    );

    if (fromIso || toIso) {
      const fromMs = fromIso ? Date.parse(fromIso) : null;
      const toMs = toIso ? Date.parse(toIso) : null;
      items = items.filter((item) => {
        const ts = Date.parse(item.checkedInAtIso || item.raw?.createdAtIso || "");
        if (!Number.isFinite(ts)) return false;
        if (Number.isFinite(fromMs) && ts < fromMs) return false;
        if (Number.isFinite(toMs) && ts > toMs) return false;
        return true;
      });
    }

    const limited = items.slice(0, limit);
    const totalTrackedSeconds = limited.reduce((sum, item) => sum + Math.max(0, Math.floor(toSafeNumber(item.totalTrackedSeconds, 0))), 0);
    const sentenceHoursOrdered = Math.max(
      0,
      ...limited.map((item) => Math.max(0, toSafeNumber(item.sentenceHoursOrdered, 0)))
    );

    const byRole = {
      support_vehicle: 0,
      follow_vehicle: 0,
      observer: 0,
      other: 0,
    };

    for (const item of limited) {
      const role = normalizeCommunityServiceRole(item.role);
      byRole[role] += Math.max(0, Math.floor(toSafeNumber(item.totalTrackedSeconds, 0)));
    }

    return res.json({
      success: true,
      summary: {
        shiftCount: limited.length,
        completedShiftCount: limited.filter((item) => item.status === "completed").length,
        activeShiftCount: limited.filter((item) => item.status === "active").length,
        totalTrackedSeconds,
        totalTrackedMinutes: Math.floor(totalTrackedSeconds / 60),
        totalTrackedHours: Number((totalTrackedSeconds / 3600).toFixed(2)),
        sentenceHoursOrdered,
        remainingHours: Math.max(0, Number((sentenceHoursOrdered - totalTrackedSeconds / 3600).toFixed(2))),
        byRoleHours: {
          support_vehicle: Number((byRole.support_vehicle / 3600).toFixed(2)),
          follow_vehicle: Number((byRole.follow_vehicle / 3600).toFixed(2)),
          observer: Number((byRole.observer / 3600).toFixed(2)),
          other: Number((byRole.other / 3600).toFixed(2)),
        },
      },
      items: limited,
    });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/community-service/sign-in", async (req, res) => {
  if (!(await requireAuthenticatedUser(req, res))) return;

  try {
    const userId = asTrimmedString(req.authIdentity?.uid);
    const sample = buildAttendanceSample(req.body || {}, "shift_sign_in");
    if (!sample.coordinate) {
      return res.status(400).json({ success: false, error: "gps_required_for_shift_sign_in" });
    }

    const db = ensureFirebaseAdmin();
    const [customerSnap, workerSnap, shiftsSnap] = await Promise.all([
      db.collection("customerCompliance").doc(userId).get(),
      db.collection("communityServiceWorkers").doc(userId).get(),
      db.collection("communityServiceShifts").where("userId", "==", userId).get(),
    ]);

    if (!workerSnap.exists) {
      return res.status(403).json({ success: false, error: "community_service_registration_required" });
    }

    const workerData = workerSnap.data() || {};
    if (asTrimmedString(workerData.status) !== "approved") {
      return res.status(403).json({ success: false, error: "community_service_worker_not_approved" });
    }

    const existingActive = shiftsSnap.docs
      .map((doc) => normalizeCommunityServiceShiftRecord(doc.id, doc.data() || {}))
      .find((item) => item.status === "active" && item.activeSession?.checkedInAtIso && !item.activeSession?.checkedOutAtIso);

    if (existingActive) {
      return res.json({ success: true, alreadyActive: true, item: existingActive });
    }

    const customerData = customerSnap.exists ? customerSnap.data() || {} : {};
    const nowIso = getIsoNow();
    const shiftRef = db.collection("communityServiceShifts").doc();
    const role = normalizeCommunityServiceRole(req.body?.role || req.body?.shiftRole || req.body?.serviceRole);
    const sentenceHoursOrdered = Math.max(
      0,
      toSafeNumber(req.body?.sentenceHoursOrdered, toSafeNumber(workerData?.sentenceHoursOrdered, 0))
    );

    const nextData = {
      userId,
      offenderName:
        asTrimmedString(req.body?.offenderName) ||
        asTrimmedString(workerData?.workerName) ||
        asTrimmedString(customerData?.userName || customerData?.customerName || req.authIdentity?.email) ||
        "Participant",
      offenderEmail:
        asTrimmedString(workerData?.workerEmail) ||
        asTrimmedString(customerData?.userEmail || customerData?.email || req.authIdentity?.email) ||
        null,
      role,
      status: "active",
      courtCaseNumber: asTrimmedString(req.body?.courtCaseNumber || workerData?.courtCaseNumber) || null,
      courtName: asTrimmedString(req.body?.courtName || workerData?.courtName) || null,
      assignedVehicleLabel: asTrimmedString(req.body?.assignedVehicleLabel || req.body?.vehicleLabel) || null,
      assignmentNote: asTrimmedString(req.body?.assignmentNote || req.body?.note) || null,
      sentenceHoursOrdered,
      totalTrackedSeconds: 0,
      sessions: [],
      lastSeenAtIso: nowIso,
      checkedInAtIso: nowIso,
      checkedOutAtIso: null,
      activeSession: {
        checkedInAtIso: nowIso,
        checkedOutAtIso: null,
        role,
        lastSeenAtIso: nowIso,
        attendanceMode: "in_person",
        lastCoordinate: sample.coordinate,
        locationLabel: sample.locationLabel,
        gpsSamples: limitEvidenceSamples([sample]),
      },
      createdAtIso: nowIso,
      updatedAtIso: nowIso,
    };

    await shiftRef.set(nextData, { merge: false });
    const createdSnap = await shiftRef.get();
    return res.status(201).json({ success: true, item: normalizeCommunityServiceShiftRecord(shiftRef.id, createdSnap.data() || {}) });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/community-service/:shiftId/heartbeat", async (req, res) => {
  if (!(await requireAuthenticatedUser(req, res))) return;

  try {
    const userId = asTrimmedString(req.authIdentity?.uid);
    const shiftId = asTrimmedString(req.params?.shiftId);
    if (!shiftId) {
      return res.status(400).json({ success: false, error: "shiftId is required" });
    }

    const sample = buildAttendanceSample(req.body || {}, "shift_heartbeat");
    if (!sample.coordinate) {
      return res.status(400).json({ success: false, error: "gps_required_for_shift_heartbeat" });
    }

    const shiftRef = ensureFirebaseAdmin().collection("communityServiceShifts").doc(shiftId);
    const existingSnap = await shiftRef.get();
    if (!existingSnap.exists) {
      return res.status(404).json({ success: false, error: "shift_not_found" });
    }

    const existingData = existingSnap.data() || {};
    if (asTrimmedString(existingData.userId) !== userId) {
      return res.status(403).json({ success: false, error: "shift_not_owned_by_user" });
    }

    const activeSession = isPlainObject(existingData.activeSession) ? existingData.activeSession : null;
    if (!activeSession?.checkedInAtIso || activeSession?.checkedOutAtIso || asTrimmedString(existingData.status) !== "active") {
      return res.status(400).json({ success: false, error: "shift_not_active" });
    }

    const nextActiveSession = {
      ...serializeFirestoreValue(activeSession),
      lastSeenAtIso: sample.capturedAtIso,
      lastCoordinate: sample.coordinate,
      locationLabel: sample.locationLabel || activeSession.locationLabel || null,
      gpsSamples: limitEvidenceSamples([
        ...(Array.isArray(activeSession.gpsSamples) ? activeSession.gpsSamples : []),
        sample,
      ]),
    };

    await shiftRef.set(
      {
        activeSession: nextActiveSession,
        lastSeenAtIso: sample.capturedAtIso,
        updatedAtIso: sample.capturedAtIso,
      },
      { merge: true }
    );

    const updatedSnap = await shiftRef.get();
    return res.json({ success: true, item: normalizeCommunityServiceShiftRecord(shiftId, updatedSnap.data() || {}) });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/community-service/:shiftId/sign-out", async (req, res) => {
  if (!(await requireAuthenticatedUser(req, res))) return;

  try {
    const userId = asTrimmedString(req.authIdentity?.uid);
    const shiftId = asTrimmedString(req.params?.shiftId);
    if (!shiftId) {
      return res.status(400).json({ success: false, error: "shiftId is required" });
    }

    const sample = buildAttendanceSample(req.body || {}, "shift_sign_out");
    if (!sample.coordinate) {
      return res.status(400).json({ success: false, error: "gps_required_for_shift_sign_out" });
    }

    const shiftRef = ensureFirebaseAdmin().collection("communityServiceShifts").doc(shiftId);
    const existingSnap = await shiftRef.get();
    if (!existingSnap.exists) {
      return res.status(404).json({ success: false, error: "shift_not_found" });
    }

    const existingData = existingSnap.data() || {};
    if (asTrimmedString(existingData.userId) !== userId) {
      return res.status(403).json({ success: false, error: "shift_not_owned_by_user" });
    }

    const activeSession = isPlainObject(existingData.activeSession) ? existingData.activeSession : null;
    if (!activeSession?.checkedInAtIso || activeSession?.checkedOutAtIso || asTrimmedString(existingData.status) !== "active") {
      return res.status(400).json({ success: false, error: "shift_not_active" });
    }

    const checkedOutAtIso = sample.capturedAtIso;
    const durationSeconds = Math.max(0, Math.floor((Date.parse(checkedOutAtIso) - Date.parse(activeSession.checkedInAtIso)) / 1000));
    const closedSession = {
      ...serializeFirestoreValue(activeSession),
      checkedOutAtIso,
      lastSeenAtIso: checkedOutAtIso,
      lastCoordinate: sample.coordinate || activeSession.lastCoordinate || null,
      locationLabel: sample.locationLabel || activeSession.locationLabel || null,
      gpsSamples: limitEvidenceSamples([
        ...(Array.isArray(activeSession.gpsSamples) ? activeSession.gpsSamples : []),
        sample,
      ]),
      durationSeconds,
    };

    const totalTrackedSeconds = Math.max(0, Math.floor(toSafeNumber(existingData.totalTrackedSeconds, 0))) + durationSeconds;

    await shiftRef.set(
      {
        status: "completed",
        activeSession: null,
        sessions: [...(Array.isArray(existingData.sessions) ? existingData.sessions : []), closedSession],
        totalTrackedSeconds,
        checkedOutAtIso,
        lastSeenAtIso: checkedOutAtIso,
        updatedAtIso: checkedOutAtIso,
      },
      { merge: true }
    );

    const updatedSnap = await shiftRef.get();
    return res.json({ success: true, item: normalizeCommunityServiceShiftRecord(shiftId, updatedSnap.data() || {}) });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.post("/background-check/start", async (req, res) => {
  try {
    const result = await submitBackgroundCheckRequest(req.body || {});
    return res.status(result.status === "pending" ? 202 : 200).json({
      success: true,
      ...result,
    });
  } catch (error) {
    return res.status(400).json({
      success: false,
      error: error.message,
    });
  }
});

app.get("/background-check/:driverId", async (req, res) => {
  try {
    if (!firebaseAdminDb) {
      return res.status(503).json({ success: false, error: "firebase_admin_required_for_background_checks" });
    }

    const driverId = asTrimmedString(req.params?.driverId);
    if (!driverId) {
      return res.status(400).json({ success: false, error: "driverId is required" });
    }

    const snapshot = await firebaseAdminDb.collection("drivers").doc(driverId).get();
    if (!snapshot.exists) {
      return res.status(404).json({ success: false, error: "driver_not_found" });
    }

    const data = snapshot.data() || {};
    return res.json({
      success: true,
      driverId,
      employeeDriverNumber: data.employeeDriverNumber || data.driverNumber || null,
      backgroundCheck: data.backgroundCheck || null,
      eligibility: data.eligibility || null,
    });
  } catch (error) {
    return res.status(500).json({ success: false, error: error.message });
  }
});

app.post("/background-check/webhook", async (req, res) => {
  try {
    const payload = req.body || {};
    const driverId = asTrimmedString(payload?.driverId || payload?.candidateId || payload?.applicantId);
    if (!driverId) {
      return res.status(400).json({ success: false, error: "driverId is required" });
    }

    const result = await applyBackgroundCheckDecision(driverId, payload);
    return res.json({ success: true, ...result });
  } catch (error) {
    return res.status(400).json({ success: false, error: error.message });
  }
});

app.post("/run-compliance-reminders", async (req, res) => {
  try {
    const result = await processComplianceReminders();
    return res.json({ success: true, ...result });
  } catch (error) {
    return res.status(500).json({ success: false, error: error.message });
  }
});

app.post("/run-community-service-compliance", async (req, res) => {
  if (!(await requireAdminAccess(req, res))) return;

  try {
    const result = await processCommunityServiceWorkerCompliance();
    return res.json({ success: true, ...result });
  } catch (error) {
    return res.status(500).json({ success: false, error: error.message });
  }
});

app.post("/send-retrieval-receipt", async (req, res) => {
  try {
    const payload = req.body || {};
    const customerEmail = payload.customerEmail;
    const customerPhone = payload.customerPhone;
    const hasEmail = Boolean(customerEmail);
    const hasPhone = Boolean(customerPhone);

    if (!hasEmail && !hasPhone) {
      return res.status(400).json({
        success: false,
        error: "At least one recipient contact is required (customerEmail or customerPhone).",
      });
    }

    const chargeResult = await chargeRetrievalPayment(payload);

    const [emailResult, smsResult] = await Promise.all([
      hasEmail
        ? sendRetrievalReceiptEmail(customerEmail, {
            ...payload,
            chargeResult,
          })
        : Promise.resolve({ attempted: false, accepted: false, skipped: true }),
      hasPhone
        ? sendRetrievalReceiptSms(customerPhone, payload)
        : Promise.resolve({ attempted: false, accepted: false, skipped: true }),
    ]);

      const identity = buildRetrievalIdentity(payload);

    const emailDelivered =
      Boolean(emailResult && emailResult.accepted) &&
      (!emailResult.activity || ["delivered", "processed", null].includes(emailResult.activity.status));

    const smsDelivered =
      Boolean(smsResult && smsResult.accepted) &&
      (!smsResult.finalStatus ||
        ["delivered", "sent", "queued"].includes(String(smsResult.finalStatus.status || smsResult.initialStatus || "")));

    const overallDelivered = hasEmail ? emailDelivered : smsDelivered;

    return res.json({
      success: overallDelivered,
      emailSent: Boolean(emailResult && emailResult.accepted),
      smsSent: Boolean(smsResult && smsResult.accepted),
      emailDelivered,
      smsDelivered,
      primaryChannel: hasEmail ? "email" : "sms",
      charge: chargeResult,
      retrievalIdentity: identity,
      channels: {
        email: emailResult,
        sms: smsResult,
      },
      actionRequired:
        smsResult && smsResult.a2pCampaignHint
          ? {
              provider: "twilio",
              code: 30034,
              message: smsResult.a2pCampaignHint,
            }
          : null,
      note:
        hasEmail && !smsDelivered
          ? "Receipt email remains the required delivery path. SMS is optional and will be included when Twilio delivery is available."
          : null,
      billingNote:
        chargeResult && chargeResult.requiresOnboardingPaymentMethod
          ? "Retrieval charging falls back to the membership payment method, but no saved membership method is stored yet."
          : null,
      taxIdUsed: payload.taxId || process.env.NONPROFIT_TAX_ID || null,
    });
  } catch (error) {
    console.error("Retrieval receipt endpoint failed:", error.message);
    return res.status(500).json({ success: false, error: error.message });
  }
});

app.post("/build-retrieval-identity", async (req, res) => {
  try {
    const payload = req.body || {};
    const identity = buildRetrievalIdentity(payload);

    return res.json({
      success: true,
      ...identity,
      actionRequired:
        identity.missingProfilePhotos.length > 0
          ? {
              message: "Profile photos are required for both customer and driver before pickup.",
              missing: identity.missingProfilePhotos,
            }
          : null,
    });
  } catch (error) {
    return res.status(500).json({ success: false, error: error.message });
  }
});

app.get("/retrieval-identity/:retrievalId", async (req, res) => {
  try {
    if (!firebaseAdminDb) {
      return res.status(503).json({
        success: false,
        error: "firebase_admin_unavailable",
      });
    }

    const retrievalId = asTrimmedString(req.params.retrievalId);
    if (!retrievalId) {
      return res.status(400).json({ success: false, error: "Missing retrievalId" });
    }

    const snapshot = await firebaseAdminDb.collection("retrieval").doc(retrievalId).get();
    if (!snapshot.exists) {
      return res.status(404).json({ success: false, error: "retrieval_not_found" });
    }

    const data = snapshot.data() || {};

    const identityPayload = {
      retrievalId,
      customerName: data.customerName || data.customer?.name || null,
      customerPhone: data.customerPhone || data.customer?.phone || null,
      customerProfilePhotoUrl:
        data.customerProfilePhotoUrl ||
        data.customerPhotoUrl ||
        data.customer?.profilePhotoUrl ||
        data.customer?.photoUrl ||
        data.customer?.avatarUrl ||
        null,
      driverName: data.driverName || data.driver?.name || null,
      driverPhone: data.driverPhone || data.driver?.phone || null,
      driverVehicleLabel:
        data.driverVehicleLabel ||
        data.driverVehicle ||
        data.driver?.vehicleLabel ||
        data.driver?.vehicle ||
        null,
      driverProfilePhotoUrl:
        data.driverProfilePhotoUrl ||
        data.driverPhotoUrl ||
        data.driver?.profilePhotoUrl ||
        data.driver?.photoUrl ||
        data.driver?.avatarUrl ||
        null,
    };

    const identity = buildRetrievalIdentity(identityPayload);

    return res.json({
      success: true,
      source: "firestore.retrieval",
      ...identity,
      actionRequired:
        identity.missingProfilePhotos.length > 0
          ? {
              message: "Profile photos are required for both customer and driver before pickup.",
              missing: identity.missingProfilePhotos,
            }
          : null,
    });
  } catch (error) {
    return res.status(500).json({ success: false, error: error.message });
  }
});

app.get("/verify-retrieval-receipt", async (req, res) => {
  try {
    const receiptId = String(req.query.retrievalId || "").trim();
    const email = String(req.query.customerEmail || "").trim();
    const phone = String(req.query.customerPhone || "").trim();

    if (!receiptId && !email && !phone) {
      return res.status(400).json({
        success: false,
        error: "Provide at least one query parameter: retrievalId, customerEmail, or customerPhone.",
      });
    }

    let twilioMessages = [];
    if (phone && process.env.TWILIO_ACCOUNT_SID && process.env.TWILIO_AUTH_TOKEN) {
      const twilio = require("twilio")(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);
      const list = await twilio.messages.list({ to: phone, limit: 20 });
      twilioMessages = list
        .filter((item) => !receiptId || String(item.body || "").includes(receiptId))
        .map((item) => ({
          sid: item.sid,
          status: item.status,
          errorCode: item.errorCode || null,
          errorMessage: item.errorMessage || null,
          dateSent: item.dateSent || null,
          body: item.body || null,
        }));
    }

    let sendGridMessage = null;
    if (email && receiptId) {
      sendGridMessage = await fetchSendGridRecentMessageBySubject(
        email,
        `Car Cab Org Retrieval Receipt ${receiptId}`
      );
    }

    return res.json({
      success: true,
      retrievalId: receiptId || null,
      sendGrid: sendGridMessage,
      twilio: twilioMessages,
    });
  } catch (error) {
    return res.status(500).json({ success: false, error: error.message });
  }
});

app.post("/", async (req, res) => {
  try {
    const apiKeySid = process.env.TWILIO_API_KEY_SID;
    const apiKeySecret = process.env.TWILIO_API_KEY_SECRET;
    const accountSid = process.env.TWILIO_ACCOUNT_SID;
    const authToken = process.env.TWILIO_AUTH_TOKEN;
    const verifySid = getEnvValue("TWILIO_VERIFY_SID", "TWILIO_VERIFY_SERVICE_SID");

    // Support two authentication methods:
    // 1) API Key SID + API Key Secret (preferred) + accountSid in options
    // 2) Account SID + Auth Token
    let client;
    if (apiKeySid && apiKeySecret && accountSid) {
      const twilio = require("twilio");
      client = twilio(apiKeySid, apiKeySecret, { accountSid });
    } else if (accountSid && authToken) {
      client = require("twilio")(accountSid, authToken);
    } else {
      return res.status(500).json({
        success: false,
        error: "Missing Twilio environment variables: provide API Key+Secret+Account SID or Account SID+Auth Token"
      });
    }

    const phone = req.body.phone;
    if (!phone) {
      return res.status(400).json({ success: false, error: "Missing phone" });
    }
    if (!verifySid) {
      return res.status(500).json({ success: false, error: "Missing Twilio Verify Service SID" });
    }

    const result = await client.verify.v2
      .services(verifySid)
      .verifications.create({ to: phone, channel: "sms" });

    return res.json({ success: true, sid: result.sid });
  } catch (err) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

app.post("/check-code", async (req, res) => {
  try {
    const apiKeySid = process.env.TWILIO_API_KEY_SID;
    const apiKeySecret = process.env.TWILIO_API_KEY_SECRET;
    const accountSid = process.env.TWILIO_ACCOUNT_SID;
    const authToken = process.env.TWILIO_AUTH_TOKEN;
    const verifySid = getEnvValue("TWILIO_VERIFY_SID", "TWILIO_VERIFY_SERVICE_SID");

    let client;
    if (apiKeySid && apiKeySecret && accountSid) {
      const twilio = require("twilio");
      client = twilio(apiKeySid, apiKeySecret, { accountSid });
    } else if (accountSid && authToken) {
      client = require("twilio")(accountSid, authToken);
    } else {
      return res.status(500).json({
        success: false,
        error: "Missing Twilio credentials for verification check",
      });
    }

    const phone = req.body.phone;
    const code = req.body.code;
    if (!phone || !code) {
      return res.status(400).json({ success: false, error: "Missing phone or code" });
    }
    if (!verifySid) {
      return res.status(500).json({ success: false, error: "Missing Twilio Verify Service SID" });
    }

    const result = await client.verify.v2
      .services(verifySid)
      .verificationChecks.create({ to: phone, code });

    if (result.status === "approved") {
      return res.json({ success: true, status: result.status });
    }

    return res.status(400).json({
      success: false,
      status: result.status,
      error: "Verification code is invalid or expired",
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

// Stripe donation endpoint
app.post("/create-session", async (req, res) => {
  try {
    const { amount, recurring, paymentType, payerName, payerEmail, payerPhone, customerId } = req.body;

    if (!amount || amount <= 0) {
      return res.status(400).json({ error: "Invalid amount" });
    }

    if (!process.env.STRIPE_SECRET_KEY) {
      return res.status(500).json({ error: "Stripe API key not configured" });
    }

    const lineItems = [
      {
        price_data: {
          currency: "usd",
          product_data: {
            name: "Car Cab Org Donation",
            description: recurring ? "Monthly donation" : "One-time donation"
          },
          unit_amount: amount,
          recurring: recurring ? { interval: "month" } : undefined
        },
        quantity: 1
      }
    ];

    const successUrl = asTrimmedString(process.env.CHECKOUT_SUCCESS_URL);
    const cancelUrl = asTrimmedString(process.env.CHECKOUT_CANCEL_URL);

    if (!successUrl || !cancelUrl) {
      return res.status(500).json({
        error: "CHECKOUT_SUCCESS_URL and CHECKOUT_CANCEL_URL must be configured",
      });
    }

    const session = await getStripeClient().checkout.sessions.create({
      payment_method_types: ["card"],
      mode: recurring ? "subscription" : "payment",
      line_items: lineItems,
      customer_email: payerEmail || undefined,
      phone_number_collection: { enabled: true },
      metadata: {
        paymentType: paymentType || "donation",
        customerId: customerId || "",
        payerName: payerName || "",
        payerEmail: payerEmail || "",
        payerPhone: payerPhone || "",
      },
      success_url: successUrl,
      cancel_url: cancelUrl
    });

    return res.json({ url: session.url });
  } catch (error) {
    console.error("Stripe error:", error);
    return res.status(500).json({ error: error.message });
  }
});

// ── Public impact stats (no auth required) ──────────────────────────────────
app.get("/stats/public", async (req, res) => {
  try {
    const db = ensureFirebaseAdmin();
    const [retrievalSnap, memberSnap, classSnap, completedSnap] = await Promise.all([
      db.collection("retrieval").count().get(),
      db.collection("customerCompliance").count().get(),
      db.collection("duiClasses").count().get(),
      db.collection("retrieval").where("status", "==", "completed").count().get(),
    ]);

    return res.json({
      success: true,
      stats: {
        totalRetrievals: retrievalSnap.data().count || 0,
        completedRetrievals: completedSnap.data().count || 0,
        totalMembers: memberSnap.data().count || 0,
        totalDuiClasses: classSnap.data().count || 0,
      },
    });
  } catch (error) {
    return res.status(500).json({ success: false, error: error.message });
  }
});

const port = process.env.PORT || 8080;

// ─── Membership Contract ─────────────────────────────────────────────────────

const CURRENT_CONTRACT_VERSION = "1.0";

app.post("/membership/sign-contract", async (req, res) => {
  if (!(await requireAuthenticatedUser(req, res))) return;
  try {
    const { db } = await ensureFirebaseAdmin();
    const userId = asTrimmedString(req.authIdentity?.uid);
    const signedName = asTrimmedString(req.body?.signedName);
    if (!signedName) {
      return res.status(400).json({ success: false, error: "signedName is required" });
    }
    const nowIso = getIsoNow();
    const contractRecord = {
      signedName,
      signedAtIso: nowIso,
      contractVersion: CURRENT_CONTRACT_VERSION,
      accepted: true,
    };
    await db.collection("customerCompliance").doc(userId).set(
      { membershipContract: contractRecord, updatedAtIso: nowIso },
      { merge: true }
    );
    return res.json({ success: true, contract: contractRecord });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

app.get("/membership/my-contract", async (req, res) => {
  if (!(await requireAuthenticatedUser(req, res))) return;
  try {
    const { db } = await ensureFirebaseAdmin();
    const userId = asTrimmedString(req.authIdentity?.uid);
    const snap = await db.collection("customerCompliance").doc(userId).get();
    const data = snap.exists ? snap.data() || {} : {};
    const contract = data.membershipContract || null;
    return res.json({ success: true, contract, currentVersion: CURRENT_CONTRACT_VERSION });
  } catch (error) {
    return res.status(error.statusCode || 500).json({ success: false, error: error.message });
  }
});

// ─────────────────────────────────────────────────────────────────────────────

const server = app.listen(port, () => {
  console.log("sendverification running on port " + port);
  initFirebaseAdmin();
  startComplianceReminderJob();
  startCommunityServiceComplianceJob();
});

server.on("error", (error) => {
  if (error && error.code === "EADDRINUSE") {
    console.error(`Startup failed: port ${port} is already in use.`);
    process.exit(1);
    return;
  }

  console.error("Startup failed:", error?.message || error);
  process.exit(1);
});
