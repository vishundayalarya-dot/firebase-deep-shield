'use strict';

/**
 * Intentionally vulnerable Cloud Functions used as an audit fixture.
 * Do not deploy this code.
 */

const functions = require('firebase-functions');
const admin = require('firebase-admin');

admin.initializeApp();

const db = admin.firestore();
const bucket = admin.storage().bucket();

// Vulnerable: onRequest has no verifyIdToken and no Bearer token check.
exports.exportUserData = functions.https.onRequest(async (req, res) => {
  const userId = req.query.userId;
  const snapshot = await db.collection('users').doc(userId).get();
  res.json(snapshot.data() || {});
});

// Vulnerable: onCall never checks request.auth or context.auth.
exports.grantCredits = functions.https.onCall(async (data, context) => {
  const { userId, amount } = data;
  await db.collection('users').doc(userId).update({ credits: amount });
  return { ok: true };
});

// Safe example: checks context.auth before doing any work.
exports.whoami = functions.https.onCall((data, context) => {
  if (!context.auth) {
    throw new functions.https.HttpsError('unauthenticated', 'Sign in first.');
  }
  return { uid: context.auth.uid };
});

// Vulnerable: no authentication, and req.query controls the Storage path.
exports.uploadAvatar = functions.https.onRequest(async (req, res) => {
  const filePath = `avatars/${req.query.userId}/${req.query.fileName}`;
  await bucket.file(filePath).save(req.body, {
    contentType: req.query.contentType || 'application/octet-stream',
  });
  res.send({ ok: true, path: filePath });
});

// Vulnerable: hardcoded service account private key (fake test material).
const legacyServiceAccount = {
  type: 'service_account',
  project_id: 'legacy-project',
  private_key_id: '0000000000000000000000000000000000000000',
  private_key:
    '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VulnerableSampleKeyMaterialOnlyNotARealKey\n-----END PRIVATE KEY-----\n',
  client_email: 'legacy@legacy-project.iam.gserviceaccount.com',
};

void legacyServiceAccount;
