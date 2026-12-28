# Firebase setup (≈5 minutes, free Spark plan)

Obsidian uses Firebase Authentication and Cloud Firestore through Google's REST APIs, so you configure the project inside the app and don't need to rebuild the APK.

1. Go to https://console.firebase.google.com and create a project (e.g. `obsidian-soc`). Google Analytics is not needed.
2. **Authentication → Get started → Sign-in method:** enable **Email/Password** and **Anonymous**.
3. **Firestore Database → Create database** (production mode, any region).
4. **Firestore → Rules:** paste the contents of [`firestore.rules`](firestore.rules) and publish.
5. **Project settings → General:** copy the **Web API key** and **Project ID**. If no Web API key is shown, add a Web app first.
6. In the app, tap the **cloud icon** in the top bar, paste both values, tap **Save project**, then **Create account** (or **Anonymous**).

## What gets stored

| Path | Purpose |
| --- | --- |
| `users/{uid}/scans/{id}` | Evidence vault: full scan report JSON with a SHA-256 seal. **Download & verify** rejects any report whose content no longer matches its seal or this phone's copy |
| `users/{uid}/findings/{id}` | Findings and remediation status, synced across devices |
| `users/{uid}/audit/{auto}` | Append-only audit trail (sign-ins, scans, uploads, rule changes) |
| `rulesets/{name}` | Team-shared detection rules. Pulled sets are hash-checked and fully validated before they are applied |

Access is limited by the security rules: each analyst can only read their own vault and audit log.

## Security finding during testing (fixed)

The first version of `firestore.rules` used one broad rule, `match /users/{uid}/{document=**}`, plus a stricter rule for the audit log. **Firestore OR-combines every rule that matches a path**, so the broad rule also granted write access to the audit log. The on-device test proved it: it was able to edit an existing audit event.

The fix gives each collection (`scans`, `findings`, `audit`) its own explicit rule. The audit log allows only `create` and `read`. The fix was verified over the REST API:

| Check | Expected | Result |
|---|---|---|
| Create audit event | allow | ✅ OK |
| Edit audit event | deny | ✅ PERMISSION_DENIED |
| Delete audit event | deny | ✅ PERMISSION_DENIED |
| Audit event without timestamp | deny | ✅ PERMISSION_DENIED |
| Upload scan with SHA-256 seal | allow | ✅ OK |
| Upload scan without seal | deny | ✅ PERMISSION_DENIED |
| Read another analyst's vault | deny | ✅ PERMISSION_DENIED |
| Any read without sign-in | deny | ✅ PERMISSION_DENIED |

