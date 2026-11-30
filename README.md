# gradexia-push

Sends Firebase Cloud Messaging pushes for the Gradexia app while it is closed,
without the Blaze plan. A scheduled GitHub Actions job polls Firestore and calls
FCM v1 directly.

What it does every run:

- Reads `push_server/state.lastMessageMs` as the cursor.
- Lists rooms under `staff_chat` and `project_chats`, queries new `messages`
  with `createdAt` after the cursor, and pushes to each recipient's
  `users/{uid}.fcmTokens`.
- Sends announcements from `announcements` once each, then marks `pushedAt`.
- Drops tokens FCM reports as unregistered.

Setup: add the Firebase service account JSON as the repository secret
`FIREBASE_SERVICE_ACCOUNT`. Nothing else is needed; the schedule is in
`.github/workflows/push.yml`.
