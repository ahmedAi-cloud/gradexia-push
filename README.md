
## Changes (scale update)

- One collection-group query on `messages` finds new chat messages for every room (1 read when nothing is new). **Needs a collection-group index**: Firebase console > Firestore > Indexes > Single field > Add exemption, Collection ID `messages`, Field `createdAt`, Collection group, Ascending (the worker logs the console link in its first failing run).
- Announcements: only those newer than `push_server/state.lastAnnouncementMs` are read; sent once, in one pass, 20 pushes in parallel.
- Cursors live in memory; Firestore is read only at start of a run.
- Chat messages older than 3 days (`RETENTION_DAYS`) are deleted every 30 minutes, 300 at a time. The service account bypasses security rules, so no rules change is needed.
