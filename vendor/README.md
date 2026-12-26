# Why there is a piece of Arti here
`tor-circmgr` 0.49.0, as published by The Tor Project, with **one line** changed in `src/mgr.rs`:

```diff
-            match cm.consider_expiring_tunnel(&circ_id, exp_inst).await {
+            match cm.consider_expiring_tunnel(&circ_id, rt_copy.now()).await {
```
Without it, some minutes after the start the processor works for nothing. The correction is not ours: it is already in Arti's own code, but not yet in a version. It changes when old paths are checked, not how paths are chosen or how long they are. At the first Arti that includes it, this folder goes away.

If you use the library in your own program, copy the `[patch.crates-io]` lines of our `Cargo.toml`: Cargo does not pass them on.

Licence: MIT or Apache-2.0, as the original.
