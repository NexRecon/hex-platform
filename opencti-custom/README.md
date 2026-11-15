# OpenCTI 6.2.18 local geography overlay

This image extends the existing authenticated OpenCTI UI. The addon uses the current user's same-origin GraphQL session; it contains no embedded token. The backend synchronizer uses the existing server-side API configuration and does not expose a new port.

## Rebuild and upgrades

Run `scripts/start-geography.ps1 -Build -Offline` from the repository after changing files. Never rely on `docker cp` edits alone: recreating a container discards them. The Dockerfile copies the addon and applies `patch-front.cjs` during the build.

The patch pins upstream `opencti/platform:6.2.18`, checks the original bundle SHA-256 (`e42f965e27d444670744dcc1ef4b64c4ab20c476bd64eccfee38306349a535db`), and requires exact unique patch anchors. A changed upstream bundle fails the build. Output bundle names change to prevent stale cached frontend code.

Patch behavior: pass country feature clicks to the local addon, pass widget dates and the `osint_geo` flag to it, and retain a selectable base map when this custom widget has no assigned reports. The addon binds its country click behavior only when `osint_geo` is enabled, so the default Home `Targeted countries` map keeps its original meaning. The Home link opens the native custom dashboard where the header date filters work. Paths and Leaflet containers use OpenCTI's `noDrag` cancellation class so dashboard dragging does not swallow clicks. Keyboard Enter/Space is supported. The addon CSS and JS receive a content-based URL version on rebuild to prevent stale browser cache.

Before upgrading OpenCTI, preserve this directory, compose overrides and MongoDB; review the new upstream map components, port the patch, update the version/hash deliberately, then repeat isolated country assignment, reassignment, unassignment, date-range and UI click checks. Retention of these files does not guarantee automatic compatibility with future OpenCTI versions. Do not simply bypass the hash guard.

Upstream references:
- https://github.com/OpenCTI-Platform/opencti/tree/6.2.18/opencti-platform/opencti-front
- Country names and positions are copied from the same version's country catalog to match the native map. This is a version-matched catalog, not a claim of current geopolitical nomenclature.

## Rollback

Stop `geography-sync`, then recreate only `opencti` with the original `opencti/platform:6.2.18` image through the base TI compose configuration, omitting the geography override. Keep the database and volumes. Existing reports, labels and country relations remain as data; only the custom UI and automatic synchronization stop. Re-enable the override and rerun the start script to restore the addon.

The synchronizer removes only relationship IDs recorded in its `geography_links` ledger. Back up this collection with MongoDB. Reporting encrypted evidence additionally requires the persistent `reporting-key` volume; never discard it during a UI rollback.
