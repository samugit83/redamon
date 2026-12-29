# Installed Core plugins

The core-updater unpacks each installed Core plugin into a folder here and records it in
`installed.json`. RedAmon builds, imports and reads only what that record names, after checking
the hash of its files, so a folder put here by hand does nothing. Install and remove plugins from
the Plugins page or with `./redamon.sh core-plugin`; do not edit this folder.
