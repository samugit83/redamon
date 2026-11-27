# Bundled wordlists: notice of origin and modification

The files under `files/` are third-party wordlists, **not** covered by RedAmon's MIT licence. Each
keeps its own licence, whose text is in `LICENSES/` (the `licence_file` of its entry in
`catalog.yaml`). RedAmon redistributes them as separate files, unchanged in purpose.

A file whose `sha256` differs from its `upstream.sha256` was **modified by RedAmon**. Its catalog
entry records how (`cleaning`, `cleaning_removed`) and when (`modified`). The changes are limited
to removing lines and normalizing format; no line was added, except where a list was built
from structured upstream data (a CSV or YAML credential database converted to `user:pass`, or
a per-technology split of such a list).

## altdns

- Upstream: https://github.com/infosec-au/altdns (commit `6728272cbda8b8ceca4d59f4398e81df921853f2`)
- Licence: Apache-2.0 (`LICENSES/altdns.txt`)
- Files: 1; byte-identical to upstream: 1; modified: 0

## apiwordlist

- Upstream: https://github.com/chrislockard/api_wordlist (commit `5cc5064654bead48d02481c11d4a863de64e9688`)
- Licence: MIT (`LICENSES/apiwordlist.txt`)
- Files: 8; byte-identical to upstream: 4; modified: 4
- Modified by RedAmon on 2026-11-25: comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `apiwl-api-seen-in-wild`, `apiwl-api-seen-in-wild-paths`, `apiwl-objects-lowercase`, `apiwl-objects-uppercase`

## assetnote

- Upstream: https://wordlists.assetnote.io (commit `6dea231f4cbd356a637851b1c13b83de4da00adb`)
- Licence: Apache-2.0 (`LICENSES/assetnote.txt`)
- Files: 14; byte-identical to upstream: 6; modified: 8
- Modified by RedAmon on 2026-11-25: comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `an-asp-lowercase`, `an-aspx-asp-cfm-svc-ashx-asmx`, `an-aspx-lowercase`, `an-cgi-pl`, `an-do`, `an-jsp-jspa-do-action`, `an-parameters-top-1m`, `an-php`

## bflists

- Upstream: https://github.com/random-robbie/bruteforce-lists (commit `91be69f44c324861c101738ef1fc83804d7d6664`)
- Licence: Apache-2.0 (`LICENSES/bflists.txt`)
- Files: 53; byte-identical to upstream: 20; modified: 33
- Modified by RedAmon on 2026-11-25: comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `bf-api`, `bf-apk`, `bf-ashx`, `bf-asmx`, `bf-asp`, `bf-aspx`, `bf-bitnami`, `bf-cgi-bin`, `bf-cgi-files`, `bf-config`, `bf-dll`, `bf-dotfiles`, `bf-env`, `bf-exe`, `bf-ini`, `bf-iso`, `bf-js`, `bf-larv`, `bf-log`, `bf-old`, `bf-params`, `bf-pdfs`, `bf-perl-files`, `bf-php`, `bf-phpmyadmin`, `bf-phpunit`, `bf-ppk`, `bf-rar`, `bf-svc`, `bf-web-inf`, `bf-webconfig`, `bf-wp-content`, `bf-xlsx`

## changeme

- Upstream: https://github.com/ztgrace/changeme (commit `26fa2c3a3a3eb7c7161835edc5ddd6600f171249`)
- Licence: GPL-3.0 (`LICENSES/changeme.txt`)
- Files: 8; byte-identical to upstream: 0; modified: 8
- Modified by RedAmon on 2026-11-25, 2026-11-26: a prose comment header in the first lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; lines naming real-world hosts, addresses or e-mail addresses removed. Some lists were built from structured upstream data (merged or converted to user:pass).
- Modified files: `cm-changeme-combos`, `cm-changeme-combos-apache`, `cm-changeme-combos-cisco`, `cm-changeme-combos-ftp`, `cm-changeme-combos-ip-camera`, `cm-changeme-combos-printer`, `cm-changeme-combos-ssh`, `cm-changeme-combos-telnet`

## commonspeak2

- Upstream: https://github.com/assetnote/commonspeak2-wordlists (commit `a514ff1becb4254a4a11a14e668d9313a3a6f9ed`)
- Licence: Apache-2.0 (`LICENSES/commonspeak2.txt`)
- Files: 2; byte-identical to upstream: 0; modified: 2
- Modified by RedAmon on 2026-11-25: comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `cs2-aspx`, `cs2-rails-1k-sample-august-2018`

## defaultcreds

- Upstream: https://github.com/ihebski/DefaultCreds-cheat-sheet (commit `51e954eb51bf68585a336c2d73dcb87764c285fa`)
- Licence: MIT (`LICENSES/defaultcreds.txt`)
- Files: 33; byte-identical to upstream: 0; modified: 33
- Modified by RedAmon on 2026-11-25, 2026-11-26: a prose comment header in the first lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; lines naming real-world hosts, addresses or e-mail addresses removed. Some lists were built from structured upstream data (merged or converted to user:pass).
- Modified files: `dc-defaultcreds-combos`, `dc-defaultcreds-combos-apache`, `dc-defaultcreds-combos-artifactory`, `dc-defaultcreds-combos-avaya`, `dc-defaultcreds-combos-axis-camera`, `dc-defaultcreds-combos-cisco`, `dc-defaultcreds-combos-d-link`, `dc-defaultcreds-combos-fortinet`, `dc-defaultcreds-combos-ftp`, `dc-defaultcreds-combos-gitlab`, `dc-defaultcreds-combos-huawei`, `dc-defaultcreds-combos-ip-camera`, `dc-defaultcreds-combos-ipmi`, `dc-defaultcreds-combos-juniper`, `dc-defaultcreds-combos-metasploit`, `dc-defaultcreds-combos-mssql`, `dc-defaultcreds-combos-mysql`, `dc-defaultcreds-combos-netgear`, `dc-defaultcreds-combos-oracle`, `dc-defaultcreds-combos-postgresql`, `dc-defaultcreds-combos-printer`, `dc-defaultcreds-combos-rdp`, `dc-defaultcreds-combos-sap`, `dc-defaultcreds-combos-sitecore`, `dc-defaultcreds-combos-snmp`, `dc-defaultcreds-combos-ssh`, `dc-defaultcreds-combos-telnet`, `dc-defaultcreds-combos-tomcat`, `dc-defaultcreds-combos-ubiquiti`, `dc-defaultcreds-combos-vnc`, `dc-defaultcreds-combos-weblogic`, `dc-defaultcreds-combos-windows`, `dc-defaultcreds-combos-zyxel`

## dirsearch

- Upstream: https://github.com/maurosoria/dirsearch (commit `461705af2688ab6644b1f2bf738c46c55ee4d3da`)
- Licence: GPL-2.0 (`LICENSES/dirsearch.txt`)
- Files: 35; byte-identical to upstream: 30; modified: 5
- Modified by RedAmon on 2026-11-25: comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `ds-common`, `ds-conf`, `ds-dicc`, `ds-laravel`, `ds-yii`

## dmut

- Upstream: https://github.com/bp0lr/dmut (commit `c73334726a6365611142dbd31da4aad5c6b75c21`)
- Licence: MIT (`LICENSES/dmut.txt`)
- Files: 1; byte-identical to upstream: 0; modified: 1
- Modified by RedAmon on 2026-11-25: comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `dmut-words`

## dnscan

- Upstream: https://github.com/rbsec/dnscan (commit `281721e84f18512a574da0a4917a2eff1ec9549d`)
- Licence: GPL-3.0 (`LICENSES/dnscan.txt`)
- Files: 7; byte-identical to upstream: 7; modified: 0

## dnsgen

- Upstream: https://github.com/AlephNullSK/dnsgen (commit `7c98e7ecda2f626d49c47be9c98b234a2e4db5b7`)
- Licence: MIT (`LICENSES/dnsgen.txt`)
- Files: 1; byte-identical to upstream: 0; modified: 1
- Modified by RedAmon on 2026-11-25: comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `dg-words`

## fuzzdb

- Upstream: https://github.com/fuzzdb-project/fuzzdb (commit `5656ab25dc6bb43bae32236fab775658a90d7380`)
- Licence: BSD-3-Clause AND CC-BY-3.0 (`LICENSES/fuzzdb.txt`)
- Files: 74; byte-identical to upstream: 38; modified: 36
- fuzzdb is BSD-3-Clause and CC-BY-3.0 together; its Skipfish dictionaries are Apache-2.0, Copyright 2010 Michal Zalewski (all three texts are in `LICENSES/fuzzdb.txt`).
- Skipfish-derived lists (fdb-wordlistskipfish): upstream Skipfish dictionary, Copyright 2010 Michal Zalewski, licensed under the Apache License 2.0.
- Modified by RedAmon on 2026-11-25: a prose comment header in the first lines removed; comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; space-separated user/password pairs rewritten as user:pass; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `fdb-adfs`, `fdb-apache`, `fdb-apache-axis`, `fdb-bot-control-panels`, `fdb-cfm`, `fdb-cgi-microsoft`, `fdb-coldfusion`, `fdb-commonwebextensions`, `fdb-db2-default-userpass`, `fdb-drupal-plugins`, `fdb-frontpage`, `fdb-html`, `fdb-http-default-userpass`, `fdb-iis`, `fdb-joomla-exploitable`, `fdb-jsp`, `fdb-kitchensinkdirectories`, `fdb-logins`, `fdb-oracleappserver`, `fdb-php`, `fdb-php-php`, `fdb-postgres-default-userpass`, `fdb-ruby-rails`, `fdb-sap`, `fdb-shells`, `fdb-spanish`, `fdb-tftp`, `fdb-tomcat-mgr-default-userpass`, `fdb-unixdotfiles`, `fdb-upload-variants`, `fdb-weaksauce`, `fdb-weblogic`, `fdb-windows-asp`, `fdb-windows-aspx`, `fdb-wp-common-theme-files`, `fdb-wp-plugins-top225`

## fuzztxt

- Upstream: https://github.com/Bo0oM/fuzz.txt (commit `8512da9892c1f88b5a62b958bec4a6b2974d66ed`)
- Licence: WTFPL (`LICENSES/fuzztxt.txt`)
- Files: 2; byte-identical to upstream: 1; modified: 1
- Modified by RedAmon on 2026-11-25: comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `bo0om-fuzz`

## graphqlwl

- Upstream: https://github.com/Escape-Technologies/graphql-wordlist (commit `86d08adcb1b19c7985e59ebc15213a0d27bc27cc`)
- Licence: AGPL-3.0 (`LICENSES/graphqlwl.txt`)
- Files: 23; byte-identical to upstream: 23; modified: 0

## jeanphorn

- Upstream: https://github.com/jeanphorn/wordlist (commit `e9572ddafe97d9cdeb7298e0803866a4e6b3ad6e`)
- Licence: MIT (`LICENSES/jeanphorn.txt`)
- Files: 10; byte-identical to upstream: 2; modified: 8
- Modified by RedAmon on 2026-11-25: a prose comment header in the first lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; lines naming real-world hosts, addresses or e-mail addresses removed.
- Modified files: `jp-admin`, `jp-chinese-weak`, `jp-common-small`, `jp-databases`, `jp-ftp`, `jp-iot`, `jp-ssh`, `jp-web`

## kaonashi

- Upstream: https://github.com/kaonashi-passwords/Kaonashi (commit `adac72c2bb419fb7c9799ab07b11a4eb667be98d`)
- Licence: GPL-3.0 (`LICENSES/kaonashi.txt`)
- Files: 4; byte-identical to upstream: 4; modified: 0

## manypasswords

- Upstream: https://github.com/many-passwords/many-passwords (commit `c3ff9d85c540966520ee796f7d87d2991d401da4`)
- Licence: GPL-2.0 (`LICENSES/manypasswords.txt`)
- Files: 12; byte-identical to upstream: 0; modified: 12
- Modified by RedAmon on 2026-11-25, 2026-11-26: a prose comment header in the first lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; lines naming real-world hosts, addresses or e-mail addresses removed. Some lists were built from structured upstream data (merged or converted to user:pass).
- Modified files: `mp-manypasswords-combos`, `mp-manypasswords-combos-apache`, `mp-manypasswords-combos-axis-camera`, `mp-manypasswords-combos-cisco`, `mp-manypasswords-combos-d-link`, `mp-manypasswords-combos-fortinet`, `mp-manypasswords-combos-huawei`, `mp-manypasswords-combos-juniper`, `mp-manypasswords-combos-netgear`, `mp-manypasswords-combos-oracle`, `mp-manypasswords-combos-sap`, `mp-manypasswords-combos-zyxel`

## n0kovo

- Upstream: https://github.com/n0kovo/n0kovo_subdomains (commit `7b922cd6d6d2cb190030cfe719269170d3143692`)
- Licence: GPL-3.0 (`LICENSES/n0kovo.txt`)
- Files: 2; byte-identical to upstream: 0; modified: 2
- Modified by RedAmon on 2026-11-25: comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `n0k-n0kovo-subdomains-small`, `n0k-n0kovo-subdomains-tiny`

## nettacker

- Upstream: https://github.com/OWASP/Nettacker (commit `61bab4e59543139e9d9cdf249c2807e7d6110bcb`)
- Licence: Apache-2.0 (`LICENSES/nettacker.txt`)
- Files: 7; byte-identical to upstream: 1; modified: 6
- Modified by RedAmon on 2026-11-25: comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `nt-config-wordlist`, `nt-dir-wordlist`, `nt-pma-wordlist`, `nt-wp-plugin-small`, `nt-wp-theme-small`, `nt-wp-timethumbs`

## nsarules

- Upstream: https://github.com/NSAKEY/nsa-rules (commit `bd820e8e3cfbd2f28c085f149ee3a01e2d72a2f7`)
- Licence: Fair (`LICENSES/nsarules.txt`)
- Files: 4; byte-identical to upstream: 4; modified: 0

## pantagrule

- Upstream: https://github.com/rarecoil/pantagrule (commit `eb471c7dd9b4fc0c4bcb1fb50ee0772f34ee9648`)
- Licence: MIT (`LICENSES/pantagrule.txt`)
- Files: 7; byte-identical to upstream: 4; modified: 3
- Modified by RedAmon on 2026-11-25: line endings normalized to LF, byte-order mark removed.
- Modified files: `pg-pantagrule-one-royce`, `pg-pantagrule-private-v5-hybrid`, `pg-pantagrule-private-v5-one`

## paramminer

- Upstream: https://github.com/PortSwigger/param-miner (commit `e43e3b16be11117ed67cfde60e80acf2e95a4adc`)
- Licence: Apache-2.0 (`LICENSES/paramminer.txt`)
- Files: 2; byte-identical to upstream: 0; modified: 2
- Modified by RedAmon on 2026-11-25: comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `pm-assetnote-params`, `pm-headers`

## probable

- Upstream: https://github.com/berzerk0/Probable-Wordlists (commit `2df55facf06c7742f2038a8f6607ea9071596128`)
- Licence: CC-BY-SA-4.0 (`LICENSES/probable.txt`)
- Files: 8; byte-identical to upstream: 6; modified: 2
- Modified by RedAmon on 2026-11-25: a prose comment header in the first lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; lines naming real-world hosts, addresses or e-mail addresses removed.
- Modified files: `pw-password-default-probwl`, `pw-top304thousand-probable-v2`

## routersploit

- Upstream: https://github.com/threat9/routersploit (commit `723b574c36ae202857e3f93e4f3c2ab9a1638ed4`)
- Licence: BSD-3-Clause (`LICENSES/routersploit.txt`)
- Files: 3; byte-identical to upstream: 2; modified: 1
- Modified by RedAmon on 2026-11-25: a prose comment header in the first lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; lines naming real-world hosts, addresses or e-mail addresses removed.
- Modified files: `rsf-passwords`

## samlists

- Upstream: https://github.com/the-xentropy/samlists (commit `fa161cbe918432e6593602cd628fc8035366bf35`)
- Licence: MIT (`LICENSES/samlists.txt`)
- Files: 14; byte-identical to upstream: 2; modified: 12
- Modified by RedAmon on 2026-11-25: comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `sam-sam-cc-parameters-lowercase-all`, `sam-sam-cc-parameters-mixedcase-all`, `sam-sam-gh-directories-lowercase-top10000`, `sam-sam-gh-directories-lowercase-top100000`, `sam-sam-gh-directories-mixedcase-top10000`, `sam-sam-gh-directories-mixedcase-top100000`, `sam-sam-gh-files-lowercase-top1000`, `sam-sam-gh-files-lowercase-top10000`, `sam-sam-gh-files-lowercase-top100000`, `sam-sam-gh-files-mixedcase-top1000`, `sam-sam-gh-files-mixedcase-top10000`, `sam-sam-gh-files-mixedcase-top100000`

## seclists

- Upstream: https://github.com/danielmiessler/SecLists (commit `db925350dc6512707b51427caf1822aa31f73c0e`)
- Licence: MIT (`LICENSES/seclists.txt`)
- Files: 383; byte-identical to upstream: 251; modified: 132
- Sub-licences inside this source: CC-BY-SA-3.0, GPL-2.0, GPL-3.0 (texts in `LICENSES/`)
- Skipfish-derived lists (sl-extensions-skipfish): upstream Skipfish dictionary, Copyright 2010 Michal Zalewski, licensed under the Apache License 2.0.
- Modified by RedAmon on 2026-11-25, 2026-11-26: a prose comment header in the first lines removed; comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; space-separated user/password pairs rewritten as user:pass; password,username lines rewritten as user:pass; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; lines in cp1252/Latin-1 re-encoded as UTF-8; surrounding whitespace trimmed. Some lists were built from structured upstream data (merged or converted to user:pass).
- Modified files: `sl-100k-most-used-passwords-ncsc`, `sl-2023-200-most-used-passwords`, `sl-2024-197-most-used-passwords`, `sl-adobe-aem-2021`, `sl-adobecq-aem-2017`, `sl-all`, `sl-all-dirs`, `sl-all-extensionless`, `sl-apache-tomcat`, `sl-api-endpoints-res`, `sl-api-seen-in-wild`, `sl-bluedit`, `sl-cgi-http-post`, `sl-cgi-microsoft`, `sl-cgi-xplatform`, `sl-cgis`, `sl-chinese-common-password-list-top-100000`, `sl-cirt-default-usernames`, `sl-cirt-net-collection`, `sl-citrix`, `sl-clarkson-university-82`, `sl-cms-configuration-files`, `sl-coldfusion`, `sl-combined-directories`, `sl-common`, `sl-common-db-backups`, `sl-common-directories`, `sl-common-php-filenames`, `sl-commonbackdoors-php`, `sl-cryptominers`, `sl-darkweb2017-top-10000`, `sl-default-passwords`, `sl-dirbuster-2007-directory-list-2-3-medium`, `sl-dirbuster-2007-directory-list-2-3-small`, `sl-dirbuster-2007-directory-list-lowercase-2-3-medium`, `sl-dirbuster-2007-directory-list-lowercase-2-3-small`, `sl-django`, `sl-domino-dirs-coldfusion39`, `sl-domino-endpoints-coldfusion39`, `sl-domino-files`, `sl-dotnetnuke`, `sl-drupal`, `sl-dsstorewordlist`, `sl-elmah-debugger`, `sl-flyspray-1-0rc4`, `sl-ftp-betterdefaultpasslist`, `sl-german-common-password-list-top-1000`, `sl-german-common-password-list-top-10000`, `sl-german-common-password-list-top-100000`, `sl-greatest-books-of-all-time-lowercase`, `sl-greatest-books-of-all-time-original`, `sl-greatest-books-of-all-time-uppercase`, `sl-ibm-websphere-application-server`, `sl-iis`, `sl-ini`, `sl-ispsystem-billmanager-api`, `sl-italian-subdomains`, `sl-joomla-plugins`, `sl-keyboard-combinations`, `sl-liferay-dxp-default-portlets`, `sl-lowercase-headers`, `sl-mcp-server`, `sl-microsoft-forefront-identity-manager`, `sl-mirai-botnet`, `sl-mssql-betterdefaultpasslist`, `sl-mssql-passwords-nansh0u-guardicore`, `sl-multiplesources-passwords-fabian-fingerle-de`, `sl-multiplesources-users-fabian-fingerle-de`, `sl-namelist`, `sl-objects`, `sl-oracle-betterdefaultpasslist`, `sl-oracle-ebs-passwordlist`, `sl-oracle-ebs-userlist`, `sl-oracle-ebs-wordlist`, `sl-oracle-weblogic`, `sl-php`, `sl-piwik-3-0-4`, `sl-pulsesecure-vpn`, `sl-pwdb-top-100000`, `sl-python-heralding-sep2019`, `sl-quickhits`, `sl-raft-large-directories`, `sl-raft-large-directories-lowercase`, `sl-raft-large-extensions`, `sl-raft-large-extensions-lowercase`, `sl-raft-large-files`, `sl-raft-large-files-lowercase`, `sl-raft-medium-directories`, `sl-raft-medium-directories-lowercase`, `sl-raft-medium-extensions`, `sl-raft-medium-extensions-lowercase`, `sl-raft-medium-files`, `sl-raft-medium-files-lowercase`, `sl-raft-small-directories`, `sl-raft-small-directories-lowercase`, `sl-raft-small-extensions`, `sl-raft-small-extensions-lowercase`, `sl-rockyou-70`, `sl-rockyou-75`, `sl-routers-default-passwords`, `sl-routers-default-users`, `sl-rssfeed-files`, `sl-salesforce-aura-objects`, `sl-sap-analytics-cloud`, `sl-sap-netweaver`, `sl-scraped-jwt-secrets`, `sl-services-names`, `sl-sharepoint`, `sl-sharepoint-ennumeration`, `sl-shubs-stackoverflow`, `sl-sortedcombined-knock-dnsrecon-fierce-reconng`, `sl-spanish-1000-common-usernames-and-passwords`, `sl-ssh-betterdefaultpasslist`, `sl-subdomains-spanish`, `sl-subdomains-top1million-110000`, `sl-subdomains-top1million-20000`, `sl-subdomains-top1million-5000`, `sl-swagger`, `sl-symphony-267-xslt-cms`, `sl-telnet-betterdefaultpasslist`, `sl-telnet-phenoelit`, `sl-unixdotfiles`, `sl-uppercase-headers`, `sl-uri-from-top-55-most-popular-apps`, `sl-url-params-from-top-55-most-popular-apps`, `sl-versioning-metafiles`, `sl-windows-betterdefaultpasslist`, `sl-wp-themes`, `sl-xato-net-10-million-passwords-100`, `sl-xato-net-10-million-passwords-1000`, `sl-xato-net-10-million-passwords-10000`, `sl-xato-net-10-million-passwords-100000`

## subbrute

- Upstream: https://github.com/TheRook/subbrute (commit `07d29259c337787bf33626ddc1a713275cf9bc9b`)
- Licence: GPL-3.0 (`LICENSES/subbrute.txt`)
- Files: 1; byte-identical to upstream: 0; modified: 1
- Modified by RedAmon on 2026-11-25: comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `sb-names-small`

## trickest

- Upstream: https://github.com/trickest/wordlists (commit `d8a5a22d1f27948120a106690063384de9155025`)
- Licence: MIT (`LICENSES/trickest.txt`)
- Files: 83; byte-identical to upstream: 30; modified: 53
- Modified by RedAmon on 2026-11-25: comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; robots.txt wildcard lines removed and $ anchors stripped; surrounding whitespace trimmed.
- Modified files: `tr-aimeos-all-levels`, `tr-bagisto-all-levels`, `tr-bolt-all-levels`, `tr-craftcms-all-levels`, `tr-crater-all-levels`, `tr-directus-all-levels`, `tr-django-cms-all-levels`, `tr-dolibarr`, `tr-dolibarr-all-levels`, `tr-drupal`, `tr-erpnext-all-levels`, `tr-espocrm-all-levels`, `tr-fatfreecrm-all-levels`, `tr-flarum-all-levels`, `tr-forkcms`, `tr-forkcms-all-levels`, `tr-ghost`, `tr-ghost-all-levels`, `tr-grav-all-levels`, `tr-joomla-all-levels`, `tr-keystonejs-all-levels`, `tr-laravel-all-levels`, `tr-mautic`, `tr-mautic-all-levels`, `tr-modx-all-levels`, `tr-nopcommerce`, `tr-nopcommerce-all-levels`, `tr-octobercms-all-levels`, `tr-opencart`, `tr-opencart-all-levels`, `tr-opensourcepos-all-levels`, `tr-pagekit-all-levels`, `tr-phpbb-all-levels`, `tr-pico-all-levels`, `tr-prestashop-all-levels`, `tr-pyrocms-all-levels`, `tr-shopware`, `tr-snipe-it-all-levels`, `tr-strapi-all-levels`, `tr-suitecrm-all-levels`, `tr-sylius-all-levels`, `tr-tomcat`, `tr-tomcat-all-levels`, `tr-top-100`, `tr-top-1000`, `tr-umbraco-cms`, `tr-woocommerce`, `tr-woocommerce-all-levels`, `tr-wordpress-all-levels`, `tr-yetiforcecrm`, `tr-yetiforcecrm-all-levels`, `tr-zammad`, `tr-zammad-all-levels`

## usernameanarchy

- Upstream: https://github.com/urbanadventurer/username-anarchy (commit `e0631915ee90afb7ffcabf7900043927ef2f8934`)
- Licence: MIT (`LICENSES/usernameanarchy.txt`)
- Files: 6; byte-identical to upstream: 6; modified: 0

## vhostscan

- Upstream: https://github.com/codingo/VHostScan (commit `acc7890071fac294b2b8be4f22fb7c609c837daa`)
- Licence: GPL-3.0 (`LICENSES/vhostscan.txt`)
- Files: 6; byte-identical to upstream: 1; modified: 5
- Modified by RedAmon on 2026-11-25: comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `vhs-cloud-modern`, `vhs-common-vhosts`, `vhs-pentest-focused`, `vhs-testing`, `vhs-virtual-host-scanning`

## wfuzz

- Upstream: https://github.com/xmendez/wfuzz (commit `2263cd0932fef333118cd197656f709141bab615`)
- Licence: GPL-2.0 (`LICENSES/wfuzz.txt`)
- Files: 27; byte-identical to upstream: 10; modified: 17
- Modified by RedAmon on 2026-11-25: a prose comment header in the first lines removed; comment lines removed; duplicate lines removed (first occurrence kept); line endings normalized to LF, byte-order mark removed; payload, control-character and junk lines removed; lines naming real-world hosts, addresses or e-mail addresses removed; surrounding whitespace trimmed.
- Modified files: `wf-big`, `wf-catala`, `wf-cgis`, `wf-common-pass`, `wf-domino`, `wf-euskera`, `wf-fatwire`, `wf-fatwire-pagenames`, `wf-iis`, `wf-medium`, `wf-sharepoint`, `wf-tomcat`, `wf-vignette`, `wf-weblogic`, `wf-websphere`, `wf-ws-dirs`, `wf-ws-files`
