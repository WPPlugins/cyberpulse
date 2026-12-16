=== CyberPulse — Advanced Security & Bot Protection ===
Contributors: gataurus
Tags: security, firewall, bot-protection, ip-blocking, brute-force
Requires at least: 5.3
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 5.9.2.5
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

🛡️ Real-time security firewall with IP blocking. Blocks bots, brute force attacks, XSS, and AI scrapers. 13 languages, lightweight, clean interface.

== Description ==

🛡️ CyberPulse (Cyber Pulse) is a powerful security firewall with IP blocking and whitelist that protects your website 24/7.

Every request is analyzed in real time. Bots, scanners, and attackers are blocked instantly — before they reach your site. The plugin detects suspicious behavior, blocks AI data collectors like GPTBot and ClaudeBot, and stops brute force attacks with automatic IP bans.

**Why Choose Cyber Pulse:**

* ⚡ **Real-Time Protection** — monitors every request and blocks threats instantly
* 🍃 **Lightweight & Fast** — minimal database load, logs stored in files with automatic cleanup
* 🌍 **13 languages** — Russian, English, German, French, Italian, Spanish, Portuguese, Dutch, Polish, Turkish, Chinese, Japanese, Korean
* 🚀 **Easy to Use** — install and protect your site in under a minute
* 🚫 **Clean Interface** — no third-party ads; a single, non-intrusive link to the optional PRO edition
* 🔗 **Works with Caching** — compatible with WP Rocket, W3 Total Cache, LiteSpeed Cache, and CDN services

**Protection Features:**

* 🤖 AI Scraping Protection — blocks GPTBot, ClaudeBot, PerplexityBot, CCBot, and other AI data collectors
* 🛡️ Server-level `.htaccess` protection — optional (opt-in) blocking of sensitive files and AI bots directly at the Apache/LiteSpeed level
* 🔍 Multi-layer bot detection (15 independent checks plus a weighted score across User-Agent, HTTP headers, Referer, Accept-Language, browser headers and request behaviour)
* 🔐 Brute force protection — counts only real login POSTs and escalates through a punishment ladder: temporary block → one-week IP ban → subnet ban only after a confirmed mass attack
* ⚖️ Weighted bot score with a challenge band — weak signals together lead to a proof-of-work check instead of an outright ban, so corporate VPNs and privacy relays are not treated as bots
* 🧩 Verified-crawler table — every crawler User-Agent is bound to the domains and network (ASN) it may come from, so a forged "Googlebot" fails even with a matching reverse DNS name
* 🌍 IP Management — block IPs, subnets (/24), whitelist trusted addresses, detect visitor country by IP
* 📁 WordPress system files hiding — blocks access to wp-config.php, .env, .git, and other sensitive files
* ⏱️ Rate Limiting — configurable request limits to prevent DDoS and aggressive scraping
* ✅ IP Whitelist — manual and automatic (server IP, search engines, administrator IPs)
* 🔒 Force HTTPS redirect — automatic 301 redirect from HTTP to HTTPS with proxy-loop protection
* 🛡️ XSS attack protection — blocks cross-site scripting in requests
* 🧱 SQL injection detection — injection syntax in URLs and form data is blocked alongside the XSS check
* 🛡️ CSP headers with `X-Frame-Options` — the browser is told which origins it may load from, so injected markup cannot pull in an attacker's resource
* ✂️ File editor lock — disables the built-in plugin/theme PHP editors (`DISALLOW_FILE_EDIT`), a favourite target for a hijacked admin session
* ⏱️ REST API rate limiting — the API cannot be walked as a bulk export (60 requests/min for guests, 300 for logged-in users)
* 🔎 404 scanner detection — blocks vulnerability scanners by excessive 404 errors
* 🔒 URL Firewall — manual path blocking for specific endpoints
* 👤 User-Agent blacklist with statistics — block specific bots by User-Agent
* 🔗 Referer verification — blocks suspicious requests without proper Referer header
* 📊 Security score dashboard — hourly attack histogram, fix recommendations
* 📧 Email alerts on attack spikes
* 📝 Event audit log — track logins, settings changes, and plugin activity
* 🎨 Dark & Light theme for admin panel

== Installation ==

1. Go to **Plugins → Add New** in your WordPress admin
2. Search for "CyberPulse"
3. Click **Install Now** and then **Activate**
4. Navigate to **CyberPulse** in the admin menu
5. ✅ Your site is protected — default settings provide optimal security

== Frequently Asked Questions ==

= 🔍 What is CyberPulse? =

CyberPulse (also written as Cyber Pulse) is a powerful security firewall for WordPress that protects your site from bots, scanners, and brute force attacks in real time.

= 🌍 How does IP blocking work? =

CyberPulse analyses every request locally against its own detection rules and blocks suspicious IPs or entire /24 subnets. You can also manually block IPs, subnets (CIDR), and whitelist trusted IP addresses.

= 🔍 How does bot detection work? =

CyberPulse analyses every request with 15 independent checks plus a weighted score: User-Agent, HTTP headers, Accept-Language, Referer, browser headers (Sec-Fetch-*), and request behaviour. Suspicious requests are blocked automatically with temporary or permanent IP bans.

= ⚡ Does it slow down my site? =

No. CyberPulse is designed to be lightweight. All checks use efficient caching, and logs are stored in files; the database keeps only settings and small counters. It works smoothly with high-traffic sites.

= 🔗 Is it compatible with caching and CDN services? =

Yes. Cyber Pulse works with WP Rocket, W3 Total Cache, LiteSpeed Cache, Cloudflare, and other CDN and caching solutions. Real visitor IPs are correctly detected via proxy headers.

= 🔎 Will it block search engines? =

No. Google, Bing, Yandex, Baidu, DuckDuckGo, and other legitimate search bots are automatically detected and whitelisted by IP subnet and User-Agent signature.

= ✅ Can I whitelist my IP or specific services? =

Yes. You can whitelist IPs, subnets (CIDR), hostnames, User-Agent patterns, and specific URL paths. Administrators are automatically whitelisted on login.

= 🔐 How does brute force protection work? =

When failed login attempts exceed the limit (default: 5 attempts in 15 minutes), the IP gets a temporary block; if 3 or more addresses of the same /24 submit credentials, the whole subnet is banned permanently.

= 🤖 Does it protect against AI scraping? =

Yes. Cyber Pulse blocks known AI training bots: GPTBot (OpenAI), ClaudeBot (Anthropic), PerplexityBot, CCBot (Common Crawl), and others. AI scrapers are detected by User-Agent and IP signatures. For maximum performance, you can optionally enable `.htaccess` protection to block them before PHP even loads.

= ⭐ How is this different from other security plugins? =

CyberPulse offers AI scraping protection, 13 languages out of the box, a real-time dashboard with hourly attack histogram, and a clean interface without third-party ads. It's lightweight and stores logs in files — not in your database.

= 🛡️ Is there a PRO version? =

Yes. PRO adds 2FA authentication, geo-blocking (195 countries), DDoS protection, malware scanner, content copy protection, file integrity monitoring, and more. [Learn more](https://cyberpulse-security.com/)

== Screenshots ==

1. 📊 Main dashboard with real-time statistics and hourly histogram
2. 🛡️ Security score assessment with fix recommendations
3. 🚫 Blocked bots log with detailed analysis
4. 📁 Page tracking and traffic analytics
5. ✅ Whitelist management panel
6. ⚙️ Security settings with multiple bot detection options

== Changelog ==

= 5.9.2.5 =
* 🌍 **Fixed: a language switch did not take effect until a manual page reload.** `cybersec_translate()` kept the resolved locale in a `static $locale_cache`, so `cybersec_locale_reset()` — which only clears the `$GLOBALS['cybersec_locale_memo']` the resolver actually uses — had no effect on it. The AJAX save path re-renders the panel in the same request to build its JSON payload, so every string in that payload (including the confirmation toast) still came back in the old language, and the interface only changed after a manual refresh. The translator now re-reads the memoized-in-a-global locale on each call, which restores the per-string cost to a single `isset()` while making the reset actually work.
* 🐞 **Fixed: the "Retry" label of a failed save was always English.** `cyberpulse-admin.js` asks for `t('retry', 'Retry')` in both the floating save bar and the native buttons, but the key was never declared in the localised `cybersecAdmin.i18n` object — so the fallback showed up inside an otherwise fully translated panel. The key is now localised, and a `Retry` entry (translated for all 13 locales) was added to the dictionaries.
* 🧹 **Completed the uninstall cron cleanup list.** `uninstall.php` cleared most of the plugin's scheduled events but left `cybersec_htaccess_fast_sync` (scheduled on demand after a ban change) and `cyberpulse_pulse_sync_event` queued, so WP-Cron kept firing hooks into a plugin that no longer existed. Both are cleared now, and `cybersec_htaccess_fast_sync` matches the list already used by the deactivation hook.
* 🌐 **All 12 non-English dictionaries synced with the English one.** 57 strings added over 5.9.2.3–5.9.2.4 (settings UX strip, protection profiles, scanner detection, banned usernames, administrator email unblock, JSON export & import, CSP Report-Only, AI `robots.txt` directives, allowlist card) were missing from most locales — 47–57 keys per file — and 5 short recommendation strings were missing even from `ru_RU`. Every locale now carries the full key set (verified by a key-parity check against `cyberpulse-en_US.php`).

= 5.9.2.4 =
* 🎛️ **Settings UX Strip, 1-Click Protection Profiles & Section Bar:** added a live protection progress bar (`N/M protections enabled`), prioritized clickable recommendations with score weights, 1-click protection profiles (**Soft / Moderate / Strict**), and a sticky section navigation bar at the top of the Settings tab. Applying a profile now updates the visible settings inputs and switches in place, refreshes the protection summary, and shows a confirmation toast without reloading the page.
* 🛡️ **CSP Report-Only Mode & Security Score Integration:** added a `Content-Security-Policy-Report-Only` testing toggle so administrators can test CSP policies without blocking page resources, and included CSP in the Security Score calculation.
* 🔐 **Banned Usernames & oEmbed Author Privacy:** added instant 1st-attempt blocking for forbidden login names (e.g., `admin`, `root`, `test`, while never blocking real existing accounts) and stripped `author_name` / `author_url` from oEmbed discovery responses when REST API user protection is enabled.
* 📧 **Emergency Administrator Email Unblock on 403 Page:** site administrators who accidentally trigger a block can now request a signed, single-use 30-minute unblock link sent directly to their administrator email from the 403 challenge screen.
* 📦 **1-Click JSON Configuration Export & Import:** added full JSON backup and restore for plugin settings, bot detection switches, and manual whitelists.
* 🔗 **Fixed-Window Referer Velocity Counters:** `cybersec_safe_referer_check()` now tracks 1-minute, 5-minute, and per-page no-referer counters through `cybersec_rate_window_hit()` instead of resetting the transient TTL on every request, preventing false blocks when a legitimate visitor continuously navigates tracked pages for more than 5 minutes.
* 🤖 **Expanded AI & RAG Extractor Signatures + `robots.txt` / `noai, noimageai` Directives:** added `JinaBot`, `FirecrawlAgent`, `Crawl4AI`, `Spider-Cloud`, `Novellum`, `Poseidon Research`, `Scrapfly`, `Brightbot`, and other modern AI extraction agents; when AI bot blocking is enabled, CyberPulse now also appends `Disallow: /` rules to virtual `robots.txt`, sends `X-Robots-Tag: noai, noimageai`, and detects automated headless browsers (`navigator.webdriver` / Playwright / Puppeteer) on the 403 Proof-of-Work challenge.

= 5.9.2.3 =
* 🛡️ **Smarter Proof-of-Work Unblock on 403 Page:** solving the browser proof-of-work challenge now lifts single-IP heuristic temporary blocks (rate limiting, referer velocity, datacenter browsing, UA anomaly) while keeping hard attack penalties (brute force, hidden-file probing, XSS, SQL injection, 404 scanning, permanent bans) locked. Real visitors behind VPNs or shared CGNAT addresses can now self-unblock cleanly without hitting a dead-end error.
* 🌐 **VPN & Datacenter Browsing Refinements:** `cybersec_check_site_walk()` now issues the signed session cookie on the first legitimate browser visit, honours the post-challenge grace window, raises thresholds (8 pages without cookie / 35 with cookie in 5 minutes), and serves a proof-of-work challenge before escalating to the ban ladder.
* ⚙️ **Safer Out-of-the-Box Defaults:**
  * `Empty Accept-Language` is now disabled by default for new installs and weighted into the challenge band (45) rather than an immediate block (100) when enabled, preventing false blocks on payment webhooks, API callbacks, and feed integrations.
  * Default global rate limit raised from 20 to 45 requests/minute (and auto-migrated for sites still on the 20/min default), with instant permaban escalation reserved for severe bursts (`>= 2×` limit) or repeat offenders.
  * Default Referer velocity thresholds relaxed to realistic browsing levels (15 req/min, 30 req/5min, 10 same-page hits) so visitors opening multiple links from Telegram, messengers, or bookmarks are not blocked.
  * Anonymous REST API `posts_per_page` cap raised from 10 to 50 (filterable via `cybersec_rest_max_per_page`) so public post grids, calendars, and query loops of 12–48 items render completely.
* 💬 **Direct Support Modal & Unified Footer Bar:** replaced the large footer upgrade banner with a clean, cohesive status and support dock at the bottom of the control panel. Administrators can now send support requests or report false positives directly from inside the plugin.
* 📋 **Optional Deactivation Feedback:** added a lightweight, non-blocking feedback dialog on the Plugins page with a one-click "Skip & Deactivate" option so administrators can optionally share why they are deactivating.

= 5.9.2.2 =
* 🎨 **Refined Interface & UX Polish:**
* 🛡️ **Shield ECG Heartbeat:** two-layer SVG cardiogram where the baseline remains continuously visible while a bright pulse travels smoothly left-to-right across the trace.
* 🎛️ **Custom Toggle Switches:** native checkboxes across the Settings panel are now styled as tactile switches with subtle active-card border highlights.
* 📊 **Radial Security Score Gauge & Interactive 24h Histogram:** added a circular progress ring around the security grade (with live AJAX recalculation on save) and hourly block tooltips.
* 🔍 **Interactive Log Console:** added one-click quick-filter chips (Total, Brute Force, User-Agent, Referer, 404), click-to-copy IP pills, and full localisation for empty search states across all 13 languages.
* 🧩 **Table Symmetry & Live Search:** aligned column headers and action buttons across all protection tables (Page Tracking, Permaban, TOP Offenders, User-Agent, Temporary Blocks, Brute Force, Manual Whitelist, Bot Detection), added live row filtering for TOP Offenders and Manual Whitelist, replaced native browser `confirm()` prompts with a themed confirmation modal, and updated Save buttons with a classic floppy-disk icon.

= 5.9.2.1 =
* 🔧 **Maintenance and interface polish.**
* 🎨 **Empty logs** now use an icon for their subject instead of a generic bubble.
* 🛡️ **Security headers** gain five switches (X-Content-Type-Options, Referrer-Policy, Permissions-Policy, HSTS, X-XSS-Protection) and an option to keep them in .htaccess after deactivation.
* 💾 **Saving** no longer reloads the page, and an unsaved-changes bar offers Save or Discard.

= 5.9.2.0 =
* 🌍 **New languages:** Turkish, Dutch, and Polish added — bringing the total to 13 languages.
* 🔐 **Fixed: the block page could be used to walk around the firewall.** The 403 page carries a proof-of-work challenge, and passing it was treated as proof of good faith: the address got a 24-hour auto-whitelist entry — which the `.htaccess` generator also turned into an edge exemption — plus a 24-hour transient that skipped every check in the firewall. A scraper could solve the challenge once and then browse unmolested for a day, and repeat that per address. The reward is now split by what a challenge can and cannot lift:
  * **Not lifted:** a permanent ban, an active temporary block, a blacklisted User-Agent, an AI-crawler signature, hidden-file probing (`.env`, `.git`, `wp-config`), XSS and automated-tool signatures. Those are recorded evidence, and solving a challenge no longer erases them. A solved challenge also no longer clears a temporary block, so the punishment ladder cannot be walked out of through the block page.
  * **Lifted, once, for a short window:** only the weighted score band that produced the challenge page — the case the flow was built for, a real visitor whose connection looks like a datacenter.
  * A challenge no longer writes a whitelist entry at all, so it can no longer reach the `.htaccess` allow list. The exemption is a 15-minute transient, gated by `cybersec_human_grace_is_safe()`, which refuses it whenever any of the conditions above is true. Administrators unlocking a visitor from the emailed link are unaffected and still get their entry.
* ⚖️ **The challenge now escalates instead of costing the same every time.** The base difficulty rose from 4 to 5 hexadecimal zeroes (≈65k → ≈1M hashes), and an address that keeps coming back for a new challenge pays more on each round after the second (up to 7). The first two are deliberately unescalated: one challenge is the normal experience for a legitimate visitor behind a corporate VPN or a shared mobile address, and punishing that would recreate the false positives the challenge band exists to prevent.
* 🧱 **New: SQL injection detection.** Request URLs and form data are checked for SQL injection syntax — `UNION SELECT`, `SELECT … FROM`, stacked queries, time-based blind payloads (`SLEEP`, `BENCHMARK`, `WAITFOR DELAY`), hex literals, `LOAD_FILE` and `INTO OUTFILE` — in the same pass that already scanned for XSS, so both arrive through the same door and are checked together. Values are skipped unless they carry SQL punctuation, which keeps ordinary prose and passwords free of false positives; a match is logged with the signature that fired rather than a generic label.
* ✂️ **New: the built-in file editor can be turned off.** The plugin and theme PHP editors are a direct route from a hijacked administrator session to code execution, and an edit leaves no trace in the security log. The plugin now sets `DISALLOW_FILE_EDIT` (on by default) and hides both editor screens. A `DISALLOW_FILE_EDIT` already defined in `wp-config.php` is respected, and the setting can be switched off.
* 👤 **User-Agent statistics can now be switched off.** The per-User-Agent counters behind the "User-Agent: Blocking and Statistics" table were always collected, with no way to stop them or to see that they were being written at all. They now have their own card on the Protection tab, so a site that does not use the table can stop the writes, and the panel shows the current state. The table is capped at the 1,000 most frequent entries either way.
* ⏱️ **New: REST API rate limiting.** The batch endpoint had a limiter, but every other route was unlimited — `/wp-json/wp/v2/posts?per_page=100&offset=…` could be walked page by page to mirror an entire site, and the API was the cheaper door than the HTML pages, which were already rate-limited. Guests are now limited to 60 requests per minute and logged-in users to 300. The block editor and the mobile apps stay well inside those numbers; a mirroring script does not. Whitelisted addresses, administrators and the server are exempt, and the limiter throttles rather than bans, so a legitimate integration that briefly exceeds the limit is not locked out.

= 5.9.1.9 =
* 🤖 **Fixed: verified search engines could be blocked with 403.** A crawler sends no `Accept-Language` header, and the browser check treated that as a bot signature, so a genuine Googlebot or YandexBot could be refused. A declared crawler identity is now recognised as a legitimate client. Whether the address really belongs to that crawler is still verified against its network, so a forged User-Agent gains nothing.
* 🗺️ **Country lookups no longer need the network.** The free build used to ask a third-party API for every country it displayed. It now ships the same bundled country table the PRO build uses (252,603 prefixes), so a visitor's address is resolved locally and is only sent to a geolocation provider when it is not in the table.
* 🌍 **Datacenter detection now covers real hosting address space.** The plugin used to rely on a hand-written list of 256 prefixes, which recognised only 0.2% of Amazon AWS, 0% of Oracle Cloud, 0% of Cloudflare and 2.7% of Microsoft Azure addresses. It now ships a compact table built from live BGP announcements (38,353 prefixes), so a rented server is identified as one.
* 🎯 **Fixed a wrong answer in the network lookup.** BGP prefixes nest — a /21 can contain a /24 owned by a different operator. The search could return the enclosing network instead of the specific one, and could miss an enclosing network entirely when it sat far back in the table. It now applies the same "most specific prefix wins" rule a router uses, and reads the search window in one pass (9× faster: 0.3 ms per lookup).
* 🔄 **The Chrome version floor is derived, not hardcoded.** The old fixed value (130) silently stops matching as Chrome advances, which let scrapers advertising a newer version through while flagging fewer and fewer real browsers. The floor now follows the actual release cadence and stays correct without maintenance.
* 🛡️ **Self-healing block table.** If the temporary-block table disappears (migration, partial restore, host move), the cached "table exists" verdict now resets instead of repeating a database error on every request.
* 🧹 **Cleaner uninstall.** Now also removes the highest-permaban marker and the seen-version flag, so a reinstall does not inherit state that hides the first alert or the upgrade notice.

= 5.9.1.8 =
🛡️ Content-Security-Policy headers added. The browser is now told which sources it may load scripts, styles, frames and connections from, so injected code cannot pull in a resource from an attacker's host. X-Frame-Options ships with it. Off by default, and deliberately permissive for HTTPS sources so CDNs and embedded players keep working.

= 5.9.1.7 =
* 🗄️ **Temporary blocks now live in a dedicated database table** instead of one option row. Every block is its own row, so two simultaneous blocks can no longer overwrite each other — previously the loser's block simply disappeared. The upgrade copies the existing blocks into the table on the first admin visit; the option keeps being written as a mirror, so a rollback to an older build still finds every block, and if the table cannot be created the plugin falls back to the option and behaves exactly as before.
* ⚡ **Temporary blocks:** the expired-block cleanup now takes the write mutex before reading the list. Previously it scanned first and locked only the write, so a block created in between was overwritten by the stale snapshot.
* 🧹 **Cleanup:** removed eleven unused helper functions left over from earlier releases (old diagnostics, the pre-proof-of-work unblock-token generator, an unused UA-stats rebuilder). No behaviour change.

= 5.9.1.6 =
* ⚡ Faster sync: new or lifted temporary blocks mark the edge list as stale and schedule a sync within 30–60 seconds instead of waiting for the five-minute maintenance run.
* 🚀 Lightweight blocks: HEAD requests, empty User-Agents and command-line scanners (`curl`, `wget`, `python-requests`, `sqlmap`, `nmap`, etc.) receive a plain `403 Forbidden` under 1 KB instead of the full branded block page.
* ⚡ Rate limits: the absolute flood threshold is now 100 requests / 10 minutes, and datacenter addresses are limited to 30 / 10 minutes. Verified search engines, whitelisted addresses, administrators and the server itself stay exempt.

= 5.9.1.5 =
* 🔒 Security: Fake bots can no longer slip through. A crawler name in the User-Agent is no longer a free pass — known crawlers must come from their own domains and network (ASN), and spoofed search engines are rejected.
* 🔒 Security: Login page, XML-RPC, admin pages, and the REST API are now checked early. Previously the main protection layer never saw these requests.
* 🛡️ Data safety: Background code can no longer wipe permanent bans. Any automatic cleanup that would remove more than 25 records is refused and written to the audit log. Only an administrator can remove bans in bulk.
* ⚡ Speed: Obvious bots no longer pay for a full WordPress load — cheap checks run first.
* ⚡ Speed: Rate limits, flood counters, and log deduplication moved to a fast cache layer, so a busy site stops writing to the database on every page view.
* ⚡ Speed: Heavy admin files load only where they are needed, and dashboard counters are cached.
* 🎨 Interface: Unban and delete actions work without reloading the page — the row disappears, scroll position is kept, and results are announced politely instead of blocking alerts. Everything still works without JavaScript.
* 🎨 Interface: The Permaban tile updates instantly after an unban and shows a real breakdown of single addresses and ranges.
* ⚡ Rate limiting: the effective default is 20 requests per minute. Builds that stored the old 40 value are migrated to 20, because the duplicate check that used to halve it has been removed.

= 5.9.1.4 =
* 🎨 Major UI Overhaul: Completely redesigned the plugin interface to match the premium "CyberPulse" branding. Enjoy a refreshed dark theme and a fully reworked light theme with a refined color palette, polished grid backgrounds, smoother transitions, and improved overall visual stability.
* 🔒 Security: Prevented spoofed search engine User-Agents (e.g., fake Googlebot) from accessing sensitive files like .env, config.yml, or wp-config.php.bak. Hidden file pattern checks now run before the search bot whitelist.
* 🎨 Visual Log Analysis: Tracked page logs are now highly informative. IPs are highlighted in yellow, URLs in green, and Referers in blue for instant visual parsing.
* 🤖 Bot Detection: Added 9 Joomla/Drupal scanner signatures (`/administrator/components/com_*`, `/plugins/editors/*`, `/sites/default/*`, `/templates/system/*`, `/modules/mod_*`, etc.) to the hidden-file scanner. Joomla-targeting bots that hit 404s on WordPress sites are now blocked at first request instead of being counted toward the 404 threshold.
* ⚡ Reliability: Geo-location lookups now use a 5-second timeout (was 2s), so the geo-location service can respond under load without being incorrectly marked as down.
* 🐛 Fixed: Legit bot cache is now keyed by IP + User-Agent instead of just IP. This prevents a malicious scanner from inheriting whitelist status if it uses the same IP as a legitimate crawler.
* 🐛 Fixed: Flood attack auto-permaban now reliably triggers even if the repeat offender counter fails to increment due to DB race conditions. IPs exceeding the rate limit by 5+ requests are now instantly escalated to a permanent subnet ban.

= 5.9.1.3 =
* ⚡ Performance: Lowered the default Rate Limiting threshold from 60 to 40 requests per minute. Added a smart collapsible guide in the UI to help users choose the right value (with CGNAT and mobile carrier warnings).
* 🛡️ Custom Static 403 Page: When .htaccess protection blocks a bot, it now displays a beautifully styled cyberpulse-403.html page instead of the hosting provider's default error page.
* 🔧 Better UX: Replaced the "Back to Home" button with a "Refresh Page" button on the static block page, which is more useful for temporary blocks.
* 🔒 New Free Feature: Force HTTPS 301 redirect with proxy-loop protection, full-width UI, and translations for all 10 supported languages.

= 5.9.1.2 =
* 🤖 AI bot protection is now configurable. Added two independent toggles so you control exactly what gets blocked.
* 🧠 AI Training Bots (default ON) — blocks GPTBot, CCBot, Google-Extended, ClaudeBot, Bytespider, Amazonbot, etc. They only download your content and never show your site to users.
* 🔍 AI Search Bots (default OFF) — blocks OAI-SearchBot, ChatGPT-User, PerplexityBot, Claude-User, Amzn-SearchBot, etc. They index your site for AI search engines. Enable this if you want the old strict behavior.
* 🆕 Expanded signature database — added new AI bots: DuckAssistBot (DuckDuckGo), Amzn-User (Amazon), Grok-DeepSearch (xAI), QwenBot (Alibaba), DeepSeekBot, xAI-Crawler, and cohere-training-data-crawler.
* 🛡️ New server-aware .htaccess panel: shows "Recommended: ON" on Apache/LiteSpeed with a writable file, warns clearly on nginx or read-only setups, and disables the checkbox when the feature cannot work.

= 5.9.1.1 =
* 🔒 Security: User-Agent validation rewritten — hardcoded Chrome version threshold replaced with behavioural verification (Sec-Fetch-*, Client Hints, Accept-Language). 
* 🤖 Bot Detection: Added WebView whitelist (Instagram, Facebook, TikTok, Telegram, Snapchat, Pinterest, LinkedIn, WeChat, LINE, KakaoTalk, Viber, Twitter) to prevent false positives on mobile in-app browsers.
* ⚡ Reliability: Temporary blocks now survive `alloptions` cache invalidation — fixes rare cases where a blocked IP was allowed again within seconds.

= 5.9.1.0 =
* 🔒 Security: AI scraper check now runs first, before the human-test window. Bots that pass the captcha once are still checked against AI signatures on every subsequent request. Admin IPs remain exempt.
* 🔒 Security: Request flood protection now issues temporary blocks for heuristic evidence (traffic spike, datacenter IP) and reserves permanent subnet bans for repeat offenders only — reduces false positives without weakening the protection.
* 🔒 Reliability: Server IP is now re-validated every 24 hours instead of being cached indefinitely. A hosting migration or proxy change is picked up automatically, and private/reserved addresses from reverse-proxy setups are rejected at every step.
* ⚡ Performance: Radically optimized admin panel loading by eliminating blocking GeoIP requests, implementing smart log reading (200KB) with a 1000-row display limit to prevent UI freezing (full files are still processed during download/copy).
* ⚡ Performance: Log writes are now **~50× faster** on busy sites, with ~5× lower memory use during rotation. Leftover `.log.1` files from older versions are cleaned up automatically.

= 5.9.0.9 =
* 🔒 Security & Feature: `.htaccess` protection is now **opt-in** (disabled by default) and managed via a new "AI Scraping Protection" settings block. The ruleset was also extended to block `.git`, `.env`, `.sql` dumps, and other sensitive files before PHP loads.
* 🤖 Bot Detection: Unified and expanded detection logic — added 12 new AI bot signatures (Claude-User, xAI-Grok, etc.) and implemented Mac+Chrome antidetect checks to catch residential proxy bot farms. Also blocked fake GPTBot/ClaudeBot impersonation and scrapers masquerading as mobile apps (TikTokSpider, InstagramScraper).
* 🎨 UI: Brute Force panel now displays the full history of login attempts (active and inactive) with clear limit indicators.

= 5.9.0.8 =
* 🚀 Major Performance Boost: Complete dashboard overhaul — log files are now read only once, and CSS rendering optimizations allow you to smoothly view thousands of log rows without any lag.
* ⚡ Backend Optimization: Restored object caching for threat levels, top offenders, and UA statistics. Rate limiting is now working properly, and background tasks are safely throttled.
* 🎨 Interactive Dashboard: All cards (KPI and Pulse) are now clickable with smooth-scroll navigation to relevant sections. Added informative tooltips and replaced confusing percentages with clear numerical differences.

= 5.9.0.7 =
* 🔒 Search engine protection: Google, Yandex, Bing, Baidu, Apple, Meta, Telegram, Twitter, and Cloudflare subnets bypass permaban
* 🔒 Automated cleanup of search engine subnets from permanent block list
* 🔒 Instant-pass whitelist for verified search bots
* 🔒 Fake-UA guard: search bots with "Chrome/<digits>" in User-Agent fall back to regular checks
* 🔒 Subnet size guard: permaban skips subnets wider than /16 (IPv4) or /32 (IPv6)
* ⚡ Rate limiting and 404 detection skip verified search engine bots
* ⚡ Performance: merged whitelist checks into a single compact sanity check
* ✅ New helpers: cybersec_is_search_engine_subnet(), cybersec_purge_search_engine_subnets_from_permaban()
* 🎨 Complete UI redesign — cleaner, more professional interface across all admin tabs
* 🎨 New light theme "CyberPulse Daylight" — warm green palette, brand grid pattern, saturated accent, chunky shadows

= 5.9.0.6 =
* 🔒 Security: Fixed brute force protection bypass via `_wpnonce` parameter
* 🔒 Security: Fixed privilege escalation via whitelist `note` field — admin IPs now use explicit `auto_type` marker
* 🐛 Fixed: XSS check on AJAX human verification now reads raw request data
* 🐛 Fixed: Chrome parsers with fixed old builds now blocked
* ✅ Added: Extended bot UA blacklist (CVE-validators, unknown crawlers, NetAPI)
* ⚡ Performance: Cached `cybersec_check_ai_scraper()` result within single request
* 🧹 Cleanup: Activated `cybersec_sync_page_logs_stats()` — page counters now auto-refresh every 5 min

= 5.9.0.5 =
* ✅ Added: Extended whitelist for search engines and monitoring services
* ✅ Added: Extended Yandex subnet list
* ✅ Added: Extended SQL injection patterns and audit logging
* 🔒 Security: Improved bot detection integration

= 5.9.0.4 =
* 🐛 Fixed: 403 block page styles not loading
* ⚡ Added: pulsing glow animation on 403 page icon

= 5.9.0.3 =
* 🔒 Added: permaban check to hide_wordpress, hide_plugins_themes, rate_limiting, 404_detection, url_firewall
* 🔒 Added: permaban check to cybersec_check_all before all blocking checks
* ⚡ Added: static file exclusion in hide_wordpress (CSS, JS, images no longer trigger hide_wp checks)
* 🔧 Fixed: Server IP retrieval (cybersec_get_server_ip) — proper wp_unslash + sanitize
* 🐛 Fixed: Duplicate logging — added dedup window in cybersec_log_blocked_bot
* 🐛 Fixed: Scanner logging spam — added deduplication for repeated identical log entries

= 5.9.0.2 =
* ⚡ Performance: Optimized cybersec_is_real_browser() — reduced from 120+ stripos() calls to 3-4 preg_match() operations (95% faster)
* ⚡ Performance: Optimized cybersec_is_legitimate_bot() — reduced from 60+ operations to 5-10 (85% faster)
* 🚀 Added PTR (reverse DNS) verification for legitimate bots (Googlebot, Bingbot, Yandex, etc.)
* 🔒 Security: Added permanent block for system file access attempts (wp-config.php, .env, .git, etc.)

= 5.9.0.1 =
* 🔧 Fixed: Counter mismatch between statistics and log files (hotfix)
* 🔧 Fixed: Statistics cache causing stale data (removed cache)
* 🔧 Fixed: Duplicate entries in blocked/allowed logs (60-second dedup)
* 🔧 Fixed: Tracked pages showing nested subpages (exact match only)
* 🔧 Fixed: Internal/private IPs shown in logs

= 5.9.0.0 =
* 🔧 Fixed: Counter mismatch between statistics and log files
* 🔧 Fixed: Statistics cache causing stale data (removed cache, count directly from files)
* 🔧 Fixed: Duplicate entries in blocked/allowed logs
* 🔧 Fixed: Internal/private IPs shown in logs (10.x.x.x, 172.16.x.x, 192.168.x.x, 100.64.x.x)
* ⚡ Improved: Dashboard order (Security Score → Allowed → Blocked → Page Tracking → Event Log)
* ⚡ Improved: Direct file counting for accurate statistics

= 5.8.9.9 =
* 🔒 Security: Fixed XSS vulnerabilities in 403 block page (replaced esc_url with esc_js for JavaScript context)
* 🔒 Security: Added strip_tags() before htmlspecialchars() in XSS detection to prevent stored XSS attacks
* 🔒 Security: Fixed SQL injection vulnerability in stale transients cleanup query
* 🔒 Security: Added current_user_can('manage_options') check to cybersec_handle_simple_check()
* 🔒 Security: Added IP validation in cybersec_ajax_human_verify() AJAX handler
* 🔒 Security: Added sanitize_text_field() for User-Agent in track_user_agent() function
* 🔒 Security: Fixed cookie removal logic in cybersec_remove_all_blocks()
* ⚡ Performance: Added throttling to cybersec_cleanup_expired_temp_blocks() (5 min cooldown)
* 🔧 Fixed: Proper variable naming in cybersec_cleanup_stale_transients() foreach loop
* 🐛 Fixed: Potential memory issue in cybersec_fs_put_contents() with large log files

= 5.8.9.8 =
* 🔒 Security fix: Added XSS protection with input sanitization and esc_url_raw
* 🛡️ Fixed 403 page bugs: increased token lifetime, IP validation
* 🚀 Performance optimization: added wp_cache for settings and whitelist
* 🔧 Fixed cron schedule error: registered cyberpulse_every_5_minutes
* 🧹 Added directory traversal protection in log functions
* ✅ Added nonce verification in AJAX human-verify handler
* 🔄 Full data cleanup on IP unblock (cookies, cache, transients)

= 5.8.9.7 =
* 🚀 Performance optimization: Added Object Cache support for 15+ functions (whitelist, offenders, threat level, UA stats, and more)
* 🛡️ Security enhancement: Removed browser header bypass in request checks, improved XSS validation for all users
* ⚡ Improved bot detection: Expanded real browser detection with 50+ UA patterns (VK, Telegram, WhatsApp, Instagram, and more)
* 🔧 Optimized log rotation with safe truncation to prevent file corruption
* 🧹 Enhanced transient cleanup with lower DB load
* 🌐 Added caching for geo-location lookups
* 📈 Security test now validates 20+ protection features

= 5.8.9 =
* 🌍 Added translation files for 10 languages
* 🔗 Updated PRO website link
* 🛠️ Fixed SQL compatibility with MariaDB

= 5.8.6 =
* 🚀 Initial release with AI scraping protection, bot detection, brute force defense, and more

== External Services ==

This plugin connects to external services to provide specific functionality.

**🌍 IP Geolocation**
* Local source: a bundled country table (252,603 prefixes) ships with the plugin. Most addresses are resolved from it with no network request at all.
* Remote fallback: ip-api.com, then ipwho.is, then ipapi.co — contacted only when an address is not in the bundled table.
* Purpose: Determines the visitor's country for the statistics columns and the log
* Data sent: the visitor's IP address, and only on that remote fallback
* When: a blocked request whose country is not cached yet, plus the background queue (WP-Cron). Results are cached for 7 days; a failed lookup is retried after 15 minutes.
* Terms of Service: https://ip-api.com/docs/legal
* Privacy Policy: https://ip-api.com/docs/legal
* The endpoint can be replaced with the `cybersec_geo_endpoint` filter.

**🖥️ Server IP Detection**
* Service: https://www.ipify.org/
* Purpose: Detects the server's public IP address when it cannot be resolved from `SERVER_ADDR` or DNS
* Data sent: the caller's IP address (the service returns nothing else, and it must see the address to answer). No site URL and no page data: an explicit `User-Agent` of `CyberPulse Security/<version>` is sent instead of WordPress's default, which would carry the site address
* When: only when neither `SERVER_ADDR` nor DNS yields a usable public address, and at most once per 24 hours (result cached for a day). If the lookup fails, it is retried after one hour

**☁️ Cloudflare IP Ranges**
* Service: cloudflare.com (public IP list: https://www.cloudflare.com/ips-v4/ and /ips-v6/)
* Purpose: Verifies that a request really comes from Cloudflare before trusting `CF-Connecting-IP`
* Data sent: None (downloads a public list)
* When: When the Cloudflare header is present, cached for one day; a bundled fallback is used if the download fails

**🔄 WordPress.org API**
* Service: api.wordpress.org
* Purpose: Checks for WordPress core updates (security score feature)
* Data sent: None (standard WordPress update check)
* When: When the security score is calculated in the admin area
* Privacy Policy: https://wordpress.org/about/privacy/

**💬 Direct Support & Optional Feedback**
* Service: https://cyberpulse-security.com/api/send-message.php
* Purpose: Delivers direct support messages and optional deactivation feedback to the plugin developer
* Data sent: Only the message and contact fields explicitly submitted by the administrator; technical environment details (plugin, WordPress and PHP versions, site URL) are included only when the administrator checks the opt-in box
* When: Never automatically — only when an administrator explicitly clicks "Send Message" in the Support modal or "Send & Deactivate" in the optional deactivation dialog
* Privacy Policy: https://cyberpulse-security.com/docs/privacy/

== Source Code ==

The original unminified developer source code is available inside the plugin package (in the .zip archive) or via the WordPress.org SVN repository.