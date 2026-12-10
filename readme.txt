=== CyberPulse — Advanced Security & Bot Protection ===
Contributors: gataurus
Tags: security, firewall, bot-protection, ip-blocking, brute-force
Requires at least: 5.3
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 5.9.2.2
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

== Source Code ==

The original unminified developer source code is available inside the plugin package (in the .zip archive) or via the WordPress.org SVN repository.