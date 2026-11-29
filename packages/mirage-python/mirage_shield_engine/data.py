"""Embedded data snapshot for the Mirage decision engine.

GENERATED — do not edit by hand; regenerate with
scripts/gen_mirage_data.py (repository-level helper, kept outside the
package). Source of truth: packages/mirage-worker/src/generated/data.ts,
which is itself compiled from data/scanner-paths.txt, data/ua-suspicious.txt,
data/ua-verified-bots.txt, data/reserved-hosts.txt and
spec/decoy-catalog/catalog.yaml (DECOY-CATALOG.md v1).

Scanner paths are kept EXACTLY as in the source file: trailing-slash
insensitivity is applied at match time (SIGNALS §3.3), never here. No file
is read at runtime; this module is the whole snapshot.
"""

from dataclasses import dataclass
from typing import Tuple

@dataclass(frozen=True)
class CatalogHoneytoken:
    """One honeytoken slot of a decoy entry (id + output format)."""

    id: str
    format: str


@dataclass(frozen=True)
class CatalogEntry:
    """One decoy: the path it is served on, its rendered body and its traps."""

    id: str
    persona: str
    path: str
    status: int
    content_type: str
    size_cap_bytes: int
    body: str
    leads: Tuple[str, ...]
    honeytokens: Tuple[CatalogHoneytoken, ...]


@dataclass(frozen=True)
class CatalogPersona:
    """Persona framing of a decoy (story + response headers)."""

    id: str
    story: str
    headers: Tuple[str, ...]


@dataclass(frozen=True)
class Catalog:
    """The compiled decoy catalog: entries plus their personas."""

    entries: Tuple[CatalogEntry, ...]
    personas: Tuple[CatalogPersona, ...]


SCANNER_PATHS: Tuple[str, ...] = (
    '/.env',
    '/.env.local',
    '/.env.production',
    '/.git/config',
    '/.git/HEAD',
    '/.git/index',
    '/.aws/credentials',
    '/.ssh/id_rsa',
    '/.ssh/authorized_keys',
    '/.DS_Store',
    '/.svn/entries',
    '/.svn/wc.db',
    '/.htaccess.bak',
    '/.htpasswd',
    '/.bash_history',
    '/.mysql_history',
    '/wp-config.php.bak',
    '/wp-config.php.save',
    '/wp-config.php.old',
    '/phpmyadmin-old/',
    '/pma-old/',
    '/administrator/backups/',
    '/backup.sql',
    '/backup.zip',
    '/backup.tar.gz',
    '/db.sql',
    '/dump.sql',
    '/database.sql',
    '/database.sql.gz',
    '/site-backup.zip',
    '/web.config.bak',
    '/server-backup.tar.gz',
    '/.elastic/config/elasticsearch.yml',
    '/.docker/config.json',
    '/composer.lock.bak',
    '/package.json.bak',
    '/ids.sql',
    '/data.sql',
)

UA_SUSPICIOUS: Tuple[str, ...] = (
    'sqlmap/',
    'nikto',
    'nuclei',
    'masscan',
    'zgrab',
    'nmap scripting engine',
    'python-requests/',
    'python-urllib/',
    'go-http-client/',
    'wget/',
    'libwww-perl',
    'acunetix',
    'dirbuster',
    'dirb',
    'gobuster',
    'ffuf/',
    'httpx/',
    'wpscan',
    'arachni',
    'wfuzz/',
    'havij',
    'hydra',
    'metasploit',
    'burpsuite',
    'sqlninja',
    'zap',
    'w3af',
)

UA_VERIFIED_BOTS: Tuple[str, ...] = (
    'googlebot',
    'bingbot',
    'duckduckbot',
    'baiduspider',
    'yandexbot',
    'slurp',
)

RESERVED_HOSTS: Tuple[str, ...] = (
    'example.com',
    'example.net',
    'example.org',
    '*.test',
    '*.invalid',
    '*.example',
    '192.0.2.0/24',
    '198.51.100.0/24',
    '203.0.113.0/24',
)

PROTECTED_ROUTES: Tuple[str, ...] = (
    '/wp-login.php',
    '/wp-admin/',
    '/checkout',
    '/cart',
    '/api/',
)

CATALOG: Catalog = Catalog(
    entries=(
        CatalogEntry(
            id='env-file-staging',
            persona='laravel-staging',
            path='/.env',
            status=200,
            content_type='text/plain',
            size_cap_bytes=2048,
            body=(
                'APP_NAME=staging' "\n"
                'APP_ENV=staging' "\n"
                'APP_KEY=base64:{{SEED:44_B64}}' "\n"
                'APP_DEBUG=true' "\n"
                'APP_URL=https://staging.example.com' "\n"
                '' "\n"
                'DB_CONNECTION=pgsql' "\n"
                'DATABASE_URL=postgres://deploy:{{TOKEN:db_password}}@db.test:5432/staging' "\n"
                'DB_USERNAME=deploy' "\n"
                'DB_PASSWORD={{TOKEN:db_password}}' "\n"
                '' "\n"
                'MAIL_MAILER=smtp' "\n"
                'MAIL_HOST=mail.test' "\n"
                'MAIL_PORT=1025' "\n"
                '' "\n"
                'AWS_ACCESS_KEY_ID=AKIAMRG{{SEED:13_UPPER}}' "\n"
                'AWS_BUCKET=staging-uploads' "\n"
                ''
            ),
            leads=('/storage/logs/laravel-staging.log',),
            honeytokens=(
                CatalogHoneytoken(id='db_password', format='token_alnum_24'),
            ),
        ),
        CatalogEntry(
            id='git-config-staging',
            persona='laravel-staging',
            path='/.git/config',
            status=200,
            content_type='text/plain',
            size_cap_bytes=1024,
            body=(
                '[core]' "\n"
                '    repositoryformatversion = 0' "\n"
                '    filemode = true' "\n"
                '    bare = false' "\n"
                '    logallrefupdates = true' "\n"
                '[remote "origin"]' "\n"
                '    url = https://git.test/staging/app.git' "\n"
                '    fetch = +refs/heads/*:refs/remotes/origin/*' "\n"
                '[branch "main"]' "\n"
                '    remote = origin' "\n"
                '    merge = refs/heads/main' "\n"
                ''
            ),
            leads=('/.git/logs/refs/heads/main',),
            honeytokens=(),
        ),
        CatalogEntry(
            id='admin-panel-legacy',
            persona='legacy-cpanel',
            path='/admin/login',
            status=200,
            content_type='text/html',
            size_cap_bytes=4096,
            body=(
                '<!DOCTYPE html>' "\n"
                '<html lang="en">' "\n"
                '<head>' "\n"
                '  <meta charset="utf-8">' "\n"
                '  <title>Admin Login</title>' "\n"
                '  <link rel="stylesheet" href="/admin/assets/style.css">' "\n"
                '</head>' "\n"
                '<body>' "\n"
                '  <h1>Admin Login</h1>' "\n"
                '  <form method="post" action="/admin/login/verify">' "\n"
                '    <label>Username <input type="text" name="username" autocomplete="off"></label>' "\n"
                '    <label>Password <input type="password" name="password"></label>' "\n"
                '    <button type="submit">Sign in</button>' "\n"
                '  </form>' "\n"
                '  <hr>' "\n"
                '  <p>Forgot password? Contact the site administrator.</p>' "\n"
                '</body>' "\n"
                '</html>' "\n"
                ''
            ),
            leads=('/admin/login/verify', '/admin/assets/style.css',),
            honeytokens=(),
        ),
        CatalogEntry(
            id='debug-endpoint-legacy',
            persona='legacy-cpanel',
            path='/debug',
            status=200,
            content_type='application/json',
            size_cap_bytes=2048,
            body=(
                '{' "\n"
                '  "app": "legacy-shop",' "\n"
                '  "debug": true,' "\n"
                '  "php_version": "7.4.33",' "\n"
                '  "session_save_path": "/tmp",' "\n"
                '  "opcache_enabled": false,' "\n"
                '  "last_error": {' "\n"
                '    "file": "/home/legacyshop/public_html/includes/db.php",' "\n"
                '    "line": 142,' "\n"
                '    "message": "connection refused (db.legacy.test:5432)"' "\n"
                '  }' "\n"
                '}' "\n"
                ''
            ),
            leads=('/debug/phpinfo',),
            honeytokens=(),
        ),
        CatalogEntry(
            id='api-docs-dev',
            persona='node-api-dev',
            path='/api/docs',
            status=200,
            content_type='application/json',
            size_cap_bytes=2048,
            body=(
                '{' "\n"
                '  "openapi": "3.0.0",' "\n"
                '  "info": { "title": "internal-api", "version": "0.9.3-dev" },' "\n"
                '  "paths": {' "\n"
                '    "/v1/ping": { "get": { "summary": "health probe" } },' "\n"
                '    "/v1/orders": { "get": { "summary": "list orders" } },' "\n"
                '    "/v1/admin/tokens": { "post": { "summary": "issue API token" } }' "\n"
                '  }' "\n"
                '}' "\n"
                ''
            ),
            leads=('/v1/admin/tokens',),
            honeytokens=(),
        ),
        CatalogEntry(
            id='source-map-dev',
            persona='node-api-dev',
            path='/app.js.map',
            status=200,
            content_type='application/json',
            size_cap_bytes=2048,
            body=(
                '{' "\n"
                '  "version": 3,' "\n"
                '  "file": "app.js",' "\n"
                '  "sources": [' "\n"
                '    "webpack:///src/index.js",' "\n"
                '    "webpack:///src/admin.js",' "\n"
                '    "webpack:///src/secrets.js"' "\n"
                '  ],' "\n"
                '  "sourcesContent": [null, null, null]' "\n"
                '}' "\n"
                ''
            ),
            leads=('/sources/secrets.js',),
            honeytokens=(),
        ),
    ),
    personas=(
        CatalogPersona(
            id='laravel-staging',
            story='Laravel 10 on PHP 8.2 behind nginx, staging',
            headers=('Server: nginx/1.24.0', 'X-Powered-By: PHP/8.2.12',),
        ),
        CatalogPersona(
            id='legacy-cpanel',
            story='aged shared-hosting cPanel box',
            headers=('Server: Apache/2.4.6 (cPanel)', 'X-Powered-By: PHP/7.4.33',),
        ),
        CatalogPersona(
            id='node-api-dev',
            story='Node API left in dev mode',
            headers=('X-Powered-By: Express',),
        ),
    ),
)
