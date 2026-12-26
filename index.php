<?php
/**
 * PHP Download Express (پی‌اچ‌پی دانلود اکسپرس)
 * Hardened & Shared-Hosting Optimized Single-File Remote Downloader
 *
 * Version: 4.0.0
 * Requires: PHP >= 7.4 with cURL extension
 * License: MIT
 * Repository: https://github.com/inforastegar/php-download-express
 */

declare(strict_types=1);

// ============================= CONFIGURATION =============================
// Password protection (STRONGLY RECOMMENDED on any public server).
// Supports BOTH plain text and password_hash() strings (bcrypt / argon2).
// Tip: Generate a hash with: php -r "echo password_hash('YourStrongPass', PASSWORD_DEFAULT);"
// Leave empty ('') to disable login (NOT recommended for public hosts).
define('ACCESS_PASSWORD', '');

// Directory where downloaded files are saved (always relative to this file).
define('DOWNLOAD_DIR', __DIR__ . '/downloads');

// Hard cap per downloaded file in bytes (0 = unlimited). Default: 500 MB.
define('MAX_FILE_SIZE', 500 * 1024 * 1024);

// Minimum free disk space to preserve on the server in bytes (0 = disable check). Default: 50 MB.
define('MIN_FREE_DISK_SPACE', 50 * 1024 * 1024);

// Maximum duration (seconds) for a single download (0 = no cURL timeout; host limits may still apply).
define('DOWNLOAD_TIMEOUT', 0);

// Connection establishment timeout in seconds.
define('CONNECT_TIMEOUT', 20);

// Maximum HTTP redirect hops (every single hop is re-validated against SSRF).
define('MAX_REDIRECTS', 10);

// Allowed destination ports for remote URLs (blocks internal service ports like 22, 3306, 6379).
define('ALLOWED_PORTS', [80, 443, 8080, 8443]);

// Set to true ONLY if you must fetch from servers with broken/self-signed SSL certificates.
define('ALLOW_INSECURE_SSL', false);

// Append ".txt" to potentially executable/active extensions (.php, .phtml, .phar, .svg, .html, etc.).
// Strongly recommended for defense-in-depth on shared hosts (especially Nginx where .htaccess is ignored).
define('NEUTRALIZE_DANGEROUS_EXT', true);

// Block direct HTTP access to downloads/ via .htaccess and serve files through authenticated PHP
// streaming (supports HTTP Range/Resume for IDM & browsers, enforces login, and prevents stored XSS).
define('SECURE_FILE_SERVING', true);

// Login brute-force protection: max failed attempts per IP before temporary lockout.
define('LOGIN_MAX_ATTEMPTS', 5);
define('LOGIN_LOCKOUT_SECONDS', 300); // 5 minutes

// Automatically delete abandoned temporary (.part) files older than this many seconds.
define('STALE_PART_TTL', 3600); // 1 hour
// ===========================================================================

// --- Runtime hardening (wrapped with @ since shared hosts often restrict ini_set / set_time_limit) ---
@ini_set('display_errors', '0');
@ini_set('log_errors', '1');
@ini_set('output_buffering', '0');
@ini_set('zlib.output_compression', '0');
@ini_set('implicit_flush', '1');
error_reporting(E_ALL & ~E_DEPRECATED & ~E_NOTICE);

// --- Per-request CSP nonce & security headers ---
$cspNonce = base64_encode(random_bytes(16));
sendBaseSecurityHeaders($cspNonce);

function sendBaseSecurityHeaders(string $nonce): void {
    if (headers_sent()) {
        return;
    }
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
    header(
        "Content-Security-Policy: default-src 'self'; " .
        "script-src 'nonce-{$nonce}'; " .
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " .
        "font-src 'self' https://fonts.gstatic.com data:; " .
        "img-src 'self' data:; " .
        "connect-src 'self'; " .
        "frame-ancestors 'none'; " .
        "base-uri 'self'; " .
        "form-action 'self'"
    );
}

// --- Ensure downloads directory exists and is hardened ---
$dirReady = ensureDownloadDirIsSafe();

function ensureDownloadDirIsSafe(): bool {
    if (!is_dir(DOWNLOAD_DIR)) {
        if (!@mkdir(DOWNLOAD_DIR, 0755, true) && !is_dir(DOWNLOAD_DIR)) {
            return false;
        }
    }
    if (!is_writable(DOWNLOAD_DIR)) {
        return false;
    }

    $modeMarker = SECURE_FILE_SERVING ? '# Mode: secure' : '# Mode: direct';
    $htaccessPath = DOWNLOAD_DIR . '/.htaccess';
    $existing = is_file($htaccessPath) ? (string)@file_get_contents($htaccessPath) : '';

    if ($existing === '' || strpos($existing, $modeMarker) === false) {
        if (SECURE_FILE_SERVING) {
            $rules = $modeMarker . "\n"
                . "Options -Indexes -ExecCGI -Includes\n"
                . "<IfModule mod_authz_core.c>\n"
                . "    Require all denied\n"
                . "</IfModule>\n"
                . "<IfModule !mod_authz_core.c>\n"
                . "    Order allow,deny\n"
                . "    Deny from all\n"
                . "</IfModule>\n";
        } else {
            $rules = $modeMarker . "\n"
                . "Options -Indexes -ExecCGI -Includes\n"
                . "<IfModule mod_php.c>\n    php_flag engine off\n</IfModule>\n"
                . "<IfModule mod_php7.c>\n    php_flag engine off\n</IfModule>\n"
                . "<IfModule mod_php8.c>\n    php_flag engine off\n</IfModule>\n"
                . "<IfModule mod_headers.c>\n"
                . "    Header set X-Content-Type-Options \"nosniff\"\n"
                . "    Header set Content-Disposition \"attachment\"\n"
                . "</IfModule>\n"
                . "<FilesMatch \"(?i)\\.(php|php[3-8]?|phtml|phar|pht|pgif|shtml|shtm|inc|pl|py|rb|cgi|sh|asp|aspx|jsp|jspx|htaccess|htpasswd|ini|svg|svgz|html|htm|xhtml|xml|js|mjs|swf)$\">\n"
                . "    <IfModule mod_authz_core.c>\n        Require all denied\n    </IfModule>\n"
                . "    <IfModule !mod_authz_core.c>\n        Order allow,deny\n        Deny from all\n    </IfModule>\n"
                . "</FilesMatch>\n";
        }
        @file_put_contents($htaccessPath, $rules, LOCK_EX);
    }

    $indexHtml = DOWNLOAD_DIR . '/index.html';
    if (!is_file($indexHtml)) {
        @file_put_contents($indexHtml, '', LOCK_EX);
    }

    $indexPhp = DOWNLOAD_DIR . '/index.php';
    if (!is_file($indexPhp)) {
        @file_put_contents($indexPhp, "<?php http_response_code(403); exit('Forbidden');\n", LOCK_EX);
    }

    return true;
}

// --- Secure Session Bootstrap ---
function isHttpsRequest(): bool {
    if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') {
        return true;
    }
    if (isset($_SERVER['SERVER_PORT']) && (int)$_SERVER['SERVER_PORT'] === 443) {
        return true;
    }
    if (!empty($_SERVER['HTTP_X_FORWARDED_PROTO']) && strtolower((string)$_SERVER['HTTP_X_FORWARDED_PROTO']) === 'https') {
        return true;
    }
    return false;
}

@ini_set('session.use_strict_mode', '1');
@ini_set('session.use_only_cookies', '1');
if (session_status() === PHP_SESSION_NONE) {
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'domain'   => '',
        'secure'   => isHttpsRequest(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function getCsrfToken(): string {
    return (string)$_SESSION['csrf_token'];
}

function checkCsrf(?string $token): bool {
    if (!isset($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
        return false;
    }
    if (!is_string($token) || $token === '') {
        return false;
    }
    return hash_equals($_SESSION['csrf_token'], $token);
}

function extractRequestCsrf(): ?string {
    if (!empty($_SERVER['HTTP_X_CSRF_TOKEN'])) {
        return (string)$_SERVER['HTTP_X_CSRF_TOKEN'];
    }
    if (isset($_POST['csrf']) && is_string($_POST['csrf'])) {
        return $_POST['csrf'];
    }
    return null;
}

function verifyAccessPassword(string $input, string $configured): bool {
    $info = password_get_info($configured);
    if (!empty($info['algoName']) && $info['algoName'] !== 'unknown') {
        return password_verify($input, $configured);
    }
    return hash_equals($configured, $input);
}

// --- IP-based Login Rate Limiting (stored safely in downloads/.rate_limit.json) ---
function getClientIpHash(): string {
    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
    return hash('sha256', $ip . '|' . __FILE__);
}

function withRateLimitStore(callable $callback) {
    $path = DOWNLOAD_DIR . '/.rate_limit.json';
    $fp = @fopen($path, 'c+b');
    if (!$fp) {
        $empty = [];
        return $callback($empty);
    }
    $result = null;
    if (@flock($fp, LOCK_EX)) {
        $raw = stream_get_contents($fp);
        $data = is_string($raw) && $raw !== '' ? json_decode($raw, true) : [];
        if (!is_array($data)) {
            $data = [];
        }
        $now = time();
        foreach ($data as $k => $entry) {
            if (!is_array($entry) || (($entry['reset_at'] ?? 0) < $now && ($entry['locked_until'] ?? 0) < $now)) {
                unset($data[$k]);
            }
        }
        $result = $callback($data);
        rewind($fp);
        ftruncate($fp, 0);
        fwrite($fp, (string)json_encode($data));
        fflush($fp);
        flock($fp, LOCK_UN);
    }
    fclose($fp);
    return $result;
}

function getLoginLockoutRemaining(): int {
    $key = getClientIpHash();
    $now = time();
    return (int)withRateLimitStore(static function (array &$data) use ($key, $now): int {
        if (!isset($data[$key])) {
            return 0;
        }
        $lockedUntil = (int)($data[$key]['locked_until'] ?? 0);
        return $lockedUntil > $now ? ($lockedUntil - $now) : 0;
    });
}

function recordLoginFailure(): int {
    $key = getClientIpHash();
    $now = time();
    return (int)withRateLimitStore(static function (array &$data) use ($key, $now): int {
        $entry = $data[$key] ?? ['attempts' => 0, 'reset_at' => $now + LOGIN_LOCKOUT_SECONDS, 'locked_until' => 0];
        if (($entry['reset_at'] ?? 0) < $now) {
            $entry['attempts'] = 0;
            $entry['reset_at'] = $now + LOGIN_LOCKOUT_SECONDS;
        }
        $entry['attempts'] = (int)$entry['attempts'] + 1;
        if ($entry['attempts'] >= LOGIN_MAX_ATTEMPTS) {
            $entry['locked_until'] = $now + LOGIN_LOCKOUT_SECONDS;
            $entry['attempts'] = 0;
            $entry['reset_at'] = $now + LOGIN_LOCKOUT_SECONDS;
        }
        $data[$key] = $entry;
        return ($entry['locked_until'] > $now) ? ($entry['locked_until'] - $now) : 0;
    });
}

function clearLoginFailures(): void {
    $key = getClientIpHash();
    withRateLimitStore(static function (array &$data) use ($key): void {
        unset($data[$key]);
    });
}

// --- Logout Action ---
if (isset($_GET['action']) && $_GET['action'] === 'logout' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    if (checkCsrf(extractRequestCsrf())) {
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
        }
        session_destroy();
    }
    header('Location: ' . strtok((string)($_SERVER['REQUEST_URI'] ?? 'index.php'), '?'));
    exit;
}

// --- Authentication Gate ---
$isPasswordProtected = (ACCESS_PASSWORD !== '');
if ($isPasswordProtected) {
    $loginError = null;

    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_POST['login_submit'])) {
        $lockRemaining = getLoginLockoutRemaining();
        if ($lockRemaining > 0) {
            $loginError = "تعداد تلاش‌های ناموفق بیش از حد مجاز است. لطفاً {$lockRemaining} ثانیه دیگر تلاش کنید.";
        } elseif (!checkCsrf($_POST['csrf'] ?? null)) {
            $loginError = 'توکن امنیتی نامعتبر است. لطفاً صفحه را رفرش کنید و دوباره تلاش کنید.';
        } else {
            $submittedPassword = (string)($_POST['password'] ?? '');
            if (verifyAccessPassword($submittedPassword, ACCESS_PASSWORD)) {
                clearLoginFailures();
                session_regenerate_id(true);
                $_SESSION['logged_in'] = true;
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                header('Location: ' . strtok((string)($_SERVER['REQUEST_URI'] ?? 'index.php'), '?'));
                exit;
            } else {
                usleep(400000); // 400ms constant slowdown
                $locked = recordLoginFailure();
                if ($locked > 0) {
                    $loginError = "رمز عبور اشتباه است. دسترسی شما به مدت {$locked} ثانیه محدود شد.";
                } else {
                    $loginError = 'رمز عبور واردشده اشتباه است.';
                }
            }
        }
    }

    if (empty($_SESSION['logged_in'])) {
        // Return JSON 401 for API requests instead of HTML login page
        if (isset($_GET['action'])) {
            http_response_code(401);
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['status' => 'error', 'code' => 401, 'message' => 'نشست شما منقضی شده است. لطفاً دوباره وارد شوید.'], JSON_UNESCAPED_UNICODE);
            exit;
        }
        renderLoginPage($loginError, getCsrfToken(), $cspNonce);
        exit;
    }
}

$csrfToken = getCsrfToken();

// ============================= HELPER FUNCTIONS =============================

function formatBytes($bytes, int $precision = 2): string {
    $bytes = (float)$bytes;
    if ($bytes < 0) {
        $bytes = 0.0;
    }
    $units = ['B', 'KB', 'MB', 'GB', 'TB'];
    $pow = $bytes > 0 ? (int)floor(log($bytes, 1024)) : 0;
    $pow = min($pow, count($units) - 1);
    $value = $bytes / (1024 ** $pow);
    return round($value, $precision) . ' ' . $units[$pow];
}

function getFreeDiskSpace(): ?float {
    if (!function_exists('disk_free_space')) {
        return null;
    }
    $free = @disk_free_space(DOWNLOAD_DIR);
    return ($free === false) ? null : (float)$free;
}

function disableOutputBuffering(): void {
    if (function_exists('apache_setenv')) {
        @apache_setenv('no-gzip', '1');
    }
    @ini_set('zlib.output_compression', '0');
    @ini_set('output_buffering', '0');
    @ini_set('implicit_flush', '1');
    while (ob_get_level() > 0) {
        @ob_end_clean();
    }
}

function sendStreamEvent(array $data): void {
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n";
    while (ob_get_level() > 0) {
        @ob_end_flush();
    }
    @flush();
}

function cleanupStalePartFiles(): void {
    if (!is_dir(DOWNLOAD_DIR)) {
        return;
    }
    $entries = @scandir(DOWNLOAD_DIR);
    if (!is_array($entries)) {
        return;
    }
    $cutoff = time() - STALE_PART_TTL;
    foreach ($entries as $entry) {
        if (strpos($entry, '.tmp_') === 0 && substr($entry, -5) === '.part') {
            $full = DOWNLOAD_DIR . DIRECTORY_SEPARATOR . $entry;
            $mtime = @filemtime($full);
            if ($mtime !== false && $mtime < $cutoff && is_file($full)) {
                @unlink($full);
            }
        }
    }
}

function isProtectedFilename(string $name): bool {
    if ($name === '' || $name === '.' || $name === '..' || $name[0] === '.') {
        return true;
    }
    $lower = strtolower($name);
    if (in_array($lower, ['index.html', 'index.htm', 'index.php', 'web.config', strtolower(basename(__FILE__))], true)) {
        return true;
    }
    return false;
}

function resolveSafeExistingFile(string $rawFilename): ?string {
    $name = basename($rawFilename);
    if ($name !== $rawFilename || isProtectedFilename($name)) {
        return null;
    }
    $realBase = realpath(DOWNLOAD_DIR);
    if ($realBase === false) {
        return null;
    }
    $candidate = $realBase . DIRECTORY_SEPARATOR . $name;
    $realTarget = realpath($candidate);
    if ($realTarget === false || !is_file($realTarget)) {
        return null;
    }
    $prefix = rtrim($realBase, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    if (strpos($realTarget, $prefix) !== 0) {
        return null;
    }
    return $realTarget;
}

// --- Comprehensive IP & SSRF Validation ---

function ipInCidrV4(string $ip, string $subnet, int $mask): bool {
    $ipLong = ip2long($ip);
    $subLong = ip2long($subnet);
    if ($ipLong === false || $subLong === false) {
        return false;
    }
    $maskLong = $mask === 0 ? 0 : (~((1 << (32 - $mask)) - 1) & 0xFFFFFFFF);
    return (($ipLong & $maskLong) === ($subLong & $maskLong));
}

function ipInCidrV6(string $ipBin, string $subnet, int $prefixLen): bool {
    $subBin = @inet_pton($subnet);
    if ($subBin === false || strlen($ipBin) !== 16 || strlen($subBin) !== 16) {
        return false;
    }
    $bytes = intdiv($prefixLen, 8);
    $bits = $prefixLen % 8;
    if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($subBin, 0, $bytes)) {
        return false;
    }
    if ($bits > 0) {
        $mask = (0xFF << (8 - $bits)) & 0xFF;
        if ((ord($ipBin[$bytes]) & $mask) !== (ord($subBin[$bytes]) & $mask)) {
            return false;
        }
    }
    return true;
}

function isPublicIp(string $ip): bool {
    // Handle IPv4
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }
        $blockedV4 = [
            ['0.0.0.0', 8],       // Current network
            ['10.0.0.0', 8],      // Private RFC1918
            ['100.64.0.0', 10],   // Shared / CGNAT RFC6598
            ['127.0.0.0', 8],     // Loopback
            ['169.254.0.0', 16],  // Link-local / Cloud metadata
            ['172.16.0.0', 12],   // Private RFC1918
            ['192.0.0.0', 24],    // IETF Protocol
            ['192.0.2.0', 24],    // TEST-NET-1
            ['192.88.99.0', 24],  // 6to4 Relay
            ['192.168.0.0', 16],  // Private RFC1918
            ['198.18.0.0', 15],   // Benchmarking
            ['198.51.100.0', 24], // TEST-NET-2
            ['203.0.113.0', 24],  // TEST-NET-3
            ['224.0.0.0', 4],     // Multicast
            ['240.0.0.0', 4],     // Reserved / Broadcast
        ];
        foreach ($blockedV4 as $cidr) {
            if (ipInCidrV4($ip, $cidr[0], $cidr[1])) {
                return false;
            }
        }
        return true;
    }

    // Handle IPv6
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
        $bin = @inet_pton($ip);
        if ($bin === false || strlen($bin) !== 16) {
            return false;
        }
        // Check IPv4-mapped IPv6 (::ffff:0:0/96) and IPv4-compatible (::/96)
        if (ipInCidrV6($bin, '::ffff:0:0', 96)) {
            $mappedV4 = @inet_ntop(substr($bin, 12, 4));
            return is_string($mappedV4) && isPublicIp($mappedV4);
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }
        $blockedV6 = [
            ['::', 128],          // Unspecified
            ['::1', 128],         // Loopback
            ['::', 96],           // IPv4-compatible
            ['64:ff9b::', 96],    // NAT64
            ['100::', 64],        // Discard
            ['2001:db8::', 32],   // Documentation
            ['fc00::', 7],        // Unique local
            ['fe80::', 10],       // Link-local
            ['fec0::', 10],       // Site-local
            ['ff00::', 8],        // Multicast
        ];
        foreach ($blockedV6 as $cidr) {
            if (ipInCidrV6($bin, $cidr[0], $cidr[1])) {
                return false;
            }
        }
        return true;
    }

    return false;
}

function parseAndValidateUrl(string $url): array {
    $url = trim($url);
    if ($url === '' || preg_match('/[\x00-\x1F\x7F]/', $url)) {
        return ['ok' => false, 'error' => 'لینک واردشده حاوی کاراکترهای نامعتبر است.'];
    }

    $parts = @parse_url($url);
    if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
        return ['ok' => false, 'error' => 'ساختار آدرس URL نامعتبر است.'];
    }

    $scheme = strtolower((string)$parts['scheme']);
    if (!in_array($scheme, ['http', 'https'], true)) {
        return ['ok' => false, 'error' => 'فقط پروتکل‌های HTTP و HTTPS مجاز هستند.'];
    }

    if (isset($parts['user']) || isset($parts['pass'])) {
        return ['ok' => false, 'error' => 'استفاده از نام کاربری یا رمز عبور در آدرس URL مجاز نیست.'];
    }

    $port = isset($parts['port']) ? (int)$parts['port'] : ($scheme === 'https' ? 443 : 80);
    if (!in_array($port, ALLOWED_PORTS, true)) {
        return ['ok' => false, 'error' => "پورت {$port} در لیست پورت‌های مجاز قرار ندارد."];
    }

    $rawHost = (string)$parts['host'];
    $host = trim($rawHost, '[]');
    if ($host === '') {
        return ['ok' => false, 'error' => 'نام میزبان (Host) نامعتبر است.'];
    }

    // Reject obfuscated numeric/hex/octal IPv4 encodings (e.g., 2130706433, 0x7f000001, 0177.0.0.1, 127.1)
    $isLiteral = (filter_var($host, FILTER_VALIDATE_IP) !== false);
    if (!$isLiteral) {
        if (preg_match('/^(0x[0-9a-f]+|[0-9]+)$/i', $host)) {
            return ['ok' => false, 'error' => 'آدرس میزبان نامعتبر است.'];
        }
        if (preg_match('/^[0-9a-fx.]+$/i', $host) && preg_match('/(^|\.)0[0-7]+(\.|$)|0x/i', $host)) {
            return ['ok' => false, 'error' => 'آدرس میزبان نامعتبر است.'];
        }
        if (preg_match('/^[0-9]+(\.[0-9]+){1,2}$/', $host)) {
            return ['ok' => false, 'error' => 'آدرس IP ناقص مجاز نیست.'];
        }
    }

    if ($isLiteral) {
        if (!isPublicIp($host)) {
            return ['ok' => false, 'error' => 'دسترسی به آدرس‌های شبکه داخلی یا خصوصی مجاز نیست (محافظت SSRF).'];
        }
        return [
            'ok'         => true,
            'url'        => $url,
            'scheme'     => $scheme,
            'host'       => $host,
            'port'       => $port,
            'ip'         => $host,
            'is_ipv6'    => (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false),
            'is_literal' => true,
        ];
    }

    // Resolve all A and AAAA records and validate EVERY resolved IP
    $ipv4s = [];
    $ipv6s = [];

    if (function_exists('dns_get_record')) {
        $aRecords = @dns_get_record($host, DNS_A);
        if (is_array($aRecords)) {
            foreach ($aRecords as $rec) {
                if (!empty($rec['ip'])) {
                    $ipv4s[] = (string)$rec['ip'];
                }
            }
        }
        $aaaaRecords = @dns_get_record($host, DNS_AAAA);
        if (is_array($aaaaRecords)) {
            foreach ($aaaaRecords as $rec) {
                if (!empty($rec['ipv6'])) {
                    $ipv6s[] = (string)$rec['ipv6'];
                }
            }
        }
    }

    if (empty($ipv4s) && empty($ipv6s)) {
        $fallback = @gethostbynamel($host);
        if (is_array($fallback)) {
            $ipv4s = $fallback;
        }
    }

    $allIps = array_values(array_unique(array_merge($ipv4s, $ipv6s)));
    if (empty($allIps)) {
        return ['ok' => false, 'error' => 'امکان یافتن آدرس IP دامنه وجود ندارد (خطای DNS).'];
    }

    foreach ($allIps as $resolvedIp) {
        if (!isPublicIp($resolvedIp)) {
            return ['ok' => false, 'error' => 'این دامنه به یک آدرس داخلی یا غیرعمومی اشاره دارد (مسدود شده توسط SSRF Guard).'];
        }
    }

    // Prefer IPv4 for best compatibility on IPv4-only shared hosting
    $pinnedIp = !empty($ipv4s) ? $ipv4s[0] : $ipv6s[0];
    $isIpv6 = (filter_var($pinnedIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false);

    return [
        'ok'         => true,
        'url'        => $url,
        'scheme'     => $scheme,
        'host'       => $host,
        'port'       => $port,
        'ip'         => $pinnedIp,
        'is_ipv6'    => $isIpv6,
        'is_literal' => false,
    ];
}

function resolveRelativeUrl(string $baseUrl, string $location): string {
    $location = trim($location);
    if ($location === '') {
        return $baseUrl;
    }
    // Already absolute http/https
    if (preg_match('#^https?://#i', $location)) {
        return $location;
    }
    $base = @parse_url($baseUrl);
    if (!is_array($base) || empty($base['scheme']) || empty($base['host'])) {
        return $location;
    }
    $scheme = $base['scheme'];
    $host = $base['host'];
    $port = isset($base['port']) ? ':' . $base['port'] : '';
    $origin = "{$scheme}://{$host}{$port}";

    // Protocol-relative URL (//cdn.example.com/file)
    if (strpos($location, '//') === 0) {
        return "{$scheme}:{$location}";
    }
    // Root-relative URL (/path/to/file)
    if ($location[0] === '/') {
        return $origin . $location;
    }
    // Query-only (?token=123)
    if ($location[0] === '?') {
        $basePath = $base['path'] ?? '/';
        return $origin . $basePath . $location;
    }
    // Path-relative
    $basePath = $base['path'] ?? '/';
    $dir = preg_replace('#/[^/]*$#', '/', $basePath);
    $combined = $dir . $location;
    // Normalize dot segments
    $segments = [];
    foreach (explode('/', $combined) as $seg) {
        if ($seg === '' || $seg === '.') {
            continue;
        }
        if ($seg === '..') {
            array_pop($segments);
        } else {
            $segments[] = $seg;
        }
    }
    return $origin . '/' . implode('/', $segments);
}

// --- Filename Detection & Sanitization ---

function extractFilenameFromHeader(string $disposition): ?string {
    // RFC 5987: filename*=UTF-8''encoded-name.zip
    if (preg_match('/filename\*\s*=\s*(?:UTF-8|utf-8)\'\'([^;\r\n]+)/', $disposition, $m)) {
        $decoded = rawurldecode(trim($m[1], "\"' \t"));
        if ($decoded !== '') {
            return $decoded;
        }
    }
    // Standard: filename="name.zip" or filename=name.zip
    if (preg_match('/filename\s*=\s*"([^"\r\n]+)"/i', $disposition, $m)) {
        $name = trim($m[1]);
        if ($name !== '') {
            return $name;
        }
    }
    if (preg_match('/filename\s*=\s*([^;\r\n]+)/i', $disposition, $m)) {
        $name = trim($m[1], "\"' \t");
        if ($name !== '') {
            return $name;
        }
    }
    return null;
}

function mimeToExtension(string $contentType): ?string {
    $mime = strtolower(trim(explode(';', $contentType)[0]));
    $map = [
        'application/zip'                  => 'zip',
        'application/x-zip-compressed'     => 'zip',
        'application/x-rar-compressed'     => 'rar',
        'application/vnd.rar'              => 'rar',
        'application/x-7z-compressed'      => '7z',
        'application/gzip'                 => 'gz',
        'application/x-gzip'               => 'gz',
        'application/x-tar'                => 'tar',
        'application/x-bzip2'              => 'bz2',
        'application/x-xz'                 => 'xz',
        'application/pdf'                  => 'pdf',
        'application/msword'               => 'doc',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document' => 'docx',
        'application/vnd.ms-excel'         => 'xls',
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' => 'xlsx',
        'application/vnd.android.package-archive' => 'apk',
        'application/x-iso9660-image'      => 'iso',
        'application/x-msdownload'         => 'exe',
        'application/octet-stream'         => 'bin',
        'application/json'                 => 'json',
        'text/plain'                       => 'txt',
        'text/csv'                         => 'csv',
        'image/jpeg'                       => 'jpg',
        'image/png'                        => 'png',
        'image/gif'                        => 'gif',
        'image/webp'                       => 'webp',
        'audio/mpeg'                       => 'mp3',
        'audio/ogg'                        => 'ogg',
        'audio/wav'                        => 'wav',
        'audio/flac'                       => 'flac',
        'video/mp4'                        => 'mp4',
        'video/x-matroska'                 => 'mkv',
        'video/webm'                       => 'webm',
        'video/quicktime'                  => 'mov',
        'video/x-msvideo'                  => 'avi',
    ];
    return $map[$mime] ?? null;
}

function isDangerousExtension(string $ext): bool {
    static $dangerous = [
        'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar', 'pht', 'pgif',
        'shtml', 'shtm', 'inc', 'pl', 'py', 'rb', 'cgi', 'sh', 'bash',
        'asp', 'aspx', 'jsp', 'jspx', 'htaccess', 'htpasswd', 'ini',
        'svg', 'svgz', 'html', 'htm', 'xhtml', 'xml', 'js', 'mjs', 'swf',
    ];
    return in_array(strtolower($ext), $dangerous, true);
}

function sanitizeFilename(string $raw, bool $neutralizeDangerous = NEUTRALIZE_DANGEROUS_EXT): string {
    $decoded = rawurldecode($raw);
    $decoded = str_replace(["\0", "\r", "\n", "\\", "/"], '_', $decoded);
    $name = basename($decoded);
    // Replace unsafe characters, keep letters/digits/dash/dot/underscore
    $name = (string)preg_replace('/[^\p{L}\p{N}\-_.]+/u', '_', $name);
    // Collapse multiple dots & underscores
    $name = (string)preg_replace('/\.{2,}/', '.', $name);
    $name = (string)preg_replace('/_{2,}/', '_', $name);
    // Prevent hidden dotfiles or empty edges
    $name = trim($name, "._- \t");

    // Neutralize embedded PHP double extensions (e.g. file.php.jpg -> file_php_.jpg)
    if ($neutralizeDangerous) {
        $name = (string)preg_replace('/\.(php[0-9]?|phtml|phar|pht)\./i', '_$1_.', $name);
    }

    if ($name === '' || isProtectedFilename($name)) {
        $name = 'file_' . date('Ymd_His') . '.dat';
    }

    $ext = pathinfo($name, PATHINFO_EXTENSION);
    $base = pathinfo($name, PATHINFO_FILENAME);

    // Block Windows/OS reserved device names
    if (preg_match('/^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i', $base)) {
        $base = 'file_' . $base;
    }

    // Limit length safely (preserving extension)
    $maxBaseLen = 150;
    if (function_exists('mb_substr') && mb_strlen($base, 'UTF-8') > $maxBaseLen) {
        $base = mb_substr($base, 0, $maxBaseLen, 'UTF-8');
    } elseif (strlen($base) > $maxBaseLen) {
        $base = substr($base, 0, $maxBaseLen);
    }

    $finalName = $ext !== '' ? "{$base}.{$ext}" : $base;

    if ($neutralizeDangerous && $ext !== '' && isDangerousExtension($ext)) {
        $finalName .= '.txt';
    }

    return $finalName;
}

function uniqueFilePath(string $dir, string $filename): array {
    $path = $dir . DIRECTORY_SEPARATOR . $filename;
    if (!file_exists($path)) {
        return ['path' => $path, 'name' => $filename];
    }

    $ext = pathinfo($filename, PATHINFO_EXTENSION);
    $base = pathinfo($filename, PATHINFO_FILENAME);
    $i = 1;
    do {
        $candidate = $ext !== '' ? "{$base}_{$i}.{$ext}" : "{$base}_{$i}";
        $path = $dir . DIRECTORY_SEPARATOR . $candidate;
        $i++;
    } while (file_exists($path) && $i < 10000);

    return ['path' => $path, 'name' => $candidate];
}

function closeCurlHandle($ch): void {
    // curl_close() is a no-op in PHP 8.0+ and deprecated in PHP 8.5+
    if (PHP_VERSION_ID < 80000 && is_resource($ch)) {
        @curl_close($ch);
    }
}

// ============================= API HANDLERS =============================

if (isset($_GET['action'])) {
    $action = (string)$_GET['action'];

    // --- 1. Remote Download (POST + NDJSON stream) ---
    if ($action === 'download') {
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            http_response_code(405);
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['status' => 'error', 'message' => 'متد درخواست باید POST باشد.'], JSON_UNESCAPED_UNICODE);
            exit;
        }

        $csrfOk = checkCsrf(extractRequestCsrf());
        // Release session lock immediately so list/delete/fetch are NEVER blocked during downloads
        session_write_close();

        disableOutputBuffering();
        header('Content-Type: application/x-ndjson; charset=utf-8');
        header('Cache-Control: no-cache, no-store, no-transform');
        header('X-Accel-Buffering: no');           // Nginx
        header('X-LiteSpeed-Cache-Control: no-cache'); // LiteSpeed
        header('Content-Encoding: none');

        if (!$csrfOk) {
            sendStreamEvent(['status' => 'error', 'message' => 'درخواست نامعتبر (CSRF). لطفاً صفحه را رفرش کنید.']);
            exit;
        }

        if (!function_exists('curl_init')) {
            sendStreamEvent(['status' => 'error', 'message' => 'افزونه cURL روی سرور PHP شما فعال نیست.']);
            exit;
        }

        if (!$dirReady || !is_writable(DOWNLOAD_DIR)) {
            sendStreamEvent(['status' => 'error', 'message' => 'پوشه downloads قابل نوشتن نیست. سطح دسترسی (Permission 755) را بررسی کنید.']);
            exit;
        }

        $rawUrl = trim((string)($_POST['url'] ?? ''));
        $customName = trim((string)($_POST['custom_name'] ?? ''));

        $initialCheck = parseAndValidateUrl($rawUrl);
        if (!$initialCheck['ok']) {
            sendStreamEvent(['status' => 'error', 'message' => $initialCheck['error']]);
            exit;
        }

        cleanupStalePartFiles();

        // Check disk space before starting
        $freeSpace = getFreeDiskSpace();
        if (MIN_FREE_DISK_SPACE > 0 && $freeSpace !== null && $freeSpace <= MIN_FREE_DISK_SPACE) {
            sendStreamEvent([
                'status'  => 'error',
                'message' => 'فضای خالی دیسک سرور کافی نیست (فضای باقی‌مانده: ' . formatBytes($freeSpace) . ').',
            ]);
            exit;
        }

        // Allow long execution on shared hosts where permitted; stop if client cancels
        @set_time_limit(0);
        @ini_set('max_execution_time', '0');
        @ignore_user_abort(false);

        // Send initial event with small padding to defeat proxy initial buffer on shared hosts
        sendStreamEvent(['status' => 'init', 'message' => 'در حال برقراری ارتباط با سرور مبدا...', 'pad' => str_repeat(' ', 512)]);

        // Download into an exclusive hidden .part temp file first
        $tmpFile = DOWNLOAD_DIR . DIRECTORY_SEPARATOR . '.tmp_' . bin2hex(random_bytes(12)) . '.part';
        $fp = @fopen($tmpFile, 'xb');
        if (!$fp) {
            sendStreamEvent(['status' => 'error', 'message' => 'خطا در ایجاد فایل موقت. مجوزهای پوشه را بررسی کنید.']);
            exit;
        }

        $finalized = false;
        register_shutdown_function(static function () use (&$fp, $tmpFile, &$finalized): void {
            if (is_resource($fp)) {
                @fclose($fp);
            }
            if (!$finalized && is_file($tmpFile)) {
                @unlink($tmpFile);
            }
        });

        $currentUrl = $rawUrl;
        $currentCheck = $initialCheck;
        $ch = curl_init();
        $prevResolveEntry = null;
        $finalHttpCode = 0;
        $finalDisposition = '';
        $finalContentType = '';
        $abortReason = null;
        $curlError = '';
        $curlErrno = 0;
        $bytesWritten = 0;
        $redirectCount = 0;
        $downloadStartTime = microtime(true);

        // Reusable cURL options
        $baseOpts = [
            CURLOPT_FOLLOWLOCATION => false, // Manual redirect loop so EVERY hop is SSRF-checked!
            CURLOPT_COOKIEFILE     => '',    // In-memory cookie engine (no disk temp file)
            CURLOPT_USERAGENT      => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36',
            CURLOPT_SSL_VERIFYPEER => !ALLOW_INSECURE_SSL,
            CURLOPT_SSL_VERIFYHOST => ALLOW_INSECURE_SSL ? 0 : 2,
            CURLOPT_CONNECTTIMEOUT => CONNECT_TIMEOUT,
            CURLOPT_TIMEOUT        => DOWNLOAD_TIMEOUT,
            CURLOPT_BUFFERSIZE     => 65536, // 64KB buffer — super light on shared hosting RAM
            CURLOPT_HTTP_VERSION   => CURL_HTTP_VERSION_1_1,
        ];
        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $baseOpts[CURLOPT_PROTOCOLS_STR] = 'http,https';
        } else {
            $baseOpts[CURLOPT_PROTOCOLS] = CURLPROTO_HTTP | CURLPROTO_HTTPS;
        }

        while (true) {
            $hopStatusCode = 0;
            $hopLocation = null;
            $hopContentLength = -1.0;
            $hopDisposition = '';
            $hopContentType = '';
            $bytesWritten = 0;
            $lastEmitTime = 0.0;
            $lastSpeedTime = microtime(true);
            $lastSpeedBytes = 0;
            $currentSpeed = 0.0;
            $downloadStartTime = microtime(true);
            $abortReason = null;

            ftruncate($fp, 0);
            rewind($fp);

            $opts = $baseOpts;
            $opts[CURLOPT_URL] = $currentCheck['url'];

            // Pin validated DNS IP to defeat DNS rebinding (TOCTOU)
            $resolveList = [];
            if ($prevResolveEntry !== null) {
                $resolveList[] = '-' . $prevResolveEntry;
                $prevResolveEntry = null;
            }
            if (!$currentCheck['is_literal']) {
                $ipToken = $currentCheck['is_ipv6'] ? '[' . $currentCheck['ip'] . ']' : $currentCheck['ip'];
                $entryKey = $currentCheck['host'] . ':' . $currentCheck['port'];
                $resolveList[] = $entryKey . ':' . $ipToken;
                $prevResolveEntry = $entryKey;
                $opts[CURLOPT_IPRESOLVE] = $currentCheck['is_ipv6'] ? CURL_IPRESOLVE_V6 : CURL_IPRESOLVE_V4;
            }
            if (!empty($resolveList)) {
                $opts[CURLOPT_RESOLVE] = $resolveList;
            }

            // Header callback: capture status, redirect target, length, disposition, content-type
            $opts[CURLOPT_HEADERFUNCTION] = static function ($curl, string $headerLine) use (
                &$hopStatusCode,
                &$hopLocation,
                &$hopContentLength,
                &$hopDisposition,
                &$hopContentType,
                &$abortReason
            ): int {
                $len = strlen($headerLine);
                $trimmed = trim($headerLine);

                if (preg_match('#^HTTP/\S+\s+(\d{3})#i', $trimmed, $m)) {
                    $hopStatusCode = (int)$m[1];
                    // Reset headers on intermediate responses (e.g., 100 Continue)
                    if ($hopStatusCode >= 200) {
                        $hopLocation = null;
                        $hopContentLength = -1.0;
                        $hopDisposition = '';
                        $hopContentType = '';
                    }
                    return $len;
                }

                $colonPos = strpos($trimmed, ':');
                if ($colonPos !== false) {
                    $name = strtolower(trim(substr($trimmed, 0, $colonPos)));
                    $val = trim(substr($trimmed, $colonPos + 1));

                    if ($name === 'location') {
                        $hopLocation = $val;
                    } elseif ($name === 'content-disposition') {
                        $hopDisposition = $val;
                    } elseif ($name === 'content-type') {
                        $hopContentType = $val;
                    } elseif ($name === 'content-length' && is_numeric($val)) {
                        $hopContentLength = (float)$val;
                        if ($hopStatusCode >= 200 && $hopStatusCode < 300) {
                            if (MAX_FILE_SIZE > 0 && $hopContentLength > MAX_FILE_SIZE) {
                                $abortReason = 'حجم فایل (' . formatBytes($hopContentLength) . ') از حد مجاز تنظیم‌شده (' . formatBytes(MAX_FILE_SIZE) . ') بیشتر است.';
                                return 0; // Abort immediately before downloading body!
                            }
                            if (MIN_FREE_DISK_SPACE > 0) {
                                $free = getFreeDiskSpace();
                                if ($free !== null && ($free - $hopContentLength) < MIN_FREE_DISK_SPACE) {
                                    $abortReason = 'فضای خالی دیسک سرور برای این فایل کافی نیست (حجم فایل: ' . formatBytes($hopContentLength) . '، فضای آزاد: ' . formatBytes($free) . ').';
                                    return 0;
                                }
                            }
                        }
                    }
                }
                return $len;
            };

            // Write callback: enforces exact written byte limit, client cancel, and streams progress
            $opts[CURLOPT_WRITEFUNCTION] = static function ($curl, string $chunk) use (
                $fp,
                &$hopStatusCode,
                &$hopContentLength,
                &$bytesWritten,
                &$abortReason,
                &$lastEmitTime,
                &$lastSpeedTime,
                &$lastSpeedBytes,
                &$currentSpeed,
                $downloadStartTime
            ): int {
                $chunkLen = strlen($chunk);

                if (connection_aborted()) {
                    $abortReason = 'عملیات دانلود توسط کاربر لغو شد.';
                    return 0;
                }

                // Ignore response body for 3xx redirect responses
                if ($hopStatusCode >= 300 && $hopStatusCode < 400) {
                    return $chunkLen;
                }

                // Don't bother saving error page bodies for 4xx/5xx responses
                if ($hopStatusCode >= 400) {
                    return $chunkLen;
                }

                if (MAX_FILE_SIZE > 0 && ($bytesWritten + $chunkLen) > MAX_FILE_SIZE) {
                    $abortReason = 'دانلود متوقف شد: حجم دریافت‌شده از حد مجاز (' . formatBytes(MAX_FILE_SIZE) . ') فراتر رفت.';
                    return 0;
                }

                $written = @fwrite($fp, $chunk);
                if ($written === false || $written !== $chunkLen) {
                    $abortReason = 'خطا در نوشتن فایل روی دیسک (احتمالاً فضای هاست پر شده است).';
                    return 0;
                }

                $bytesWritten += $written;

                $now = microtime(true);
                if (($now - $lastEmitTime) >= 0.35 || ($hopContentLength > 0 && $bytesWritten >= $hopContentLength)) {
                    $speedDeltaT = $now - $lastSpeedTime;
                    if ($speedDeltaT >= 0.35) {
                        $instantSpeed = ($bytesWritten - $lastSpeedBytes) / $speedDeltaT;
                        $currentSpeed = $currentSpeed > 0 ? ($currentSpeed * 0.6 + $instantSpeed * 0.4) : $instantSpeed;
                        $lastSpeedTime = $now;
                        $lastSpeedBytes = $bytesWritten;
                    } elseif ($currentSpeed <= 0) {
                        $elapsed = max(0.01, $now - $downloadStartTime);
                        $currentSpeed = $bytesWritten / $elapsed;
                    }

                    $percent = null;
                    $etaSeconds = null;
                    if ($hopContentLength > 0) {
                        $percent = min(100.0, round(($bytesWritten / $hopContentLength) * 100, 1));
                        if ($currentSpeed > 0 && $bytesWritten < $hopContentLength) {
                            $etaSeconds = (int)ceil(($hopContentLength - $bytesWritten) / $currentSpeed);
                        } else {
                            $etaSeconds = 0;
                        }
                    }

                    sendStreamEvent([
                        'status'      => 'progress',
                        'percent'     => $percent === null ? 'Indeterminate' : $percent,
                        'downloaded'  => formatBytes($bytesWritten),
                        'total'       => $hopContentLength > 0 ? formatBytes($hopContentLength) : 'نامشخص',
                        'speed'       => formatBytes($currentSpeed, 1) . '/s',
                        'eta'         => $etaSeconds,
                    ]);
                    $lastEmitTime = $now;
                }

                return $chunkLen;
            };

            curl_setopt_array($ch, $opts);
            $execOk = curl_exec($ch);
            $curlErrno = curl_errno($ch);
            $curlError = curl_error($ch);
            $finalHttpCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            if ($finalHttpCode === 0 && $hopStatusCode > 0) {
                $finalHttpCode = $hopStatusCode;
            }
            $finalDisposition = $hopDisposition;
            $finalContentType = $hopContentType;

            if ($abortReason !== null) {
                break;
            }

            if (!$execOk || $curlErrno !== 0) {
                break;
            }

            // Follow redirects safely with full SSRF validation on every hop
            if (in_array($finalHttpCode, [301, 302, 303, 307, 308], true) && $hopLocation !== null) {
                $redirectCount++;
                if ($redirectCount > MAX_REDIRECTS) {
                    $abortReason = 'تعداد تغییرمسیرها (Redirects) بیش از حد مجاز (' . MAX_REDIRECTS . ') است.';
                    break;
                }
                $nextUrl = resolveRelativeUrl($currentCheck['url'], $hopLocation);
                $nextCheck = parseAndValidateUrl($nextUrl);
                if (!$nextCheck['ok']) {
                    $abortReason = 'تغییرمسیر (Redirect) به آدرس غیرمجاز مسدود شد: ' . $nextCheck['error'];
                    break;
                }
                // Safe Referer: only pass referer if not downgrading HTTPS -> HTTP
                if (!($currentCheck['scheme'] === 'https' && $nextCheck['scheme'] === 'http')) {
                    curl_setopt($ch, CURLOPT_REFERER, $currentCheck['url']);
                } else {
                    curl_setopt($ch, CURLOPT_REFERER, '');
                }
                $currentCheck = $nextCheck;
                $currentUrl = $nextUrl;
                sendStreamEvent(['status' => 'init', 'message' => "در حال پیگیری تغییرمسیر ({$redirectCount})..."]);
                continue;
            }

            break;
        }

        closeCurlHandle($ch);
        if (is_resource($fp)) {
            fclose($fp);
        }

        if ($abortReason !== null) {
            @unlink($tmpFile);
            sendStreamEvent(['status' => 'error', 'message' => $abortReason]);
            exit;
        }

        if ($curlErrno !== 0) {
            @unlink($tmpFile);
            $friendlyError = $curlError !== '' ? $curlError : 'خطا در ارتباط با سرور مبدا.';
            sendStreamEvent(['status' => 'error', 'message' => 'خطای شبکه: ' . $friendlyError]);
            exit;
        }

        if ($finalHttpCode < 200 || $finalHttpCode >= 300) {
            @unlink($tmpFile);
            $httpHints = [
                401 => 'نیاز به احراز هویت در سرور مبدا (401).',
                403 => 'سرور مبدا اجازه دسترسی نداد (403 Forbidden) — ممکن است لینک منقضی یا محافظت شده باشد.',
                404 => 'فایل در آدرس مورد نظر یافت نشد (404 Not Found).',
                429 => 'تعداد درخواست‌ها به سرور مبدا زیاد است (429 Too Many Requests).',
                500 => 'خطای داخلی سرور مبدا (500).',
                502 => 'خطای دروازه سرور مبدا (502 Bad Gateway).',
                503 => 'سرور مبدا موقتاً در دسترس نیست (503 Service Unavailable).',
            ];
            $msg = $httpHints[$finalHttpCode] ?? "سرور مبدا کد خطای HTTP {$finalHttpCode} برگرداند.";
            sendStreamEvent(['status' => 'error', 'message' => $msg]);
            exit;
        }

        if ($bytesWritten <= 0) {
            @unlink($tmpFile);
            sendStreamEvent(['status' => 'error', 'message' => 'فایل دریافت‌شده خالی است (0 بایت).']);
            exit;
        }

        // Determine the smartest, safest filename
        $detectedName = null;
        if ($customName !== '') {
            $detectedName = $customName;
        } else {
            if ($finalDisposition !== '') {
                $detectedName = extractFilenameFromHeader($finalDisposition);
            }
            if ($detectedName === null || $detectedName === '') {
                $urlPath = (string)(parse_url($currentUrl, PHP_URL_PATH) ?? '');
                $baseFromUrl = $urlPath !== '' ? basename($urlPath) : '';
                if ($baseFromUrl !== '' && $baseFromUrl !== '/' && $baseFromUrl !== '.') {
                    $detectedName = $baseFromUrl;
                }
            }
            // If URL ended in a server script like download.php / get.aspx, swap extension with real Content-Type
            $mimeExt = $finalContentType !== '' ? mimeToExtension($finalContentType) : null;
            if ($detectedName !== null && $mimeExt !== null) {
                $urlExt = strtolower((string)pathinfo($detectedName, PATHINFO_EXTENSION));
                if ($urlExt === '' || in_array($urlExt, ['php', 'asp', 'aspx', 'jsp', 'cgi', 'do', 'action'], true)) {
                    $stem = pathinfo($detectedName, PATHINFO_FILENAME);
                    $detectedName = ($stem !== '' ? $stem : 'download_' . date('Ymd_His')) . '.' . $mimeExt;
                }
            } elseif ($detectedName === null) {
                $detectedName = 'download_' . date('Ymd_His') . '.' . ($mimeExt ?? 'dat');
            }
        }

        $safeName = sanitizeFilename($detectedName);
        $target = uniqueFilePath(DOWNLOAD_DIR, $safeName);

        if (!@rename($tmpFile, $target['path'])) {
            @unlink($tmpFile);
            sendStreamEvent(['status' => 'error', 'message' => 'خطا در ذخیره‌سازی نهایی فایل.']);
            exit;
        }

        $finalized = true;
        @chmod($target['path'], 0644);

        $downloadUrl = SECURE_FILE_SERVING
            ? '?action=fetch&file=' . rawurlencode($target['name'])
            : 'downloads/' . rawurlencode($target['name']);

        sendStreamEvent([
            'status'   => 'done',
            'message'  => 'دانلود با موفقیت تکمیل شد.',
            'filename' => $target['name'],
            'size'     => formatBytes($bytesWritten),
            'url'      => $downloadUrl,
        ]);
        exit;
    }

    // --- 2. List Files & Server Stats ---
    if ($action === 'list') {
        session_write_close();
        cleanupStalePartFiles();

        $files = is_dir(DOWNLOAD_DIR) ? (@scandir(DOWNLOAD_DIR) ?: []) : [];
        $fileList = [];
        $totalBytes = 0.0;

        foreach ($files as $file) {
            if (isProtectedFilename($file)) {
                continue;
            }
            $path = DOWNLOAD_DIR . DIRECTORY_SEPARATOR . $file;
            if (!is_file($path)) {
                continue;
            }
            $size = @filesize($path);
            $mtime = @filemtime($path);
            if ($size === false) {
                $size = 0;
            }
            if ($mtime === false) {
                $mtime = 0;
            }
            $totalBytes += (float)$size;

            $fileList[] = [
                'name'  => $file,
                'size'  => formatBytes($size),
                'bytes' => (int)$size,
                'mtime' => (int)$mtime,
                'date'  => $mtime > 0 ? date('Y-m-d H:i', $mtime) : '-',
                'url'   => SECURE_FILE_SERVING
                    ? '?action=fetch&file=' . rawurlencode($file)
                    : 'downloads/' . rawurlencode($file),
            ];
        }

        // Sort newest files first
        usort($fileList, static function (array $a, array $b): int {
            return $b['mtime'] <=> $a['mtime'];
        });

        $freeDisk = getFreeDiskSpace();
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo json_encode([
            'files' => $fileList,
            'stats' => [
                'count'          => count($fileList),
                'used'           => formatBytes($totalBytes),
                'free_disk'      => $freeDisk !== null ? formatBytes($freeDisk) : 'نامشخص',
                'max_file_size'  => MAX_FILE_SIZE > 0 ? formatBytes(MAX_FILE_SIZE) : 'نامحدود',
                'php_version'    => PHP_VERSION,
                'curl_available' => function_exists('curl_init'),
                'dir_writable'   => $dirReady && is_writable(DOWNLOAD_DIR),
                'secure_serving' => SECURE_FILE_SERVING,
            ],
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    // --- 3. Authenticated Chunked File Download with HTTP Range / Resume Support ---
    if ($action === 'fetch') {
        session_write_close();

        $rawFile = (string)($_GET['file'] ?? '');
        $realTarget = resolveSafeExistingFile($rawFile);
        if ($realTarget === null || !is_readable($realTarget)) {
            http_response_code(404);
            header('Content-Type: text/plain; charset=utf-8');
            echo 'فایل مورد نظر یافت نشد.';
            exit;
        }

        $fileSize = (int)filesize($realTarget);
        $fileName = basename($realTarget);
        $fp = @fopen($realTarget, 'rb');
        if (!$fp) {
            http_response_code(500);
            exit('خطا در خواندن فایل.');
        }

        @set_time_limit(0);
        disableOutputBuffering();

        $start = 0;
        $end = $fileSize > 0 ? $fileSize - 1 : 0;
        $isPartial = false;

        if (!empty($_SERVER['HTTP_RANGE']) && $fileSize > 0) {
            if (preg_match('/bytes=(\d*)-(\d*)/i', (string)$_SERVER['HTTP_RANGE'], $matches)) {
                $rangeStart = $matches[1];
                $rangeEnd = $matches[2];
                if ($rangeStart === '' && $rangeEnd !== '') {
                    $suffix = (int)$rangeEnd;
                    $start = max(0, $fileSize - $suffix);
                    $end = $fileSize - 1;
                } else {
                    $start = (int)$rangeStart;
                    $end = ($rangeEnd !== '') ? min((int)$rangeEnd, $fileSize - 1) : ($fileSize - 1);
                }

                if ($start > $end || $start >= $fileSize) {
                    fclose($fp);
                    http_response_code(416);
                    header("Content-Range: bytes */{$fileSize}");
                    exit;
                }
                $isPartial = true;
            }
        }

        $length = $fileSize > 0 ? ($end - $start + 1) : 0;
        $asciiFallback = preg_replace('/[^\x20-\x7E]/', '_', str_replace(['"', '\\'], '_', $fileName));
        $encodedName = rawurlencode($fileName);

        if ($isPartial) {
            http_response_code(206);
            header("Content-Range: bytes {$start}-{$end}/{$fileSize}");
        } else {
            http_response_code(200);
        }

        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="' . $asciiFallback . '"; filename*=UTF-8\'\'' . $encodedName);
        header('Accept-Ranges: bytes');
        header('Content-Length: ' . $length);
        header('Cache-Control: private, no-store, max-age=0');
        header('X-Content-Type-Options: nosniff');

        if (($_SERVER['REQUEST_METHOD'] ?? '') === 'HEAD') {
            fclose($fp);
            exit;
        }

        if ($start > 0) {
            fseek($fp, $start);
        }

        $remaining = $length;
        $chunkSize = 65536; // 64KB chunks
        while ($remaining > 0 && !feof($fp) && !connection_aborted()) {
            $readLen = (int)min($chunkSize, $remaining);
            $buffer = fread($fp, $readLen);
            if ($buffer === false || $buffer === '') {
                break;
            }
            echo $buffer;
            @flush();
            $remaining -= strlen($buffer);
        }
        fclose($fp);
        exit;
    }

    // --- 4. Delete File (POST + CSRF) ---
    if ($action === 'delete') {
        header('Content-Type: application/json; charset=utf-8');
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            http_response_code(405);
            echo json_encode(['status' => 'error', 'message' => 'متد درخواست نامعتبر است.'], JSON_UNESCAPED_UNICODE);
            exit;
        }

        $csrfOk = checkCsrf(extractRequestCsrf());
        session_write_close();

        if (!$csrfOk) {
            http_response_code(403);
            echo json_encode(['status' => 'error', 'message' => 'توکن امنیتی (CSRF) نامعتبر است. صفحه را رفرش کنید.'], JSON_UNESCAPED_UNICODE);
            exit;
        }

        $rawName = (string)($_POST['filename'] ?? '');
        $realTarget = resolveSafeExistingFile($rawName);

        if ($realTarget === null) {
            http_response_code(404);
            echo json_encode(['status' => 'error', 'message' => 'فایل یافت نشد یا حذف آن مجاز نیست.'], JSON_UNESCAPED_UNICODE);
            exit;
        }

        if (@unlink($realTarget)) {
            echo json_encode(['status' => 'success', 'message' => 'فایل با موفقیت حذف شد.'], JSON_UNESCAPED_UNICODE);
        } else {
            http_response_code(500);
            echo json_encode(['status' => 'error', 'message' => 'خطا در حذف فایل. سطح دسترسی پوشه را بررسی کنید.'], JSON_UNESCAPED_UNICODE);
        }
        exit;
    }

    http_response_code(404);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['status' => 'error', 'message' => 'عملیات درخواستی نامعتبر است.'], JSON_UNESCAPED_UNICODE);
    exit;
}

// ============================= LOGIN VIEW =============================

function renderLoginPage(?string $error, string $csrfToken, string $nonce): void {
    ?>
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ورود | پی‌اچ‌پی دانلود اکسپرس</title>
    <link rel="icon" href="data:image/svg+xml,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22><text y=%22.9em%22 font-size=%2290%22>🔒</text></svg>">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;600;700&display=swap" rel="stylesheet">
    <style>
        *, *::before, *::after { box-sizing: border-box; }
        body {
            margin: 0;
            min-height: 100vh;
            font-family: 'Vazirmatn', Tahoma, system-ui, -apple-system, sans-serif;
            background: radial-gradient(circle at top, #1e293b 0%, #0f172a 65%);
            color: #e2e8f0;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 1.5rem;
        }
        .card {
            width: 100%;
            max-width: 400px;
            background: #1e293b;
            border: 1px solid #334155;
            border-radius: 1rem;
            padding: 2rem;
            box-shadow: 0 25px 50px -12px rgba(0,0,0,.5);
            text-align: center;
        }
        .icon {
            width: 56px;
            height: 56px;
            margin: 0 auto 1rem;
            border-radius: 14px;
            background: linear-gradient(135deg, #2563eb, #4f46e5);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 1.6rem;
        }
        h1 { margin: 0 0 .35rem; font-size: 1.25rem; color: #fff; }
        p.sub { margin: 0 0 1.5rem; font-size: .85rem; color: #94a3b8; }
        .alert {
            background: rgba(239, 68, 68, .15);
            border: 1px solid rgba(239, 68, 68, .4);
            color: #fca5a5;
            border-radius: .65rem;
            padding: .75rem 1rem;
            font-size: .85rem;
            margin-bottom: 1rem;
            line-height: 1.6;
        }
        input[type="password"] {
            width: 100%;
            padding: .85rem 1rem;
            border-radius: .75rem;
            border: 1px solid #475569;
            background: #0f172a;
            color: #fff;
            font-family: inherit;
            font-size: .95rem;
            text-align: center;
            outline: none;
            margin-bottom: 1rem;
            transition: border-color .2s, box-shadow .2s;
        }
        input[type="password"]:focus {
            border-color: #3b82f6;
            box-shadow: 0 0 0 3px rgba(59, 130, 246, .25);
        }
        button {
            width: 100%;
            padding: .85rem 1rem;
            border: none;
            border-radius: .75rem;
            background: linear-gradient(90deg, #2563eb, #4f46e5);
            color: #fff;
            font-family: inherit;
            font-size: .95rem;
            font-weight: 700;
            cursor: pointer;
            transition: opacity .2s, transform .1s;
        }
        button:hover { opacity: .92; }
        button:active { transform: scale(.98); }
    </style>
</head>
<body>
    <form method="post" class="card" autocomplete="off">
        <div class="icon">🔒</div>
        <h1>پی‌اچ‌پی دانلود اکسپرس</h1>
        <p class="sub">برای دسترسی به پنل انتقال فایل، رمز عبور را وارد کنید</p>
        <?php if ($error !== null): ?>
            <div class="alert"><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></div>
        <?php endif; ?>
        <input type="hidden" name="csrf" value="<?php echo htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8'); ?>">
        <input type="hidden" name="login_submit" value="1">
        <input type="password" name="password" placeholder="رمز عبور" required autofocus>
        <button type="submit">ورود به سیستم</button>
    </form>
</body>
</html>
    <?php
}

// ============================= MAIN DASHBOARD =============================
?>
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>پی‌اچ‌پی دانلود اکسپرس | انتقال سریع و امن فایل</title>
    <link rel="icon" href="data:image/svg+xml,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22><text y=%22.9em%22 font-size=%2290%22>🚀</text></svg>">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@300;400;600;700;800&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg: #0f172a;
            --surface: #1e293b;
            --surface-2: #162032;
            --border: #334155;
            --text: #e2e8f0;
            --muted: #94a3b8;
            --primary: #3b82f6;
            --indigo: #6366f1;
            --green: #22c55e;
            --red: #ef4444;
            --amber: #f59e0b;
        }
        *, *::before, *::after { box-sizing: border-box; }
        body {
            margin: 0;
            min-height: 100vh;
            font-family: 'Vazirmatn', Tahoma, system-ui, -apple-system, sans-serif;
            background: radial-gradient(circle at top center, #1e293b 0%, var(--bg) 55%);
            color: var(--text);
            padding: 2rem 1rem 3rem;
            line-height: 1.6;
        }
        .container {
            width: 100%;
            max-width: 960px;
            margin: 0 auto;
            display: flex;
            flex-direction: column;
            gap: 1.5rem;
        }
        .warn-banner {
            background: rgba(245, 158, 11, .12);
            border: 1px solid rgba(245, 158, 11, .4);
            color: #fde68a;
            padding: .9rem 1.2rem;
            border-radius: .9rem;
            font-size: .85rem;
            display: flex;
            align-items: center;
            gap: .75rem;
        }
        .err-banner {
            background: rgba(239, 68, 68, .14);
            border: 1px solid rgba(239, 68, 68, .45);
            color: #fecaca;
            padding: .9rem 1.2rem;
            border-radius: .9rem;
            font-size: .85rem;
        }
        .card {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 1.15rem;
            box-shadow: 0 20px 40px -15px rgba(0, 0, 0, .45);
            overflow: hidden;
        }
        .header {
            padding: 1.4rem 1.75rem;
            border-bottom: 1px solid var(--border);
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 1rem;
            background: rgba(15, 23, 42, .35);
        }
        .brand h1 {
            margin: 0;
            font-size: 1.35rem;
            font-weight: 800;
            color: #fff;
            display: flex;
            align-items: center;
            gap: .5rem;
        }
        .brand p {
            margin: .2rem 0 0;
            font-size: .8rem;
            color: var(--muted);
        }
        .header-actions {
            display: flex;
            align-items: center;
            gap: .6rem;
        }
        .badge {
            font-size: .72rem;
            padding: .3rem .65rem;
            border-radius: 999px;
            background: rgba(34, 197, 94, .12);
            border: 1px solid rgba(34, 197, 94, .35);
            color: #86efac;
            font-weight: 600;
        }
        .btn-logout {
            background: rgba(239, 68, 68, .12);
            border: 1px solid rgba(239, 68, 68, .35);
            color: #fca5a5;
            padding: .35rem .8rem;
            border-radius: .6rem;
            font-family: inherit;
            font-size: .78rem;
            font-weight: 600;
            cursor: pointer;
            transition: background .2s;
        }
        .btn-logout:hover { background: rgba(239, 68, 68, .25); }

        .stats-bar {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: .75rem;
            padding: 1rem 1.75rem;
            background: var(--surface-2);
            border-bottom: 1px solid var(--border);
        }
        .stat-item {
            background: rgba(15, 23, 42, .55);
            border: 1px solid rgba(51, 65, 85, .75);
            border-radius: .75rem;
            padding: .65rem .9rem;
        }
        .stat-label { font-size: .72rem; color: var(--muted); display: block; }
        .stat-value { font-size: .92rem; font-weight: 700; color: #f8fafc; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }

        .body-pad { padding: 1.75rem; }
        .form-grid { display: flex; flex-direction: column; gap: 1rem; }
        label.field-label {
            display: block;
            font-size: .84rem;
            font-weight: 600;
            color: #cbd5e1;
            margin-bottom: .45rem;
        }
        .input-wrap { position: relative; }
        input[type="url"], input[type="text"] {
            width: 100%;
            background: #0f172a;
            border: 1px solid #475569;
            border-radius: .85rem;
            padding: .9rem 1rem;
            color: #fff;
            font-family: inherit;
            font-size: .92rem;
            outline: none;
            transition: border-color .2s, box-shadow .2s;
        }
        input[type="url"] { direction: ltr; text-align: left; }
        input:focus {
            border-color: var(--primary);
            box-shadow: 0 0 0 3px rgba(59, 130, 246, .22);
        }
        .btn-row { display: flex; gap: .75rem; flex-wrap: wrap; }
        .btn-primary {
            flex: 1;
            min-width: 200px;
            background: linear-gradient(90deg, #2563eb, #4f46e5);
            color: #fff;
            border: none;
            border-radius: .85rem;
            padding: .95rem 1.5rem;
            font-family: inherit;
            font-size: 1rem;
            font-weight: 700;
            cursor: pointer;
            transition: opacity .2s, transform .1s;
            box-shadow: 0 10px 20px -8px rgba(37, 99, 235, .6);
        }
        .btn-primary:hover:not(:disabled) { opacity: .92; }
        .btn-primary:active:not(:disabled) { transform: scale(.99); }
        .btn-primary:disabled { opacity: .5; cursor: not-allowed; filter: grayscale(.35); }
        .btn-cancel {
            background: rgba(239, 68, 68, .15);
            border: 1px solid rgba(239, 68, 68, .45);
            color: #fca5a5;
            border-radius: .85rem;
            padding: .95rem 1.25rem;
            font-family: inherit;
            font-size: .9rem;
            font-weight: 700;
            cursor: pointer;
            transition: background .2s;
        }
        .btn-cancel:hover { background: rgba(239, 68, 68, .28); }
        .hidden { display: none !important; }

        .progress-box {
            margin-top: 1.5rem;
            padding: 1.25rem;
            border-radius: .95rem;
            background: rgba(15, 23, 42, .65);
            border: 1px solid var(--border);
        }
        .progress-head {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: .75rem;
            font-size: .88rem;
            margin-bottom: .75rem;
            font-weight: 600;
        }
        .status-dot {
            display: inline-block;
            width: 8px;
            height: 8px;
            border-radius: 50%;
            background: var(--primary);
            margin-left: .45rem;
            animation: pulse 1.2s infinite;
        }
        @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: .35; } }
        .progress-track {
            width: 100%;
            height: 12px;
            background: #0f172a;
            border-radius: 999px;
            overflow: hidden;
            border: 1px solid #334155;
        }
        .progress-fill {
            height: 100%;
            width: 0%;
            border-radius: 999px;
            background: linear-gradient(90deg, #3b82f6, #6366f1);
            background-image: linear-gradient(45deg, rgba(255,255,255,.18) 25%, transparent 25%, transparent 50%, rgba(255,255,255,.18) 50%, rgba(255,255,255,.18) 75%, transparent 75%, transparent), linear-gradient(90deg, #3b82f6, #6366f1);
            background-size: 1rem 1rem, 100% 100%;
            animation: stripes 1s linear infinite;
            transition: width .25s ease;
        }
        .progress-fill.done {
            background: linear-gradient(90deg, #16a34a, #22c55e);
            animation: none;
        }
        .progress-fill.error {
            background: linear-gradient(90deg, #dc2626, #ef4444);
            animation: none;
        }
        .progress-fill.indeterminate {
            width: 100% !important;
            opacity: .85;
        }
        @keyframes stripes { from { background-position: 1rem 0, 0 0; } to { background-position: 0 0, 0 0; } }
        .progress-meta {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            gap: .5rem;
            margin-top: .75rem;
            font-size: .78rem;
            color: var(--muted);
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            direction: ltr;
        }

        .files-section {
            padding: 1.5rem 1.75rem;
            border-top: 1px solid var(--border);
            background: rgba(15, 23, 42, .28);
        }
        .files-toolbar {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: .75rem;
            margin-bottom: 1rem;
        }
        .files-toolbar h2 {
            margin: 0;
            font-size: 1.05rem;
            color: #fff;
            display: flex;
            align-items: center;
            gap: .5rem;
        }
        .toolbar-controls {
            display: flex;
            align-items: center;
            gap: .5rem;
            flex-wrap: wrap;
        }
        .search-input {
            width: 200px !important;
            padding: .45rem .75rem !important;
            font-size: .8rem !important;
            border-radius: .6rem !important;
        }
        .btn-ghost {
            background: #334155;
            border: 1px solid #475569;
            color: #e2e8f0;
            padding: .48rem .85rem;
            border-radius: .6rem;
            font-family: inherit;
            font-size: .78rem;
            cursor: pointer;
            transition: background .2s;
        }
        .btn-ghost:hover { background: #475569; }

        .table-wrap {
            overflow-x: auto;
            border-radius: .85rem;
            border: 1px solid var(--border);
            background: var(--surface);
        }
        table {
            width: 100%;
            border-collapse: collapse;
            font-size: .86rem;
        }
        thead {
            background: rgba(15, 23, 42, .65);
            color: var(--muted);
            font-size: .78rem;
        }
        th, td {
            padding: .85rem 1rem;
            text-align: right;
            border-bottom: 1px solid var(--border);
        }
        tbody tr:last-child td { border-bottom: none; }
        tbody tr:hover { background: rgba(51, 65, 85, .32); }
        .fname-cell {
            direction: ltr;
            text-align: left;
            max-width: 340px;
        }
        .fname-text {
            color: #fff;
            font-weight: 600;
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
            display: block;
        }
        .fdate { font-size: .75rem; color: var(--muted); white-space: nowrap; direction: ltr; display: inline-block; }
        .fsize { color: #cbd5e1; white-space: nowrap; direction: ltr; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
        .actions-cell { text-align: center; white-space: nowrap; }
        .act-group { display: inline-flex; gap: .4rem; }
        .act-btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 34px;
            height: 34px;
            border-radius: .55rem;
            border: 1px solid transparent;
            background: #334155;
            color: #cbd5e1;
            text-decoration: none;
            cursor: pointer;
            transition: background .15s, color .15s;
        }
        .act-btn.dl { color: #4ade80; }
        .act-btn.dl:hover { background: #16a34a; color: #fff; }
        .act-btn.copy { color: #60a5fa; }
        .act-btn.copy:hover { background: #2563eb; color: #fff; }
        .act-btn.del { color: #f87171; }
        .act-btn.del:hover { background: #dc2626; color: #fff; }
        .empty-msg { text-align: center; padding: 2.25rem 1rem; color: var(--muted); font-size: .9rem; }

        .info-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
            gap: 1rem;
        }
        .info-card {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 1rem;
            padding: 1.25rem;
        }
        .info-card h3 { margin: 0 0 .6rem; font-size: .95rem; color: #fff; }
        .info-card p, .info-card ul { margin: 0; font-size: .82rem; color: var(--muted); }
        .info-card ul { padding-right: 1.1rem; display: flex; flex-direction: column; gap: .35rem; }
        .sec-pills { display: flex; flex-wrap: wrap; gap: .4rem; margin-top: .4rem; }
        .sec-pill {
            font-size: .74rem;
            background: rgba(15, 23, 42, .65);
            border: 1px solid var(--border);
            color: #cbd5e1;
            padding: .25rem .6rem;
            border-radius: .5rem;
        }
        .sec-pill span { color: var(--green); margin-left: .25rem; }

        .footer {
            text-align: center;
            font-size: .78rem;
            color: var(--muted);
            padding: .85rem;
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: .9rem;
        }
        .toast {
            position: fixed;
            bottom: 1.5rem;
            left: 50%;
            transform: translateX(-50%) translateY(20px);
            background: #0f172a;
            border: 1px solid #475569;
            color: #f8fafc;
            padding: .75rem 1.25rem;
            border-radius: .75rem;
            font-size: .85rem;
            box-shadow: 0 15px 35px rgba(0,0,0,.5);
            opacity: 0;
            pointer-events: none;
            transition: opacity .25s, transform .25s;
            z-index: 100;
        }
        .toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }
        .toast.ok { border-color: rgba(34, 197, 94, .6); color: #bbf7d0; }
        .toast.err { border-color: rgba(239, 68, 68, .6); color: #fecaca; }

        .modal-backdrop {
            position: fixed;
            inset: 0;
            background: rgba(2, 6, 23, .72);
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 1rem;
            z-index: 90;
        }
        .modal {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 1rem;
            padding: 1.5rem;
            max-width: 400px;
            width: 100%;
            box-shadow: 0 25px 50px rgba(0,0,0,.6);
        }
        .modal h3 { margin: 0 0 .5rem; font-size: 1rem; color: #fff; }
        .modal p { margin: 0 0 1.25rem; font-size: .85rem; color: var(--muted); word-break: break-all; }
        .modal-actions { display: flex; justify-content: flex-end; gap: .6rem; }
        .btn-danger {
            background: #dc2626;
            color: #fff;
            border: none;
            border-radius: .6rem;
            padding: .55rem 1rem;
            font-family: inherit;
            font-size: .84rem;
            font-weight: 700;
            cursor: pointer;
        }
        .btn-danger:hover { background: #b91c1c; }

        @media (max-width: 640px) {
            body { padding: 1rem .65rem 2rem; }
            .body-pad, .files-section, .header, .stats-bar { padding-left: 1rem; padding-right: 1rem; }
            .hide-sm { display: none; }
            .search-input { width: 100% !important; }
        }
    </style>
</head>
<body>
    <div class="container">
        <?php if (!$isPasswordProtected): ?>
            <div class="warn-banner">
                <span>⚠️</span>
                <div>
                    <strong>هشدار امنیتی:</strong> رمز عبور دسترسی (<code>ACCESS_PASSWORD</code>) تنظیم نشده است! برای جلوگیری از سوءاستفاده افراد ناشناس، حتماً در ابتدای فایل <code>index.php</code> یک رمز عبور قوی تنظیم کنید.
                </div>
            </div>
        <?php endif; ?>

        <?php if (!function_exists('curl_init')): ?>
            <div class="err-banner">❌ افزونه <strong>PHP cURL</strong> روی این هاست فعال نیست. لطفاً از پنل هاست (Select PHP Version / PHP Extensions) افزونه <code>curl</code> را فعال کنید.</div>
        <?php endif; ?>

        <?php if (!$dirReady): ?>
            <div class="err-banner">❌ پوشه <code>downloads</code> قابل ایجاد یا نوشتن نیست. لطفاً سطح دسترسی (Permission) پوشه اسکریپت را روی <code>755</code> قرار دهید.</div>
        <?php endif; ?>

        <div class="card">
            <div class="header">
                <div class="brand">
                    <h1>🚀 پی‌اچ‌پی دانلود اکسپرس</h1>
                    <p>انتقال مستقیم و امن فایل بین سرورها — بهینه‌سازی شده برای هاست‌های اشتراکی (v4.0)</p>
                </div>
                <div class="header-actions">
                    <span class="badge">🛡️ نسخه ایمن‌شده</span>
                    <?php if ($isPasswordProtected): ?>
                        <form method="post" action="?action=logout" style="margin:0;">
                            <input type="hidden" name="csrf" value="<?php echo htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8'); ?>">
                            <button type="submit" class="btn-logout">خروج</button>
                        </form>
                    <?php endif; ?>
                </div>
            </div>

            <div class="stats-bar">
                <div class="stat-item">
                    <span class="stat-label">فضای آزاد سرور</span>
                    <span class="stat-value" id="statFreeDisk">...</span>
                </div>
                <div class="stat-item">
                    <span class="stat-label">سقف حجم هر فایل</span>
                    <span class="stat-value" id="statMaxSize"><?php echo htmlspecialchars(MAX_FILE_SIZE > 0 ? formatBytes(MAX_FILE_SIZE) : 'نامحدود', ENT_QUOTES, 'UTF-8'); ?></span>
                </div>
                <div class="stat-item">
                    <span class="stat-label">فایل‌های موجود / فضا</span>
                    <span class="stat-value" id="statUsed">...</span>
                </div>
                <div class="stat-item">
                    <span class="stat-label">نسخه PHP</span>
                    <span class="stat-value"><?php echo htmlspecialchars(PHP_VERSION, ENT_QUOTES, 'UTF-8'); ?></span>
                </div>
            </div>

            <div class="body-pad">
                <form id="downloadForm" class="form-grid" autocomplete="off">
                    <div>
                        <label class="field-label" for="urlInput">لینک دانلود مستقیم (HTTP / HTTPS)</label>
                        <input type="url" id="urlInput" required placeholder="https://example.com/archive.zip">
                    </div>
                    <div>
                        <label class="field-label" for="customNameInput">نام دلخواه فایل (اختیاری — در صورت خالی بودن به صورت خودکار تشخیص داده می‌شود)</label>
                        <input type="text" id="customNameInput" placeholder="مثلاً: backup-2026.zip">
                    </div>
                    <div class="btn-row">
                        <button type="submit" id="btnSubmit" class="btn-primary">شروع عملیات انتقال</button>
                        <button type="button" id="btnCancel" class="btn-cancel hidden">لغو دانلود</button>
                    </div>
                </form>

                <div id="progressBox" class="progress-box hidden">
                    <div class="progress-head">
                        <span id="statusText"><span class="status-dot"></span>در حال اتصال...</span>
                        <span id="percentText" style="font-family:monospace;">0%</span>
                    </div>
                    <div class="progress-track">
                        <div id="progressBar" class="progress-fill"></div>
                    </div>
                    <div class="progress-meta">
                        <span id="metaBytes">0 B / ?</span>
                        <span id="metaSpeed">0 B/s</span>
                        <span id="metaEta">ETA: --:--</span>
                    </div>
                </div>
            </div>

            <div class="files-section">
                <div class="files-toolbar">
                    <h2>📂 فایل‌های موجود در سرور</h2>
                    <div class="toolbar-controls">
                        <input type="text" id="searchInput" class="search-input" placeholder="جستجوی فایل...">
                        <button type="button" id="btnRefresh" class="btn-ghost">بروزرسانی لیست</button>
                    </div>
                </div>

                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>نام فایل</th>
                                <th>حجم</th>
                                <th class="hide-sm">تاریخ ذخیره</th>
                                <th style="text-align:center;">عملیات</th>
                            </tr>
                        </thead>
                        <tbody id="fileTableBody"></tbody>
                    </table>
                    <div id="noFilesMsg" class="empty-msg hidden">هیچ فایلی در پوشه دانلود موجود نیست.</div>
                </div>
            </div>
        </div>

        <div class="info-grid">
            <div class="info-card">
                <h3>🛡️ لایه‌های امنیتی فعال</h3>
                <div class="sec-pills">
                    <span class="sec-pill"><span>✓</span>محافظت SSRF + DNS Pinning</span>
                    <span class="sec-pill"><span>✓</span>بررسی ریدایرکت‌ها</span>
                    <span class="sec-pill"><span>✓</span>محافظت CSRF (POST)</span>
                    <span class="sec-pill"><span>✓</span>سرویس‌دهی امن فایل + Resume</span>
                    <span class="sec-pill"><span>✓</span>خنثی‌سازی فایل‌های اجرایی</span>
                    <span class="sec-pill"><span>✓</span>محدودیت نرخ ورود</span>
                </div>
            </div>
            <div class="info-card">
                <h3>⚡ بهینه‌سازی هاست اشتراکی</h3>
                <ul>
                    <li>استریمینگ مستقیم روی دیسک با مصرف رم زیر ۵ مگابایت</li>
                    <li>آزادسازی فوری قفل سشن جهت عدم تداخل درخواست‌ها</li>
                    <li>کنترل فضای خالی دیسک و پاکسازی خودکار فایل‌های نیمه‌کاره</li>
                    <li>بدون وابستگی به CDN جاوااسکریپت (اجرای سریع و آفلاین)</li>
                </ul>
            </div>
        </div>

        <div class="footer">
            پی‌اچ‌پی دانلود اکسپرس — نسخه 4.0.0 | طراحی شده برای عملکرد پایدار و امن در هاست‌های اشتراکی
        </div>
    </div>

    <div id="toast" class="toast" role="status" aria-live="polite"></div>

    <div id="deleteModal" class="modal-backdrop hidden">
        <div class="modal">
            <h3>حذف فایل</h3>
            <p id="deleteModalText"></p>
            <div class="modal-actions">
                <button type="button" id="modalCancel" class="btn-ghost">انصراف</button>
                <button type="button" id="modalConfirm" class="btn-danger">بله، حذف شود</button>
            </div>
        </div>
    </div>

    <script nonce="<?php echo htmlspecialchars($cspNonce, ENT_QUOTES, 'UTF-8'); ?>">
        (function () {
            'use strict';

            const CSRF_TOKEN = <?php echo json_encode($csrfToken, JSON_UNESCAPED_UNICODE); ?>;
            const form = document.getElementById('downloadForm');
            const urlInput = document.getElementById('urlInput');
            const customNameInput = document.getElementById('customNameInput');
            const btnSubmit = document.getElementById('btnSubmit');
            const btnCancel = document.getElementById('btnCancel');
            const btnRefresh = document.getElementById('btnRefresh');
            const searchInput = document.getElementById('searchInput');

            const progressBox = document.getElementById('progressBox');
            const progressBar = document.getElementById('progressBar');
            const statusText = document.getElementById('statusText');
            const percentText = document.getElementById('percentText');
            const metaBytes = document.getElementById('metaBytes');
            const metaSpeed = document.getElementById('metaSpeed');
            const metaEta = document.getElementById('metaEta');

            const tbody = document.getElementById('fileTableBody');
            const noFilesMsg = document.getElementById('noFilesMsg');
            const statFreeDisk = document.getElementById('statFreeDisk');
            const statUsed = document.getElementById('statUsed');

            const toastEl = document.getElementById('toast');
            const deleteModal = document.getElementById('deleteModal');
            const deleteModalText = document.getElementById('deleteModalText');
            const modalCancel = document.getElementById('modalCancel');
            const modalConfirm = document.getElementById('modalConfirm');

            let allFiles = [];
            let activeAbortController = null;
            let pendingDeleteFile = null;
            let toastTimer = null;

            function showToast(msg, type) {
                toastEl.textContent = msg;
                toastEl.className = 'toast show ' + (type || '');
                clearTimeout(toastTimer);
                toastTimer = setTimeout(function () {
                    toastEl.className = 'toast';
                }, 3200);
            }

            function formatEta(sec) {
                if (sec === null || sec === undefined || isNaN(sec)) return 'ETA: --:--';
                const s = Math.max(0, Math.floor(sec));
                const hrs = Math.floor(s / 3600);
                const mins = Math.floor((s % 3600) / 60);
                const secs = s % 60;
                const pad = function (n) { return String(n).padStart(2, '0'); };
                return hrs > 0
                    ? 'ETA: ' + pad(hrs) + ':' + pad(mins) + ':' + pad(secs)
                    : 'ETA: ' + pad(mins) + ':' + pad(secs);
            }

            function setStatusMessage(text, color, showDot) {
                statusText.textContent = '';
                statusText.style.color = color || '#e2e8f0';
                if (showDot) {
                    const dot = document.createElement('span');
                    dot.className = 'status-dot';
                    if (color) dot.style.background = color;
                    statusText.appendChild(dot);
                }
                statusText.appendChild(document.createTextNode(text));
            }

            function createSvgIcon(pathD) {
                const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
                svg.setAttribute('width', '16');
                svg.setAttribute('height', '16');
                svg.setAttribute('viewBox', '0 0 24 24');
                svg.setAttribute('fill', 'none');
                svg.setAttribute('stroke', 'currentColor');
                svg.setAttribute('stroke-width', '2');
                svg.setAttribute('stroke-linecap', 'round');
                svg.setAttribute('stroke-linejoin', 'round');
                const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
                path.setAttribute('d', pathD);
                svg.appendChild(path);
                return svg;
            }

            function renderFiles() {
                const q = searchInput.value.trim().toLowerCase();
                const filtered = q
                    ? allFiles.filter(function (f) { return f.name.toLowerCase().indexOf(q) !== -1; })
                    : allFiles;

                tbody.textContent = '';
                noFilesMsg.classList.toggle('hidden', filtered.length > 0);
                if (filtered.length === 0) {
                    noFilesMsg.textContent = q ? 'فایلی مطابق با جستجو یافت نشد.' : 'هیچ فایلی در پوشه دانلود موجود نیست.';
                    return;
                }

                filtered.forEach(function (file) {
                    const tr = document.createElement('tr');

                    const tdName = document.createElement('td');
                    tdName.className = 'fname-cell';
                    const nameSpan = document.createElement('span');
                    nameSpan.className = 'fname-text';
                    nameSpan.textContent = file.name;
                    nameSpan.title = file.name;
                    tdName.appendChild(nameSpan);

                    const tdSize = document.createElement('td');
                    tdSize.className = 'fsize';
                    tdSize.textContent = file.size;

                    const tdDate = document.createElement('td');
                    tdDate.className = 'hide-sm';
                    const dateSpan = document.createElement('span');
                    dateSpan.className = 'fdate';
                    dateSpan.textContent = file.date;
                    tdDate.appendChild(dateSpan);

                    const tdAct = document.createElement('td');
                    tdAct.className = 'actions-cell';
                    const group = document.createElement('div');
                    group.className = 'act-group';

                    const dlLink = document.createElement('a');
                    dlLink.href = file.url;
                    dlLink.setAttribute('download', file.name);
                    dlLink.className = 'act-btn dl';
                    dlLink.title = 'دانلود فایل';
                    dlLink.appendChild(createSvgIcon('M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4'));

                    const copyBtn = document.createElement('button');
                    copyBtn.type = 'button';
                    copyBtn.className = 'act-btn copy';
                    copyBtn.title = 'کپی لینک دانلود';
                    copyBtn.appendChild(createSvgIcon('M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z'));
                    copyBtn.addEventListener('click', function () {
                        const absUrl = new URL(file.url, window.location.href).href;
                        if (navigator.clipboard && navigator.clipboard.writeText) {
                            navigator.clipboard.writeText(absUrl)
                                .then(function () { showToast('لینک دانلود کپی شد.', 'ok'); })
                                .catch(function () { showToast('امکان کپی خودکار وجود ندارد.', 'err'); });
                        } else {
                            showToast(absUrl, 'ok');
                        }
                    });

                    const delBtn = document.createElement('button');
                    delBtn.type = 'button';
                    delBtn.className = 'act-btn del';
                    delBtn.title = 'حذف فایل';
                    delBtn.appendChild(createSvgIcon('M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16'));
                    delBtn.addEventListener('click', function () {
                        openDeleteModal(file.name);
                    });

                    group.appendChild(dlLink);
                    group.appendChild(copyBtn);
                    group.appendChild(delBtn);
                    tdAct.appendChild(group);

                    tr.appendChild(tdName);
                    tr.appendChild(tdSize);
                    tr.appendChild(tdDate);
                    tr.appendChild(tdAct);
                    tbody.appendChild(tr);
                });
            }

            async function loadFiles() {
                try {
                    const res = await fetch('?action=list', { cache: 'no-store' });
                    if (res.status === 401) {
                        window.location.reload();
                        return;
                    }
                    if (!res.ok) throw new Error('HTTP ' + res.status);
                    const data = await res.json();
                    allFiles = Array.isArray(data.files) ? data.files : [];
                    if (data.stats) {
                        statFreeDisk.textContent = data.stats.free_disk || 'نامشخص';
                        statUsed.textContent = (data.stats.count || 0) + ' فایل (' + (data.stats.used || '0 B') + ')';
                    }
                    renderFiles();
                } catch (err) {
                    showToast('خطا در دریافت لیست فایل‌ها.', 'err');
                }
            }

            function openDeleteModal(filename) {
                pendingDeleteFile = filename;
                deleteModalText.textContent = 'آیا از حذف دائمی فایل «' + filename + '» اطمینان دارید؟';
                deleteModal.classList.remove('hidden');
            }

            function closeDeleteModal() {
                pendingDeleteFile = null;
                deleteModal.classList.add('hidden');
            }

            modalCancel.addEventListener('click', closeDeleteModal);
            deleteModal.addEventListener('click', function (e) {
                if (e.target === deleteModal) closeDeleteModal();
            });

            modalConfirm.addEventListener('click', async function () {
                if (!pendingDeleteFile) return;
                const filename = pendingDeleteFile;
                closeDeleteModal();

                const fd = new FormData();
                fd.append('filename', filename);
                fd.append('csrf', CSRF_TOKEN);

                try {
                    const res = await fetch('?action=delete', {
                        method: 'POST',
                        headers: { 'X-CSRF-Token': CSRF_TOKEN },
                        body: fd
                    });
                    if (res.status === 401) {
                        window.location.reload();
                        return;
                    }
                    const data = await res.json();
                    if (data.status === 'success') {
                        showToast('فایل با موفقیت حذف شد.', 'ok');
                        loadFiles();
                    } else {
                        showToast(data.message || 'خطا در حذف فایل.', 'err');
                    }
                } catch (err) {
                    showToast('خطا در ارتباط با سرور هنگام حذف فایل.', 'err');
                }
            });

            function resetFormState() {
                btnSubmit.disabled = false;
                btnCancel.classList.add('hidden');
                activeAbortController = null;
            }

            btnCancel.addEventListener('click', function () {
                if (activeAbortController) {
                    activeAbortController.abort();
                }
            });

            function handleStreamEvent(ev) {
                if (!ev || typeof ev !== 'object') return;
                if (ev.status === 'init') {
                    setStatusMessage(ev.message || 'در حال اتصال...', '#60a5fa', true);
                } else if (ev.status === 'progress') {
                    progressBar.classList.remove('done', 'error');
                    if (ev.percent === 'Indeterminate') {
                        progressBar.classList.add('indeterminate');
                        percentText.textContent = '...';
                    } else {
                        progressBar.classList.remove('indeterminate');
                        progressBar.style.width = ev.percent + '%';
                        percentText.textContent = ev.percent + '%';
                    }
                    metaBytes.textContent = (ev.downloaded || '0 B') + ' / ' + (ev.total || '?');
                    metaSpeed.textContent = ev.speed || '0 B/s';
                    metaEta.textContent = formatEta(ev.eta);
                    setStatusMessage('در حال دریافت فایل...', '#4ade80', true);
                } else if (ev.status === 'done') {
                    progressBar.classList.remove('indeterminate', 'error');
                    progressBar.classList.add('done');
                    progressBar.style.width = '100%';
                    percentText.textContent = '100%';
                    metaEta.textContent = 'ETA: 00:00';
                    setStatusMessage((ev.message || 'دانلود تکمیل شد.') + (ev.filename ? ' (' + ev.filename + ')' : ''), '#4ade80', false);
                    showToast('فایل با موفقیت ذخیره شد.', 'ok');
                    urlInput.value = '';
                    customNameInput.value = '';
                    loadFiles();
                } else if (ev.status === 'error') {
                    progressBar.classList.remove('indeterminate', 'done');
                    progressBar.classList.add('error');
                    setStatusMessage(ev.message || 'خطا در دانلود.', '#f87171', false);
                    showToast(ev.message || 'خطا در دانلود.', 'err');
                }
            }

            form.addEventListener('submit', async function (e) {
                e.preventDefault();
                const url = urlInput.value.trim();
                if (!url) return;

                progressBox.classList.remove('hidden');
                progressBar.className = 'progress-fill';
                progressBar.style.width = '0%';
                percentText.textContent = '0%';
                metaBytes.textContent = '0 B / ?';
                metaSpeed.textContent = '0 B/s';
                metaEta.textContent = 'ETA: --:--';
                setStatusMessage('در حال ارسال درخواست...', '#60a5fa', true);

                btnSubmit.disabled = true;
                btnCancel.classList.remove('hidden');
                activeAbortController = new AbortController();

                const fd = new FormData();
                fd.append('url', url);
                fd.append('custom_name', customNameInput.value.trim());
                fd.append('csrf', CSRF_TOKEN);

                let sawTerminalEvent = false;

                try {
                    const response = await fetch('?action=download', {
                        method: 'POST',
                        headers: { 'X-CSRF-Token': CSRF_TOKEN },
                        body: fd,
                        signal: activeAbortController.signal
                    });

                    if (response.status === 401) {
                        window.location.reload();
                        return;
                    }

                    if (!response.body || !response.body.getReader) {
                        const text = await response.text();
                        text.split('\n').forEach(function (line) {
                            const t = line.trim();
                            if (!t) return;
                            try {
                                const parsed = JSON.parse(t);
                                if (parsed.status === 'done' || parsed.status === 'error') sawTerminalEvent = true;
                                handleStreamEvent(parsed);
                            } catch (_) {}
                        });
                    } else {
                        const reader = response.body.getReader();
                        const decoder = new TextDecoder('utf-8');
                        let buffer = '';

                        while (true) {
                            const chunk = await reader.read();
                            if (chunk.done) break;
                            buffer += decoder.decode(chunk.value, { stream: true });
                            const lines = buffer.split('\n');
                            buffer = lines.pop() || '';
                            lines.forEach(function (line) {
                                const t = line.trim();
                                if (!t) return;
                                try {
                                    const parsed = JSON.parse(t);
                                    if (parsed.status === 'done' || parsed.status === 'error') sawTerminalEvent = true;
                                    handleStreamEvent(parsed);
                                } catch (_) {}
                            });
                        }
                        if (buffer.trim()) {
                            try {
                                const parsed = JSON.parse(buffer.trim());
                                if (parsed.status === 'done' || parsed.status === 'error') sawTerminalEvent = true;
                                handleStreamEvent(parsed);
                            } catch (_) {}
                        }
                    }

                    if (!sawTerminalEvent) {
                        progressBar.classList.add('error');
                        setStatusMessage('ارتباط پیش از تکمیل قطع شد (ممکن است محدودیت زمانی هاست فعال شده باشد).', '#fbbf24', false);
                        loadFiles();
                    }
                } catch (err) {
                    if (err && err.name === 'AbortError') {
                        progressBar.classList.remove('indeterminate');
                        progressBar.classList.add('error');
                        setStatusMessage('دانلود توسط کاربر لغو شد.', '#fbbf24', false);
                        showToast('عملیات دانلود لغو شد.', '');
                    } else {
                        progressBar.classList.add('error');
                        setStatusMessage('قطع ارتباط با سرور.', '#f87171', false);
                        showToast('خطا در ارتباط با سرور.', 'err');
                    }
                    loadFiles();
                } finally {
                    resetFormState();
                }
            });

            btnRefresh.addEventListener('click', loadFiles);
            searchInput.addEventListener('input', renderFiles);
            document.addEventListener('DOMContentLoaded', loadFiles);
        })();
    </script>
</body>
</html>
