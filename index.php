<?php

    // =====================================================================
    //  SETTINGS
    //  Edit the values below, or put only the keys you want to change in a
    //  config.php next to this file:   <?php return ['brand' => 'MyVPN'];
    //  config.php wins over these defaults, so replacing index.php with a
    //  newer version never loses your settings.
    // =====================================================================
    $CONFIG = [
        'base_url'          => 'https://login.masteryxlog.space:443', // panel: scheme + host + port, no path, no trailing /
        'brand'             => 'XpnTeam',     // header, tab title and installed-app name
        'support_id'        => 'XpnAdmin',    // Telegram username for support, without @
        'support_from'      => 9,             // support opens at this hour (0-23)
        'support_to'        => 24,            // support closes at this hour (1-24)
        'support_tz'        => 'Asia/Tehran', // time zone of those hours
        'default_theme'     => 'yalda',       // first visit: mono | violet | green | yellow | purple | xmas | yalda
        'default_mode'      => 'dark',        // first visit: dark | light
        'font_dir'          => 'fonts',       // folder (next to this file, or an absolute path) holding YekanBakh-*.woff2; empty folder = Vazirmatn
        'font_weight'       => 'bold',        // Yekan Bakh cuts: bold = the heaviest (body in Bold, titles in Black/ExtraBlack) | normal
        'plan_duration_days' => 0,           // plan length in days, for the reminder's time bar; 0 = read the start from the panel
        'allowed_paths'     => ['/sub/'],     // only paths starting with one of these are served; [] = every path
        'rate_limit'        => 120,           // max requests per minute from one IP; 0 = no limit
        'behind_cloudflare' => false,         // true only if the site is really behind Cloudflare (reads CF-Connecting-IP)
    ];

    // Requests without a User-Agent are sent back to the home page
    if (empty($_SERVER['HTTP_USER_AGENT'])) {
        header('Location: /');
        exit();
    }

    // str_contains / str_starts_with need PHP 8.0+
    if (!function_exists('str_contains')) {
        die('Please upgrade your PHP version to 8.0 or above');
    }

    $configFile = __DIR__ . '/config.php';
    if (is_file($configFile)) {
        $override = include $configFile;
        if (is_array($override)) {
            $CONFIG = array_merge($CONFIG, $override);
        }
    }

    // ------------------------------------------------------------------
    // Security: safe headers on every response, then method, path and rate checks
    // ------------------------------------------------------------------
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');      // the URL carries the user's token: never send it to other sites
    header('X-Robots-Tag: noindex, nofollow');   // keep subscription pages out of search engines

    function deny(int $code, string $msg): void
    {
        http_response_code($code);
        header('Content-Type: text/plain; charset=UTF-8');
        header('Cache-Control: no-store');
        echo $msg;
        exit();
    }

    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    if ($method !== 'GET' && $method !== 'HEAD') {
        header('Allow: GET, HEAD');
        deny(405, 'Method Not Allowed');
    }

    // reject empty, relative, "..", "//", backslash and control-character paths
    $path = explode('?', (string) ($_SERVER['REQUEST_URI'] ?? '/'), 2)[0];
    if ($path === '' || $path[0] !== '/'
        || preg_match('~(^|/)\.{1,2}(/|$)|//|\\\\|[\x00-\x1f\x7f]~', rawurldecode($path))) {
        deny(400, 'Bad Request');
    }

    $allowedPaths = array_filter((array) $CONFIG['allowed_paths'], 'strlen');
    if ($allowedPaths) {
        $pathOk = false;
        foreach ($allowedPaths as $prefix) {
            if (str_starts_with($path, (string) $prefix)) {
                $pathOk = true;
                break;
            }
        }
        if (!$pathOk) {
            deny(404, 'Not Found');
        }
    }

    function clientIp(bool $behindCloudflare): string
    {
        $cf = $_SERVER['HTTP_CF_CONNECTING_IP'] ?? '';
        if ($behindCloudflare && filter_var($cf, FILTER_VALIDATE_IP)) {
            return $cf;
        }
        return (string) ($_SERVER['REMOTE_ADDR'] ?? '');
    }

    // One-minute window per IP, stored in the system temp folder.
    // Any storage problem lets the request through rather than locking users out.
    function overRateLimit(int $limit, string $ip): bool
    {
        if ($limit <= 0 || $ip === '') {
            return false;
        }
        $dir = rtrim(sys_get_temp_dir(), '/\\') . '/xpn-rate';
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            return false;
        }
        $fh = @fopen($dir . '/' . sha1($ip), 'c+');
        if (!$fh) {
            return false;
        }
        $now = time();
        flock($fh, LOCK_EX);
        [$start, $count] = array_map('intval', explode(':', (string) stream_get_contents($fh)) + [0, 0]);
        if ($now - $start >= 60) {
            $start = $now;
            $count = 0;
        }
        $count++;
        ftruncate($fh, 0);
        rewind($fh);
        fwrite($fh, $start . ':' . $count);
        flock($fh, LOCK_UN);
        fclose($fh);
        if (mt_rand(1, 200) === 1) { // now and then, forget visitors not seen for an hour
            foreach ((array) glob($dir . '/*') as $old) {
                if (@filemtime($old) < $now - 3600) {
                    @unlink($old);
                }
            }
        }
        return $count > $limit;
    }

    if (overRateLimit((int) $CONFIG['rate_limit'], clientIp((bool) $CONFIG['behind_cloudflare']))) {
        header('Retry-After: 60');
        deny(429, 'Too Many Requests');
    }

    $themes   = ['mono', 'violet', 'green', 'yellow', 'purple', 'xmas', 'yalda'];
    $theme    = in_array($CONFIG['default_theme'], $themes, true) ? $CONFIG['default_theme'] : 'mono';
    $mode     = $CONFIG['default_mode'] === 'light' ? 'light' : 'dark';
    $brand    = (string) $CONFIG['brand'];
    $pagePath = rtrim((string) preg_replace('~/info/?$~', '', $path), '/');
    $etag     = 'xpn-' . dechex((int) @filemtime(__FILE__)) . '-' . dechex((int) @filesize(__FILE__))
              . '-' . dechex((int) @filemtime($configFile));

    // ------------------------------------------------------------------
    // Installable app (PWA): manifest, service worker and icons, all served from this file
    // ------------------------------------------------------------------
    $iconUrl  = ($pagePath === '' ? '/' : $pagePath) . '?xpn=icon&v=' . substr(sha1($etag), 0, 8) . '&s='; // versioned, so a new logo is never stuck in a cache
    $appFile = $_GET['xpn'] ?? null;

    // ------------------------------------------------------------------
    // Persian font: Yekan Bakh is commercial, so it is not bundled. Put your licensed
    // YekanBakh-<Cut>.woff2 files in font_dir and the page serves and uses them;
    // without them it falls back to Vazirmatn from Google Fonts.
    // ------------------------------------------------------------------
    $fontCuts = ['Thin' => 100, 'Light' => 300, 'Regular' => 400, 'SemiBold' => 600,
                 'Bold' => 700, 'ExtraBold' => 800, 'Black' => 900, 'ExtraBlack' => 950];
    $fontDir  = (string) $CONFIG['font_dir'];
    if ($fontDir !== '' && $fontDir[0] !== '/' && !preg_match('~^[A-Za-z]:[\\/]~', $fontDir)) {
        $fontDir = __DIR__ . '/' . $fontDir;
    }
    $fontFiles = [];
    foreach ($fontCuts as $cut => $w) {
        foreach (['woff2', 'woff'] as $ext) {
            $f = $fontDir . '/YekanBakh-' . $cut . '.' . $ext;
            if ($fontDir !== '' && is_file($f)) {
                $fontFiles[$cut] = [$f, $ext];
                break;
            }
        }
    }
    if ($appFile === 'font') {
        [$f, $ext] = $fontFiles[$_GET['f'] ?? ''] ?? [null, null];
        if ($f === null) {
            deny(404, 'Not Found');
        }
        header('Content-Type: font/' . $ext);
        header('Cache-Control: public, max-age=31536000, immutable'); // the URL carries the file's version
        header('Access-Control-Allow-Origin: *');
        readfile($f);
        exit();
    }
    // CSS weight bands -> the cut drawn for them. "bold" moves every band to a heavier cut.
    $fontBands = $CONFIG['font_weight'] === 'normal'
        ? [[1, 349, 'Light'], [350, 499, 'Regular'], [500, 649, 'SemiBold'], [650, 749, 'Bold'], [750, 849, 'ExtraBold'], [850, 1000, 'Black']]
        : [[1, 499, 'Bold'], [500, 649, 'ExtraBold'], [650, 749, 'Black'], [750, 1000, 'ExtraBlack']];
    $fontCss = '';
    $fontPreload = null;
    if ($fontFiles) {
        $fontUrl = ($pagePath === '' ? '/' : $pagePath) . '?xpn=font&f=';
        foreach ($fontBands as [$lo, $hi, $want]) {
            // nearest cut that exists, preferring heavier on a tie
            $best = null;
            foreach ($fontFiles as $cut => $_) {
                $d = abs($fontCuts[$cut] - $fontCuts[$want]) - ($fontCuts[$cut] > $fontCuts[$want] ? .5 : 0);
                if ($best === null || $d < $best[1]) {
                    $best = [$cut, $d];
                }
            }
            [$f, $ext] = $fontFiles[$best[0]];
            $src = $fontUrl . $best[0] . '&v=' . substr(sha1($best[0] . filemtime($f) . filesize($f)), 0, 8);
            $fontPreload ??= [$src, $ext];
            // inside <style> nothing is HTML-decoded: percent-encode anything that could end the url() or the tag
            $src = preg_replace_callback('~[^A-Za-z0-9/_.\~=&?%-]~', fn($m) => rawurlencode($m[0]), $src);
            $fontCss .= "@font-face{font-family:'Yekan Bakh';font-style:normal;font-weight:$lo $hi;font-display:swap;src:url('$src') format('$ext')}";
        }
    }
    if ($appFile === 'manifest') {
        $bgs = ['dark'  => ['mono' => '#000000', 'violet' => '#03024E', 'green' => '#2d531a', 'yellow' => '#120a02', 'purple' => '#320850', 'xmas' => '#04100c', 'yalda' => '#13050f'],
                'light' => ['mono' => '#ffffff', 'violet' => '#eef2ff', 'green' => '#f1f6ec', 'yellow' => '#fff8eb', 'purple' => '#f6effc', 'xmas' => '#f6f3ec', 'yalda' => '#fdf6ee']];
        $start = $pagePath === '' ? '/' : $pagePath;
        header('Content-Type: application/manifest+json; charset=UTF-8');
        header('Cache-Control: no-cache');
        echo json_encode([
            'id'               => $start,
            'name'             => $brand,
            'short_name'       => $brand,
            'start_url'        => $start,
            'scope'            => $start,
            'display'          => 'standalone',
            'lang'             => 'fa',
            'dir'              => 'rtl',
            'background_color' => $bgs[$mode][$theme],
            'theme_color'      => $bgs[$mode][$theme],
            'icons'            => [
                ['src' => $iconUrl . '192', 'sizes' => '192x192', 'type' => 'image/png', 'purpose' => 'any'],
                ['src' => $iconUrl . '512', 'sizes' => '512x512', 'type' => 'image/webp', 'purpose' => 'any'],
                ['src' => $iconUrl . 'm512', 'sizes' => '512x512', 'type' => 'image/webp', 'purpose' => 'maskable'],
            ],
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        exit();
    }
    if ($appFile === 'icon') {
        // brand logo: 192 = app/home-screen icon and favicon, 512 = large icon, m512 = maskable (logo inside the safe zone),
        // mark = the logo without its blue square, shown in the header on a tile that follows the theme
        $icons = [
            '192'  => ['image/png',  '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'],
            '512'  => ['image/webp', 'UklGRj41AABXRUJQVlA4IDI1AADwIQGdASoAAgACPjEYikQiIaEko3F5CJAGCWdu3O9sc9lljeLkumqyueUVTAa7XnOaXfzktnc67/eP1p/vn/W/3P1yYd+b/eD+r/9T/Ld4OgT0y9sPwP9x/bz/A////8d7b9M/8z3AP4P/Ff7//XP8R/wf8H////v4ZfMB/WP6l/wP777wn9V/2f9u9zX+Y/vv+39wD+pf2L77u8V9AD+lf3f1cv9L/6P9B++n0Zfs7/5f81+//0Lfy/+y/838/+4A9ADtA//n/oPTt8H/0v8B+WP9w94/xj2dvaT+2dhuJx8X+9P5H/C/uj+XfRH+S/yH/U9Qv8P/lH9+/sP7N/lV9QjQH3J9Sz2/+l/3b+8/uR/gvixnDeFP8/7gH62f7P+1/jdzplAD+ef1n/rf1T8cPpi/k/+r/h/8x+0vuA/Nf8B/1v8J/pfkL/kv9Q/2H90/ez/Of///2/c77L/2p9ln9Xv/YLfqi7azoLU3DA3hVMeBbNt6FWL1rNlP++LQPEtt8QxHQy7RDeYCH0/xrFYkppk/E0yoCqq8rr9W1xByXkGpV2f8TK3tNDViUlDdkcU2IidLbMQfIf91IdYOSr4wReNlOgG6IW/ArNSaiD3ffjw5cjDXMDDk4CxgdOw9NOZwfWDbcjHUS1NpaD+ArBsmt2mW9uYyxQlQTd8KJK9WLdM32nVjbwv3NPS0NN3yKHzDIVY4uc4UIWlFk3fHNIvXM1oRQ2hsiX2Z0I9dEbHNHMyZqD0SbZcnRa5Nl7nlcL8iW+aTqtDvh8DsdbySeD/jyDznycPCXtlOIDJ1RTIYCgHVi9CAB4EZsNdhltl7VAUarSQACJo5EZXXrtbsEMjymrpdFInkeIdIB5rHi5a19O/+LNSnMZKl9wtPBxcWdyLPFFMUHH/G13UanM8QOh9wwIufW4ULGGv3gMjxxqYHDpLv+GqnX5ZsamZmsxfizekcu9eIR7zDpk3iQaZOURLYsHRqvf7T1DE7bStc5Hk3hSS6RbDVoB77XF4YCAk5+ffVkPcDGFo7irMs8jVH+mr78U7SHT/5CsGAWSBb99aGN7DDOSpeCnqdpywKoa5TCMiK4F1Fmhem9Qj/SPCctgxvV5Geki3a7wZhPwSJ8Z8s+X3qu1umPHd8QFXPCht4vmpyBn9c5xZuAn/5d3lk1rlOCWnlG45etkDQ7uHZ3ySU2FBmBjGchxOyMUNg1atCXI3WvqJ+9ZPhe0+dXTN3LnwIWXJMb0mYtFMOJkEjBO6NzG6n+xqI1uk3WqQhlL/2RzBHYdka9DrYVRIRcerknZ5Gzr9sncCZy67iBaShx1Cm1XfTsr2eUjcnJM/3ymG0u1dn25xroBXnwbszTlpW5lpdphm5TZNOsu5myKHinrbbKECufk+bAxy8s+B7TJSaqHCWk9z8pHG9CvCQslFB3OrP3Iv4mVVAH5OWDnRi0W8gJxLdnk4DxF7nlj+jfsc2AN/G8OMh9IkETm0oSGlSSWT/DO23sP5lddOyWo8vI9GEKYjdPeaDE8mbTRX/XSBt/pPJnTHQIQdcD6Pgrx8ppM3+uariFwh5T4JumYg+aBGbx4lhlPhC0B05sAF4iq4EAL6kwiYhdsSEpmIh36RzvLSNHVPZvkBsEJ/NkH2WUk6svQEQ2XhT/YvwycUXpcHP3uqVn5PlqwZ1mNYuwPbUKCLM92sTjFhoW3kz9OxUTy9h4HxCaONpkqi6RqmwRES2VO9iBijHkpQz8vFsRk+4O8SmIz2hCLNn9d7Z/8y/uRnghLmqQBX3LDbBWTHxh4etqSlrEfeZTc4zrVkc7PFxCsYiPinGaqIgxPOliKzdUaX31ZTm8lAIqgEIkJIlf/x34x+KuT3uYv/7Yfb/MKrmXAgll/htpJdRLSUufpisDMLD90Ba2i+ZoFFhndCd0ctsg+jfjYT8dNe0dnwpHs1JrR3vEJkAFxQutVhma1eB4vQp/CidjslWyhFRn3IDQNyQ6pGrzmi1HYJ4JWqr5WoiU1uXPuMV2ZHFhBET5V4n37b88O98pirPFn227jIQuC8shTeMbha/DQDzn8d6TpVZaR0wWjRbOat8vqPHqlDyR7iS5sHS+zTFTraIU6Z7abolZzP/TzmzJdOW2cUGaNm4eRrIjqhubrO/AZ5l9sqDwdCrg1yoX8KgovpCrPTIf7WLrfjUcxuJ0Vo6oFmJa67lLaCiE0Hzqp/SQCpwEbScoZLyfUULMAzln/ryr9pQ4Rd+QeE71c3TY+Jjw1mDw+36u+2iQHx5Bbw0AjJLuyU3Q+GMO7l7QpCMRCJ59VtAa2ACiqNeN/tsjjJWPrhborDnxIMu34T56FRYWMWtD6JdcYvbhNs8h4CsVu/+OM8kb1pmhUL3CsXMIg2kh6+1qM5ahgCvYebJq2E0QiGnfpkdQhSahtAtD1wahOxJkL3FwGDTGU5joTulPzVpSZLkLX6NThIN3qpKEnLN/8yCJf+pWWr5bqVWEW/z1tNhwN10RY5v32zVSPD82C/0CzWIoy7eynLv1/BCj7F5xLCNWjESP2ETNl4vQsttWIdDTiOtAtY/bKyB3apIfwqYE85unbO1lsmGH2mhEHHdOoeKOeRbXdRcSpBMpw/OWf8Yn/sIU9cB+4w9FHTRCVwfXWDGStnnRksRg5MSbBELYY3lAyWFiegDW4g+j1iwYDwJgJS4fVEmnNCxb4wkjzG8GqkHleTQmIQtmVZ8+HIwFJAp/c7d94dft480kRkFHLaNk6JQEWpj/pK1jLDxOYKI+fgOzbT8+7fLbH1CimKdfE2xar7VE9b7CugMSk3Y+eMJXRsiZqh+1OyMsQuarHbUa41OWwf++sFW8EEaKBlr3LK9zuxpz+ok8HIqFN4ki3EWp3/HsV+8fHykhw4YpgKSVzG9Owt/ZzchLntiSTdWR4K6q0Uxq2x8YqsMDrf4e9frqziKSRxg8114lEIRZpFe1PK8/6Z/AdmYW6Ymumjpqiy23m5gvnb51MGPCYwlJy+lOejnx4p4K8KyjM12j338wcXrO7vIllfuQCd8KKFsrCZcD09UV6tS+SeIwREjWOoepERPenBdrt1/4WaImlZQrU3+mJEecmqqwhF9TI9zK2AA/vCLcH//XfWI86tfB3P/asK36eq2Qylho+SRglkZyTPE+5k5p5zTP5Q12QIv9/5o/S+yJboEHP+t/YLhuQa7FyAE/R2qOFszl/1W+u9kbh1dam/ci0K2Q4nca6Grb/fZOvwt8kwo66PjjN97ardTsRYi9lTJVNzzNwXZ/8fPIn5/XOD4BKrUYRBCrYectHXTsZ5945oXSAKW0qNxlpW9TOAjQt6tchEp80I7/31V+cpCt1BB0AgmAIFVA6JEq416xUmYVd4GGu34hLUV2USkMG0UkrVp0r7uBFM5IOoedqKnRRHzkqCMvFWZ/Yqw2AVgZ+XtLEeNoRLcUD9gAds+Gt5JK8EeMf4w5VH3qyDMP+W17GjkhMTj+hrCiFQkPtEk/CW9ZlxRtKQwRMyXnUQNbAhSPFTozbIomNIZHt1Ul+nUbUDX0H7hfNYaaQjhnEGOtLnvGpP+55sylgeOO8cYUorrFQfMQMDdRGUD6Si6asvr4T6V2fPKYmFcyHXueQUhBffiHbXogZT0O8bo4mPuFU1p94ZjxsZ9fHafjHVxeM+krLP+7xykjqQQstx02FQtN2V6JR8OS3Q//byk2ZzALVb5eVXR8Qw8X8P8v0xXgy7RZmwfMbF7QxkVmgOyWO1ms/tevtf9F9augWYHjaQSf9rGy+wjSSrZ9LtF/1b3HHDjFpm/UAMcuNhBygjDiHwE9lPOoHDMXv9FbMYOkzOy+2Bb0F/opQ+aSlJX5xuvuooZy5U+pWRHgKH7WmpzLm5gtuOjO6qHAAzE98jmZZx6/jBcP4nZ4y8Lxivpmja0uzYBri7Mi2Mw9PR7NiSaKL/beKgOtgUYhPXr8xLJhWvrHw/dTFd+t8+aYCZuTwVLX8Tv245M0qJEsMk7YDLvokgCoqyk3BYuCvb2Jo2UvEi4mbPIQ1FiAoUmcqYJ32LiORoRYeUGROAY0K5QtUwQYt1aWRUx1MSRWx5Q6Er1xCAN5/Xp5VdriAMMygYKCje/8vxvrB8mct4dejbiRmzj39P2UDl97MsJ4soZwXAnggcxo7BzpgdnxfyZnFnPMbIJLAHQ4AVkmiCv0ebqPvhTY4VaLUEny3hc2t3fM25YA3/2sUYP2+jBWCrGc+Ly7EwH/XtWVL/ickJK7oNYzZMWVUFJQHV7ncNXVM0Yzhj3kaw3TyPHUJlk+MWO01bBRA1zFi2dkC4buunruDcVa8J2hrGPYLficd7eAhmBTnFi9YylxT/jTllxTM7wdIwgb+E3AMaCH+W9mMDg6a+/L16wifJ+u26LW7Am7yMwv9bjYMBbiD7Xf70nA3Fiqf9kCJIVT7jJi8//3YoVN1j1YhliWne4zWlSHCXMsaHISQSWCKhk+ZAjZzFhNt8nLAdPsqmYPTWVvEmabP0DaiUuXNG+2bG18jPgMpKKBVangRGd4lucTMz64Gh6MeWLpRicrBfZuv9SJNK2uMPSUkJ4I2Dnd/Ip7ucN9Q9317KmLuPUwJTGVd4ChKPSSt9QrTNP/h/6LRKFfIirFMWGOs2vqzcHx2RVPVQh40lXzsCJ7LSHwvpLel1elsUfYXsH9t6quhCY9Lq8+iq713+g5UqPBfuI2rWsVK4KGNfCj5pTy2liWOC6H9yuopti1uY8uGvHe3Q32SYz/JP0L3Ml/7WhcTyKOW0Ha6HOFP3HyLGRVn5a9Kn8dg6v6yMbYwYAoFO2qWVv0Sv8709wbnKunlPidOE4oiQqp/KPovfenXSF/8548oLRHgsuNn9VuQk+uGAarutDfjseBH8nOHB3anqUbBpBV+0PdbHi+pZQb721snV5sHkFL64ULr2YR8g9vBNaKn3ukOQUPaq9/Hcu11yzBiovgv3WYAZloyjezGGsLTcq7ItozWUPbZe1QzwCzuN9yuxJn0QfFIhqSS+LwuVpQrUsrRJ5Rc5w/b8r4SkRRgk8A8IvAbDNBMG23fhENI1ed4A6r4IB4+yLXCdBGYBonCi8gXNCt5fPcUCuK+krZwBelmpFFDGkLpIC4eov2JLBvUGFblwpkMsHB+VnXjOCf5aw72SX8I3GeiXHA9Oxfpfao8IE4GBBDQcPYdcHzJpomZMhxIV0M5BlcSRm6NLJzfYeOvXWfE+FqpE/uCyWtGCd3ImixJMnf6Xv4bY5W9iU6Lto86JmUwdHoAoDKjMksvm6seyVOsyu9QZedmIpinlgApYY3L9kmg4vVaJC2t+3gYW/nQR28nZEHgPIyiP/AXpQHa/esWnJD/57SOE7MU6UkTPS5LkpWWUqKAYEFrEse3fpbssVyW6dryKzOTLj5svCUETRibXqQvFMG5wEOhZJvZexyBhL05Q4lTKIY+6czZk0LCwoJ9u2Yt45moUbDNORqHAkdFUiWkB8T5WZTRDi6mTepg1XsXPCCJZOKdlC/3CiKtHU5VGKLXCYn+TBv+ZU+g4qNBsbSprio7fdAhbLIyoixTt2w0K8X5jTWmUBb8Jz02GNyZUSO0kUAQDKfhJVYw+20+KylUlhTn1ZwhBB7Ksza3b46f3mx7yWzfKvBnq7TcOX//IwB12LaVLfvuKLhTYQUYfvjrd6twG8aOU+nQbXrcRhWJ0iuCpUiff1vMGJ5Kxwcqtr+odBP+hjK9vbR0ppZNYcuhnXBraQrkAD/waGAwRHGloMAAdzgRon4srvByZZZWlA4fPO9NN5j2Q4Jvh+Dzsn4HCigCPuOeYNIsSqxAqKacnPI2bd5Ly1epCLFrzm52sxynTIJMRl7ju4RCaMIGEUqEamtWd0fTyjWip1XVhAQKkqqtp7WFUO8t6EwcFyhKWbSCpt32ZJOQR3Q48/LZk0oB/1jvY7NcfclaYA4f8nfVS6ilw4sPeNHm/CXr2zu1s3yI95pbddqwS3Pj4sYBuDWlnnuuVLZ6VwJCLtJzNDdWzHtw7eKTVJuRiK4faY625i3FqqJRaYuSP5xEKXyE1umlsgyQH1mWXvKQN7iHm7yQzMRifjuBefTqoKzf+L8Hr9fqwC13JbbaNN4MKD/Q0GmOzHrJq4F6BrDFritxa3NaIakTXQzbNRfd6Q9hDaoO5DYJchya4f/r9sKasUQuVMFm0FGUeVPvFAeIttPzA1lMzOsYpSZ5WAjGhZBd0M4Xw99dgUUuyVUVlYanYLAxCuXfljA0EQDFrsgYROM4Be9OLPAMZikizPHgTcpQm2OwecH1J6bXmze/ZzhVEStVUFhqAroL2vkUJ2kwLTZM5zwiAetqGBMtqPKEEVGBX/ReWRlL3I6MTwck4BfIqhP3CiU1sNKUAnYDr6NEkZFX3Qk2uaxkhk1tqnHqwHeoK2Fm+EVwH62HPgM6nO9Z3Uz6aT3gC+/h5O74rgWhP+w1kbPhSD/+pwgfZXoJ2826hA72/DXAMG3DMl8H/U2F6nd/eUDk2DApnHpa8T8LlQVVDjC2gECvVBccpAIxuAsTKvwcqFpp/yHULCWzvKjAiZDv6kT5Fn5Mx5lURpXEpZIo4C0wB9VGBqdXEJwfoKeCPu5FBFtVemZlhtw8pS2bo5a5AS1kE1yvQKEPAEO+emhc/PwWMFQeHBaE/ywLd+sYEba8Dd+WjVeuUn9Tt6UxbvDTpnAg+89r+ebPkOdOJUTXgGiOYyio7PB8xDOmAQsHvBtLTVH/tmgWuK7TuSCJ8wvntAWef82Y/IKM0QJLh7yg4mGu8KZOijE/T9shBFEJJh/h8t+uEhhjj39l1kZLUeFmbafM+Twv/mjmoqP4GuR4k431QdiGYywXpa1NP4bTUWXOfALNuzZj9ColXBlx1+c3nlb1rOzAQoevuUGfu4fOynyFJSJUm4GhCt5w5W59Gd3Fo8/BlDnKi64OLmDVsKU72vxpZXo+Yy+PxfPBNN4lRcGsxTaRewoGuy5w84YlT/bv9/hqR+8jc74vtpIy0Ba7upHux/LwjjcwST23c45LCBDqfAg5ATx5PhPiLO/ugrkufhWCxYMomNyYltAQlFBgiGxRA+kGvCJFMqJaiBE01jjA31vgJjlp9rwpEoK4JYJoP5m5qvb8+jaCeDjT3OHszKiVhbQ5bRDf3WFotk9GVmFkjvz1e7LO0Snt6qZPCPzgPNwaLyiTkeSRMsrwVYsa+DVRxB5E5fyxVCqae/BvvbFJmUWTPNQlKyI3HhlKJANgD6VMWoEkYMYMZJ5k6yxT6JkIjpOp5dIs9SSZ2giC67BgrfOYtDukv0hDKdNFiD6B2hyt57ZbIqve5lx6J4CP63yHk7mHtc/H1QTlD1pxBw+SRp+KYH6IH2vXz5Al7GYf/njMF3oOaUJ3aSj4XMLn5hcMl4WtUwC636wrjQ4Wp9UaPznY5221chBJJUhHpI/7IKDP7ZvPGGkRxH7mQ5dN16r/4ZRSl/LGx8cq8peKEy9zz2ddQRyFgOr402QECiow2yceZUMhEXFm+973qGULzHltGmfGPtvgDjJ8+BXmGuFwscNmfdnc+56nKKRAjZmRI+L+vnos5XcRbVVG76ntW9od/5wr0K+Rt8f3oMC0y4Jr4sqTKTQc63+W+bXtZAFZuUVqotGjbhSITOl+5Es7/QV3uSezyHTe5iTk0uaJUuKaJYAPXDzM8cTRkF6DkefF0ZJt8Zz7xPha7EoOGYpogYhhMjqpk16x0OFEGjrAIeY8kPeWJ2e11adwzH1F8b75J6MDcAryeBuS29GejzR3rcNg4RT3Tm5qVnNZeNmnchvKe/mXzcrOtOLYfPrXN7n6ClK2o70J1H5Z9dxol7H5Bz6tBlF/Zv5zQ1JxCF2eq50mZ9Td6vlSLmkp/2mIWUKVVGhWCATnZr/xCCXBdH3woxF9/engTJla4kI7ifCu20f0BOzzcFSQpGOuNstLFlgKdJ/Eh1vRzvqqioFFyh4zSWjMPDB3fQ0hdfQuTZUVQ6XSQLyvgZL9vqY2lKFqoT9VF9jK5uGx1YmxDKZ7pEPnuA5spgwvF+u5FJZk9asrmcqzbKj0O9zgKJcFmKV6Hwchtmd1J/DmcXNQXDprPqokHQYRaeQFvHtq4e4xYRcHASoJ5UfhGoj67Lv+YC9KV7A2SV9VpDhHto3txmNax90ASEVJVzbH0/Q6wgSk4IiTv0ZrWQyOdJGOT9gKiuAAAI7rojYo2sVICOQsDjv1C6u4pWOXHytv8sz150uhPhP09orqRu2PAATIS61p/yUztmi0I3BUFRyKvLXTVFEReN5ZgC1Jfvx/aTpL+OKMZmkRdOttFMmwq2ii5L6feWtJ3k2RidxORsRVUqn1UXTho700BU8allpXyJqVgCikhLaRb3Le0Scof9d2SXuCA8+Vv4mrgYnVBs6Yf7r05rq0AuKTemEnUzidZgg3U5v36DsySFzN9hEjVRwZLWnE3qvpo3CgeMOY86VJRaa1IVLnf3yI57NgPRCr3Wd6G7Cnbyhybn59w+ltZ3XBlnkAcR1rMAYcCkbg7esRV31doeXvqeq9Z7yMeKjgMP4+xyrar+po9SOWyx8W91cblWxDLzboEpfjWF/kP8QdHCHeCjHtgMdJ0/8XqXXCyJwHbxOpJgfzkUMsGciuzzOxKljyi2xXuw9wNUrkthQvpJhe+Pj4CIWoOc+hOd0GDlHt4X2oYi3jSmEhPXZxQoZEhpou4dmwiJonv87nXiUiLd8xhWtEuFHy1JQubY57a1oAlg1KLEkAmBEdR3J8TfZku/1iFZD72jUE7tzb/ez1PkT0c6Nr6RoTHUpdcdY0nOkYN8DVEMsjo7P+J5U0WJPvO3l2oPrwOvzXJMRI+Ittwb7BJRrMN5lFebh4/wM+Una1y1wUh9c9Qh36QKBfW8mxnkNkbs84ITasPl8vYImeJ7fKjxiBo3OHxyVrUYqAW7QD03d3vriOzKxVeGypn4lXeOLw36vW6TA1X51TquDHTq3JdyoODnvlaXnxBlrkTCyXgnhsECzeRgZdMuaD18xZQSiFbeK97b9xxf6dCNHzX8DLs3iUTrFFslZYsMvCRiImqbv4el1fVPUhNJD8lwc7IeuGxpdCwdr6kUJNxA8rcNaH9dq2N6cqlckH+L6GqhMus95nfETN2HfwjbS6NvRh3yPGJWe/UhQVXiq72re1Hc0uotPnm/VtP5zpmmt83gSeZS94iyFtKCmFz94l7MKgJ7a/JR/pB+ns9NRJO6CPgazPKRDL7ktY8Ua38+YbqsVPtgV3x7BnYeMZ6MTpnsuUqkhSRLuK4xqEiApj6aW1qDxvCoX9aIf1/O6GI3h8S0KK3XwxdsRmiwNbXpTf2FGPe4jzuyy4uf+Woja3udpI9brE6cNaU5JpnwNmKnuU9B6ONZ2xoxbJdaVGs1Yw3YT9ktYrNkHaNGDKEyfTfmNxuQEuz4P2fteb5hhj+Mks4ai35i8V9R/Pf/DouGP2bJZpDVuzxgn9/3o9TNu7bZEE0/fyI5HcPXtE4lldvCtSlU84G9a+5d+me9guHqrr6gAblkqYVJHpsQA2O2TwOIVvr6FGqB+DLZECahIArc5cPHf7FogpkDP3JHHovyMwQuz5XVpWPbFz9SqidcIzOjkwAJEBlHmlMKT5eNACVycaC1ixQqcsSackg6qRRIDIrCBGE55mAj4RmJGRrEK+mPx38JQ1VeuVftJsPNVRKtQr0b/Ji8BBhzKsw/YEI0LIijINinnff4NmL2IHACI70IHU2hKQqVh5aDmGYAZ4uekyPrO6TBapL5qN0UK1xjxJjfUltxzhnPgdz5hoL7Wm0a4PALESqJVLV1Kkkd+rQa0/zxsl6PhYCFzardxnA4Lt3i0e5btPuRTrJVZxdpj0zq2ZK8UQQS4PGsULyYmHz5DlUd8BVtJLsh58KIPa4oLzvUyhKpHr/2DBJDagOybcN2wPTGx+x2f22O7o+E0+XnJHd5+KJNkCYT3PW6lpgZhG0sjQx5A//+z6BEhiz1t2+hyQPtSW+oL0jGy/HMfcFlemGwFMUrKXmC7sMU7tjj8oLQXpT/tAUWEtaXy3hlx4bXdBxnUquZwO8JJvUPQ0/2Dx3Jf9qJ5djvk+3EAwvNFZU8OmtPkof6KP73+Xj6fHqLrKwDLlSIzO0Crq29sl2euY2Wy6+PY9Lkm73xdnzfz74pBVB+Sudld9hvYhMKd8AoamKw3tx11Z5qHi3EgH4Jsn9sPtHhvzj/IqqQv2uEDMfpFwNr1KPoUHrLuv91Guv34KPlksQ4PmBkBwiMolmjslIXuk/j9db1LWHCaMpMziHSdkyKa04iZeOq4Wl8ZsZcjREyLYfbff72pa8Qb1KQC5rOYIgQRw/fPH7YyaCcpjPBVw8XbPRVgrIUxWLZub9Qxsfyht+otPly0OgG0qvVjeujyRZeQb8fo++DzFmHiNR89DIiu48P7kmTxx84nyrNARATY+J2cEWHA8F8+ZDC3OJ2dGIRhIzLpa8A7NJ7IGu50KFQ5oS8mNDJt1RLM5pz6HPdVfeV0V+fGN68zNWzMUr5Th4FanKhlN6n6gqQ8FcQYnTv4h3j07X6HrqmJTOdlMpn96HAeEjiR2A/0xZYp7kD5eyhaSiQP4zJN8Wfb23JGnR1IgzGxJtT7/E0CV5TF177M/prXhudT//aMEdQIU43N6elm3WMV21IyhzoqbLgr7yP7QD0CizBq42oEQYluTqFsEtV6yWVQNjmfY4HUseudWbGItpi+aiKpa8SG9Aymj7i0cKlWSEwD78jfdzVjhEXFfjPKBXN0UQVTQ0JxVtW9Jr4JXPyNPBs+wGeYq00mGZhRno6HRlwLkTG+ZZSKyHbq1Ly6oT8xCjLrGcEpHQIGeo0RNAsltDBA9TMYk9dliA8LY8+/dZlkthAzW4aHL6UYHWqmYd/UfSv4xcKbB1PPXw0ke0DpNPXlP8FoWEd2QzAy54qPoDUKFs0VGYBUedVG+S5ncQVfRbH0c4ItMvY2yMNpfLmcfjhgl8jYvcD/Ix/x6bjHz/Gth/e5dZnNet2M4igVCm6nBakCuN4dwQIRSE7pSmNO/jmXc2JwCwJtghFKKHfEVBTS5ipLraSHn364sqVc2DAa1GYUKl3VQ8T4M2sWxK5NZXA99tp8FBKhqEeo47VTv29vNO/dWVB8SNJubWY6LkRyKOcTQpwd4T+GHc05GPzRzAHngQwlptmwpofONBYEH9MlmWl9j5Lgvsu2M+3spCRs92tZN3vuwt5x3V4ELn1rht5XerErg5/i+re4Z7o1bVHgzjw3Ro3mnKCSOxJfrhPlPaIZyehUblXRM6on9YPmi8+n5e5N4U2HK+jnbKAtGbx3bmSkdbCznr5M+RGIQ2J9tLwWlqtBumSvixKx8EVeyrtA7hqOGTl+0yGA8DdhHU9Bht5nwY3Ih5+ecoBmewGUMovPZXTTcABEBgY+7ja2t4+ZreFfqc8b952azqxmJFfHeBbUrnQElWqRdAtlXmWRZoKOfTeCT1XGt/3BwdgPDAAxNhx1v0v5+tH7gTivQ39sIsJRGYQwq1mS3IUKS21P+sJNDqYs3XX9bs7o2s0uFVXpG3/JoZkwhwDrl4JjvAGrvxs5OJz9Pm2B4e0wnlm34DdzSJ0bl8bNfHb+c6UxxOxN47/UlEyEdQS7DqVP7xRof+RrbqViE0ugDnFZwRzoxXGzResXV4wqHcsd5qepNNlKTuPImrD9LONbfTAszZz0zDGok0/uAiwfF6i8fiAbOfKhR02ZoNr++cDueMFzgRbkL37OZyKlW7UiKHdvJskRBzUXK78FU/6CJ2psl3m6M9NDcdFWMP3Xx/5yIiDaAx7XiIi0mb3nioWcyZweWWfRZRCL9SLtYw6mtHXtI94lgflNEZupHRQAA+rSB+eiasaiOX/B3ei+6f8hujUJLETXov9FyyxeuaSjC8aXrmrXtU93aPqK6hyaytwgL0LWWMo3EHJiBGoUlczC/4BHquzOCldqzXmAuBI59BTqkHP7IaGAEOI89IpKEYVAsb+SH457ggZ3byjMcm99VIAWBbDuNl0Pk0odpoVnTYidFWxLzqnmVpRFPDEBbS2dtbstGSRUyokCv4dO9QkJXv1mceaJZ72XmvgfejZ3xkiXvuSquYI7lUMe2470bS8lWb5CqXlmYthRc/Pf+lobELC/OipkMfy0BjjsQpnclmEXibN//eZ4onrzG/Ll0bYhhuwtj/lVuRY8n/WsAAAAbnsq5nBwZ6s6Ih1cCp1jRIS8EjUgkQ7PE8f7kd4KNIQGblIlyfWDHRKDiYCR/Yu+ZEY1KmxpBu4Q49odn03TCfA8orL5IZb9xU7L+1/nXT26TPlgkCQhW9mZAUBQYTZ1XNJVKwypco2tQ4rtLqzkc9WyJXyTPCvF2P+oX7V7G6wp5xDTlOfHcW1j5UwAzru7n2LjxWXKuqSo4Ue3j08IoANv9pRSaoM24uDhl9KhOTcZW+5ADln15rYSms4UrbfTjDj9FVCbvY8pMwuxfLmcTr/+uik3fafikbRIH0gWFLiXNzURPpmZsv5FUcE3w+gwWyqsBzGKFm0CdSyf7zsAxO0OqJ6/D4A0N8M+XlAsrZfEdI7By+VaqyWTQTsMXcTX1CRpdPd5u5my98Omj0RD/+sIQe18GQ2d8HIjK7wRssLbocPmZ6ZvOfiKELM9a+fgZttWZcZZhrJ03Vmsrrb0h4WFA4NFj6JuvonJtDv0OGQS+wUCgf+M15R6ohwlCKQrufagpCLSGdoBTyK2A4PQ2dZ4bWDrkqU87ZabRIAER7EVtaycoSDb8PXIFCm172kU3qQlbcql00XmbV3AIrgh1aEMgRwhHNTzgb7mRz0PbcLCanWHYAEQvQnl1MUa+ov4aavKdIv3WftDoG3ZG2SxjeDp7a3XN5GRQpVSc76ZN1AxULMcerXzPmHa1co8BSg7Tl0vFriR1aDzOuNo9Vys0zu5OaY2DGjxR2y7qbKUvsYOfRInGDgxredwSgWCzbsjD4q297a400GkJb9qiEE2sFoBUr8SIotEUgW/CmKVsqSiGkl9AdRgCqgpSyw6ED229nwo+lS4OkaCwUfXNmgI8yiIytmzXBVu3GE56DzpKHBIfo657D9rMUaC/ntuJT+Rq0t/5o0kYOLeiqd6MIIkAMxB4qO1xFb1QpIliaqzLocjLR4SuGYujScf1YXMd3UM1zrOV9B9p01ZlwG3qctXUJeOk34RQLJ9msZ0vPmZP3YoRB+s0yLmkHUd5AwUYjZkmIsXYQwyHuRI1BZAJ26isnTCAtZ+tSXDMTx5RZ0qPeTIkS55roZWXEXs/Q0A5/FmPwh58F2NC0nVbzm/NwOHXax0vL/NaweAKitxQmZPsZgenIkR/975M7Xt9Ult5PlIGZhLRXRxsAI7mqSrgCnfkUAxi8qjV3cR6HKiZz5WgfKRAgkM6DYIh/PKXDooy+Zvx52uT4ZmL39jM1EuRXyq4xiimNkWs5Q9ySg79QuR4H1w6rAwazDVyifsMdk2kBvAVIBHOkOrrYYUabp1MZcMO4Og7iQPGs88HcZr8pkDUo2qtDjtnssYY2hxbEH4xLDVsOH6iVoYHYcq+Ufo+usv8Id8dg4GoVhHUl7ebqgX2iJvl1HCuNjpC5UjHg/pQKgkNFqKkZBqTx7c7YX++u0Y/CYw8On7myIaHFjqJSy5Us0DABloYIbkZHWG+XMG3YMErzUFGfPhAbqzH/fEwSVsLc08n7OrAawi/+3A20JD6zrJ/rdW5lLmKQv+GoBOKsSwO8aVnj0MF56o8X3Hax35j7RCHD6HhI2kmpX/ddg4Uh8IztYwsv55FUULz6ua1hVniyet6PLhPPu5NX7dq6S9shaI7ujuHfWjQHx8Ljg23tYXcD6hpogB4Thy3wNP3JieFmV6ZxxGDoigyv5u30Y+UGUIQ2gCjgOnS025WBe+hkOeBDLc2NJEWt4u9aMssXfAou9dJd8YE6lGcCItSal2LM+fAjDirYhXGlTsK239fPmAUnRv+1NO1ZqBvkV8h8JF6TKOUkR5Y/CI7oR+E651ckNODinII6Aw0YEVhw8tilq8DmjUyWM0rADMxKcA/5Oiu6S0qNASWT4i5XDReBaDu6gBdFf6fv/s4xzSRhR57Z+TjasA22HfqchB8KqrhPMUZ0T4XU8T1SBOyHd/Xq6ETzaCn8eJ8rqv1Wvch7Q5OcaZnzzgnqa5dYA2EjhzGyM8Tp0jX25htYBvtH5o8nXpTxihN8y4QD6MhJh4cx+viohfR6yBLvbPJ95zoZoDcSFL0EDXVEiHkPKwawcgmNAc8KVbVZOOaaeVItfn5uT8QP47KIZuC7PBlH3OzJp17KNivL0UQ0169RF115q11SluEaXMk2zLd2PYrIK4W1+97lu7e80Ne9gdAbEGKQO5OOdaMpMg0NexZWkwlrFLv5vnSwRN9G9SFlH0BThUhE8Z0WoKe5AJNbZfNNKOenRUbp+Jiv/DFb8opZU5u0wGeEhT5nxW5rOCrFpjTVW/p2T/yipMGtneSNem0INhKDe8crsjbO6JPMzbH3uOP221IUEMBs02ggdjAdySlkRVx3LMh7ryXmQdyZ41kAvzqunW+sdy+cmMCHiikXNN+Ja+qRnEf3hJd8si8giZYNmZszcxLLqzpI1ZrxWNVe7XxicC9ajMIgVwWa0QdxX3b5mOJF7CoVHtzeoxjmOeCjxSIX7ZnztxLMBNq2X/8KMh3PJalPS6hQ627WR9Okx4ftq42zmbDF+9jLG3fPooSFeSUkvS/XrN1yS0FpGQPSLiyTT3bHhzKi7HkCV74DDxBqBfznNrhN5yG/LI8qOPN3neT2V33Hl97dmunnto41l7uVr2tgKdMOFavevfM1i/3EDiVAXxLvsmlUuFduQYcET7xDcGN6JUGjNOY+42QXD4Nh+hDCoS0YrE/DWiFJ3mdqsXtQDJnwEwE39/8Az+ye4fKcJF+rfjtfIlclm2vRc89wnpk2cblu42bbCSmUZNkrOHGLrP2los4fHtQWqeZg4U24uMffgZPKiePl6Xq2SGYtVlpvlGR7rgF/ADgoDhZ0ohZprNYvqnZwMbnzrHQRZXiozDjaZ1dSngAOdr0s1YEgNlp8Epz2Jq0jFDxhXw9Qqs+MMDS/P5aTC2cHL4jb7Hq9Shqo2ZGeg4FCfch6XXOrk7lLVENNZm+FRiYJwgNUvzQ0zlmqSz1wjRa/Wo0jrZNMdCxFQszZeTfBRd+eCJ3hULv2FTeOJQgKBQ1keNFdZWn+aTmLGTEGovYh/uxPU1kXFWO/1Ym2khh02cDdRHFpMugv3zQma7iEACIeXyiLwn/XIMszL5oaPTAvdHlELQurzaxZYpwfkY4h9q/Dl9iIIjcAkjHaNSp5JjJWUNv0bus5ObFfpvsbgkxjrdfkKRJBYTB20H4h0jCD1Cu/hivfEB9w2LnYyGwZQ8dVSOYeq8FCNJ5aYplDrNBn8653Rp4IAKRBVJ8QcVqLbkS/Lr9T5U+6MSIqt9tM70WlDwBDv5trcq0Ukh5PvUbusVNUDDG8JS5KgwZistsIAyKilobdkvoZZzk2aVwiHlXmw0GENhbUTtbKlzVzKszWEUIaZ92drstb/TUXHWe3tmSAOpbuTVE3EMqgL3oy5Rg7jfMqq5hgcpa8NGm3LBQrb7WN/ZkstS5Gj6raffYe8qJ6UwogPoX8wEa57w/9pLut0TOJLElOekX1buGGfXTCZv4l+kubkWFQarW1XOSrJDTZhkC6PiORK/N0/pJBStsCJZ5SYdjvsPsbHWF2pzhMAWSYAily6S1r4Ax/HO//bAUV26oyM29QVj8tQLFl1MdflL5XA1vERs2Ue3qZrurqEp5TH/nSkTFmNsmU/epfwcIr/FB+UDU9WInxLoMlPxB3E62N9kI8U6GeCY9Jo0HQI9cp4dxsBjhQBBcL0e7/cCa8h8smi28g2VopusLGuioj8+qqI/CM9JzUNOmbhWyMxYohTNzvi3QMsz2dnPw+a9Ouhgd/q5MpAgKCq5iDpFx1GTdu81JESdfiIWFnhEVyz52OK5y9NDiPlv8B2977mWwbCxJe0C2ZfBiGaXCPASB4ncaLO128VPMf5rHyAqr3ThdrVFcjgMhG10U28aqVDsYordEqTOG6zNj6pS8w2xnl/v1JXv08ld3umvksaDFZ5ga58MgbXWlDTqV4P/TpPKABkuIXLX6ybG6qlbdCQ0pyVbX8ApVcefTZGXSAA8HXtjpbVVwVhylQBPrT9hroTKpser0FV7EWtWVk0BoaoBrQFlz1OAgEOJenA+h1IeH8cApFoBEz//vX98BI0DmoJEVuDHba1WLV66n8bpD4HWWlZUi5Q06B1CgUbjDi21OTBdH567j+zWCugE3P22/R+TSYavcXrG937EUmB1H1rT/Dpp7En6oWGv9l/cnq+xyeOZK2+5ljGpkgDFsMI26Qx3sIzRXy9tRjxq0qv78mZZgeFZl07aE9EK3R9hrevEg6koFaWZBRqr3uxN7J7OLlJR5/5tkeGROTJMKAcSzyne8XUSIMrQ45nYGoIJcrK4YcpEZCdGRvsAARTF8aFem6p82xTkTSMlTVupURD4/7XbUQwm4UAPR3h9QdLNv3Ege8Xupfykc/6TezsGIhFxsUdQOrnpFYvD6iBsa6dj9WGXr7K0AIXdmJPVcWXiMrKcOkt3vMps7LQiz9a8+vZ2mtr4Q8J/zEOilFblZHEH6sQKOACDQkISb8jkpjRAgEhXsgy2SL5erUJlF87IoR/FMBbcabVNisUXL6tTrBWnpDQGEk7DPurkUWrCgfPN2HhwpeR4rr14vGx7kRHntulQVnl91elqRsZ5uso4bmnyu8JV+h9a872VvA3aP+G6LNwDaJ6inGpkSme6KlzpyetORE5kfAzWwNJveVyUbe8WAtLvUme4PHobN79ao9DzT+6dj3a5Jv4s4G/39l9FyQ81jf/JO55N5obXzOVymfmDpO/aQ7CTFBEisB1fMXJ3Ll59paWJC624+mgU70s4xTqWjKjo3IjqAM0EOikTeN4E7HNgXX9bf+nWf1FZPHDgpkHZwAOeCaqAMTo0xyWvA49VM2UfFW49VXNaVsS3n4tl13ltKx0hYY7/o3CLYdU938CEiFpkWAIcdv5GyXGcaAz5YZ8qrDbhSpzDFEWDtDJvVYynTKQAdAqJ+2D93hFXVetd2u4latEiArmgFl4kedI6tGT/DHfpfRVu9ZRDhVACnDfdqIb2O84rv42XZyN3n2br5DXMJ1jbl7k/QfdhuA2k78Gy4WEkplo2EHqm5ynobhbqUYuPJbZ4+luH1nCKjkFBm4G4qXGkj+NYz8ZiQ7ufDi3ZMn049+07CjUMVLsUb+xdOWcSk/ls+hhENYuXpzMD5VXr9OEXKeIfbveP9dCH4g3pyBMDGsbor3wVdTZ0m/N+nvbUHGjvf8F44artNCKN4FC69toBS2dXV0YyrF1KZ+IDKdZpol0zuTOFOz35qVo8W9ugHQv+xb0JSt/Qiwc1gtCwGARX6yu8KWDZLnrUAwExbhYiWcDU/IjubIBuvF1CGcIHhy0l+c9nNnNtsaGhHgs7UNyV0FJZjiCNYqD6wueN5S/1rmgutKzeoCz8Fo0VYvNTe2T/YA59C9pxMb9WVc2vTQkQ0a+ylvdAnfVbg70xzNvE+1fgxm3XlColPC0hy9KqKat21IE8oB6xtr2PSUKACQYjzqhvVlbVO3xy1je1a/q8ZjkhPG/hxY7CTElsg/0evaoJcimuc/fNUkKIhy75GrZXVR3j4ySBlMVMbbE7wOZWRi95+FzqQi6zKOfVwmR3ZuUj1UG4Uw+/uL+Cb8kE2sHcpJt+p3fP2NoAH8ZCBtZLc02ETlE3zQasgtwBC9HrK0XMpFiMbPzBQ5Nn4pxQsCfDGW+Pau4i8gVlrrcNl6uiX/YQwxb8dxYjuaw4cBqilwRkD7LinQT+1O2qqGjXU3lnZxfR0f1+YAuGmkCXCb6hV7p3xPY2DAqUX8GX5jwjzW7GZiNVuZ7RgPj+Zzu/ZrDLmwbppR0MF2+kL4cT5EUsvCp8nPwMKlWtAe8LRuEQrFzj8X060dAcFzRTuBgIhZmGNcIsdCopfHlhs8F14jx63K1LyBTK6ObFuWLGzMxyI6HRvYgwCPWAtO/azpoGtQ54AAA'],
            'm512' => ['image/webp', 'UklGRiotAABXRUJQVlA4IB4tAABw7gCdASoAAgACPjEYi0QiIaEjIrNIyGAGCWdu2UExbjb8E8p4E+DdNWq245yfeGf/DdFPLf/90o2wUi/0sxD9C+ob8lNxC63+NP9Z/a77XODfKnvH3X/qn/N/yuZUeK/mn+H/sf7l/3T///Vj9gPZn92/uAfwv+Kf4f+uf3z/g/23/////wofuL6gP1C/2f+F/ej5uP7l6n/7n/nf9p7gH9T/qvWJft37Af81/xfq5/6T/0/5/9//ov/Zb/0/5L9//oa/nH9u/5/5//IB6AHoAeZ/4D/+v9L6i/hP+d/k/yu+U/xv6z+7flL/cOyREj+Q/fX8x/fP3M/Nb2rfF/gHfiX8m/uP5Qf3j90folaP+4HqNe6P0P/Hf2L92f775MHqH4gH6v/6vjTKAH5L/8n9691r+V/5n+P/N/26fm/+B/5f+F+A7+U/0//Yf3n98f8//////9x3s8/a/2SP10/7Qje8y9cqlWbEEe1IsMJQLKLn1C3R7Uiw4d9ygKvyltvzgUkYWvDXCThlODAornn/dU8/durxqUUkEgz44fxXfDEypY2VSXCoEJQ9FBCwhVqF4c2l/LPahC4x+ZfkJSb/554oHl1hU226SEM+CAE6Avc7hb2+PiwVBILrC14LrCpD3Lu0zPTzCo/VDM67/SuGohTTJHbFhqmKn3RcSz5FSFho/PPIGthb5DkCYEJqU6hUEXfn8aW0EQTCCqmb0IQXbLLGJfCm77mO56ccMDJgtGu0FKTosV8vAc7OI4iSjZO6UxQQrcsftdVH5xkIdjON63hXv6uio8Z9g4U8Kd6Y0TQxgHEW5btIF+vH6Q9hMOZYLkfX7ki5j8GBHrC0bNjYwarU0ltSmw1nL9KlaftI6WrXOKJt0HWEtK2p9q+KfedMPWnwL0Lb+JQm5LBCaVLx85QGGU0pMfOw/FP1QxSRcLELTfAivr0MQXD7Z1poL7cS5Ta/TAiYuKtQTCEGetXxyySnnYYcNQp3cyukV0q8TCLr7Ayt0ikxQQvL1BvCFJ5C3TtYkXDoPmsw4JaeosEPaKwuwec5wQGk5wHJgO0HBe9zbYXem+HinXFjViFzMhIMOtuVx8cufFR+evZUhW4oIIK0p0K7WuxCCpYOpe9Ip1pIhZqArSRs8+x8u8h5aStl7l5m9etl5b1BjuX5ZPItIU9M355/+RBcVUd9gODF6+g+Qp5bn+cfxLxV5nhRAipS5GLLxguGvGJa5liUgV5Tn2uzrwpXvN8RB36DGDA2GZyZ1AHNnsN54qNK8MaJzTTBFrPEFqMKkDmxb9aolH9t9GNIcqglFHbC+oczL/uXvBoE2Qn4Ths4rNCKx25yZH6oP+OUmrWI+mBNag0F9Uog6jOvgm6GCRE/qovbtad0WluoJ8YW0GqNwCqrdfO4aEw3erZvZPpjOVa9neybe+S6u9a0M5TVyGrgjsqseirfdRQB4hF6MUKT1oFBCODf3ylen9KeTxF5SQaSj3/T27xcscUONkyRdqldf+TdyudnoWMsjHau0wBatE0/z9ILdjnB18nVVg71E5Vq+5zNS6GCGKLrK85XWSu67h0t9HP9CnYeTl0OL6Lxe+M6A2luYlDvVFbJPulq9vnRW8ytYqXzg4rolcPzj6LcOQJomOacf3x86nwkBeCY80fsNuUT83JHoZmwBvA9oQKJAMZn6zUH358THcKgUQ3TBpfynbBFf2CG90AZPbmQf/KOi0Z45+1abXQ2fbYo4IbvU3aUk5XIsj33t835y5PLrfgPX9GZpc6YUt/lPOdhCDvIIjqIoQ3iEquPGNAFH0KSnNRrIqXF3ZkTb/3mDIKdNEBrhnW/1wC6axuOuDL3IAp60I7KJUghLnqG1C7L7Flioe3BWNH6oYWvBcBcuMU6n97y+EjAQX3DuoSoar6foRlKDbN3cPhkI9BsWUbtSSYhR8xHB57Tr5DJJPcUG8QlkklgqSmTY91asUXqHyK4IFKliN/aOi5SJFrsMdEvCrE3vd/qFckgJj+K1TEH5gmjsa0yQUGGqaqdGf4mXVXIf9oXmi/r7j7W/hF0qPD+SUMGwY2hZ0DC3tlfirR8Ec/wDMU+tgg+T5fV2sKzL4B1JmHGa3PK3jqMe/CalWYTgE9Kg0+mnycJg3TSrNxWBgnqXL/SLRD8jGJf1O/M18FVmGoitkELZYL6BXuiIk+gHW3eRcn4rvVsnkPy7qPrPJOBbkXbQbrb1nE/esC2lLYeQxIxxNglRgZdP4VWVRcEh4j+ZEQwiy7LJP4r54wDp98v3WFvcCnqp/Hh7g60MlCa5kd8svUWyz+pWUSSHHNoJ/iqZ3zWwe8+ZuvkLrJ/gMa7/6n9ivJNpyV2oHboAMNgusKZoLrGLmUO5YGQO6EnD1gecCfZVQ1gp9B25IIpp5IPYxtCC7qS4qZuSIF0LliBxU5R3DGrgsddnMVUu5x3UETaxVvBwSGmbUVqclkC9VXVBBdYW3FiTv4reLxu9D+QIVE1hiGuRBdswxuXBxU15NzjxQQXVH9FcGYEapH0weSzYt+eeKECCawteC6wdH55/dH5oAD+79+Therdf1br+rdM132bjGzgzDyUpmcK5kM9aicrIA/6rMGhl4N16mUeXLaCiCsLNTVpg++6JI8CgwYOuLyGzuSXkSLL/DQ4HeaiOBPxTuig5nVbQq1S4aiKutE4WpJDQv7sQ+Z8fvbUN0EGLrlHKwFms01bo+mQvFMEzcOVNuUdrnTuJd1OQa7ahXWk6JmidDBh+lalzw8t0LaUobqO+NHk4AIWmnRY0q4yi7cPyaOfOh8ytPfX17WbMTj1nlehrRKyJIV5awKKCZVeEaqeg22zfkP6xFn/zIHpbIYm01WoqxTS0lQcR3DftEkMjeiSd9fOPzuOvpwTFG2ep0QOSxPVnhWZXvsILPDLIcK7Y5QyEe42Zu4AAGOxc71IFqN7OW8gC+o8hzedWYiWxSEJqqf9WqaREyVemmpPVm7Q67EHmiInCeAIADeZPCekXWnRQyV0yphI6o4xYsxTAYtETKYBNpTAQPRkkQ2gqxndwnzBmer1egy7CzlBy42qfH/tO5xNr0iGQaDLSQRHEjw9QXpLIBjhhbPTTX61ajeycPFRHTVMsvWGM+BX1Oumy+DWMzL/Zf0mZl3HQ88FBrqAgikyLvMwbw4kBTRp10lGqBvTn2ag6ZH+l6CUzvA/cXw6QbYLgQVTtW34X0YmAbtVrRIW1kekpTw84jBNfZvWJ57MI2DvBfSjUOGNG4M7s2O4o4lxvMsPe0LSzd6pG538QFlIf55fSX1Z2GgymS3jtrmxGO2jjl9d4nmFbENacM16wczvqefcQfoenf9Ju+m3VyiFSp68Ea9sXbegCTVhisaCurBewZq4TIsxwcMCDGoy1dyqgPubnf3FrKvFkwjFb/E6M/MPu+e8YKlyTA0ws5sa7IA4GkJ7puh+1yoCbJdgP3iLmkW0WIwSmnOX68sIv4ATkV6TNPP1BzMWE+l2A5Ur7ABWNGls993aUBN9NAMZwr9gJh6YglryyBhbQYTBY86RK7dGiwqU3qTdJAe1aWK7bUU1qnP0I9dPL74bi5Y6uyac3OYxKz3LNZ99WF6m3xJCSQho+IIyAb440jRI5ndElV4IMyxyfU1KT0dCFkBRRAJoZBrW4q4Toycv4lbT2eU3RlQdJT43KlTF/Zog7dJTrKXBg0yHLjUd2+cd1GaCkCWrtUI/IqMtBcfLfC6pTTvhxKZaoHgoNcwhJ/S+eL9zbkwaZGKp3+Z+FjKgbz1tyUCmbgEmIBB0P28bMiXwayHicMPKGEp9y6DqmMCCCIorgasxyluceiFPqCPfJ8xtqKMD3MwRb+GWYOrSfA2cWpBq/D9yzwxbz15AjkrC+Ujn5SFkJa8Qx+kYOJNG+NVn+jIp2jT8iMSefCQ9I6JabDMkwg+ZAbEDYRNOUojKuy0M5Mv6CNhyd5yzqHOvwrUjZ6AFHK/9Pk914Q/rBN1e4lZDY2p+mawvYAkpwxC/fmsxUZ2ReqtH/NNYeopjoNCLNdr+vrFmw7WNceyzIqzXKTjD48wdlqQKM8ih3dE+VX0NZctSXzT4g3xcfI7cmk9KZ6IBOFCcx6+Bbpoz9d+D0k1QteM5Eob1eFtU9XDN/roi0aWvYhstKJ16M7ytQme/23O7X5EAvL2QEvLlc6JWDrXgo1woCBFxINaylDqPgiWoDtZuOB4YaFe9i09F0ITM6GBrBEAwzAPOE9+DoUIPNgkQY/HCkAA5Glnlm/pWFja/gFUJUBgtgjMSr3ATDJLGYksdwxMlUXbd1CvHP5LK9wsKs8L98z6gpwkbZQX44pzN0h8bPUhwlegUxPpuaid08ywc65LDHZ+Y+hi2f+9aOXKLWaZXxBIeZJ5VbO7X5C1sHqp5C4umAtIWg/793BBmoHX2tAPgU+LuZZweveWGfwC+FhYPJ4PdF7y4J9QHx+AOhy7nqFbxzy1SIgprOX8OPjALJw1Wjd1JCHB63kXLnxbRAdG9mERHCvTeXXwUvfxf0HdaeR3/zWXEdAt9Kp7moLaWBnVyuPlw0/62FS4Q+GFYrAScLeKNp0RhuVTJB52T+W4HmuQMbqOo9nKveg+IpZ1s97f56VlcMidcjQP13dFm1DGRIdGg3qvfs9mHK3p4HaXrC/wyDwTariuNtEvNORMJDsMLku2dG778+50EpBKKuQJzmntJyMe7P4+NWHqOLH0C1UipR/CM8xsGRALOSfUby8BWiRP9deJ+B8Tou/KkUaYAdxdY1+lBbVzVDHq7nBtgDPEGY4SUZEp871235NNeJuxBfov9aZVxdZHQDlfwOxSIvCkEDWwiZqW3ZAJ2VzK/1D4Wjqm7bHYEU3gF/cYTceDPVnX+x2pnKPa2GwLpTV2edX18py96jx5Cw1WnTby8rLwuuHgGv93ugtayNbWTSODuZhqp8g2cflTXw7u+GOsKv6AvDgMH//nImpN/+Lc6/SnaxBZvJxRP/8gIdONr9ShjVIq7WQs+A2/MBspASAb1e+OyRHLjtvjxXLodUAfpUlp/DZjKUqN9P1pfQ2w836f1T4v2nopIl2zpLa5P9yd4sQoUJX5cSJ6zIeuYfW4KrF3kFqhf6YhgLx07yxzMMDQIIfrMTzMFmlUOYP1OxcCCeXp6vKwet1vzuLJpUrGWra6JaWwVJ4b6e/B8jujQnHvzoryW8xzOku2CsIEGVe22SBJn/fVSHx8KvkTajrGl0LZtsLW0vJNgNwbDcKSSTY/sMOvkqKL5jc0U9XOckGSHU3/LxM6EaBQAxeLSKwFmNuki19tiRbsovxY2nPcKWAF+vPwzGomEf1/wpUMBuIAxSp+PSMAuE3g2dOwnJAbAgPglLktJ/yrSRn6VbE0sC1v/+mAhkO6wBX85WUACuZrsMEjhU787dTy3V6ozzYxywc68OGs+gJX8ahwYUXN+RPDPlfeqGUwB3ZHCcMQICLXFxMfa22ov/Gb9yKO1u+vLR8+d21jm4RJHVWcFh8PtI8PV3o6Pq6pYqu3kEFL+xQwiFYYqDIhMr+ESnyk+OuKT6cqKw0Zi08Enb+rR4cZr74sdV/rhhCwTuEc3OLsgF9uoUDEZHFWGF5cpn/6dlym38qvFCQAqRuLOtJR94fd3g54234ZvMYgRUAamB129R2huw90nyUWkUbstd5hJw2Xj7l0144fYmVv6gseQgn/9tJ9hAbYZrwOqqBYAdocO4nJbhHF0A4nIS2JXPi8DA68xjR4NZv+1KkjwqJbx3idrUbYIhSQw51z+4wf0lKsi2YnLGEIuEkcFZ0fya01q1uIvcrZEXlWRmZtsoUvDeHvev1gQtP4ppiBxQgmaaL6CQj1YWmdpGnIgqpOmskJVflFTA13EGchFasw9F+np2uUJBFyHKQ03rABCXPthzzuCcieNyTwoYORmdZDzbM1s/BkhPUMPIvYz6PjPxOCHZJ6D27pcv1RmQfH2h5vw09cjNt9orBrjGeuhgt8L/TVkcfN7MhBuxMzhSyVitwe4U/g8U0Xh2nK52oYCdjo0IC5CfLucFOkYmVvpM9liFlV1xg3AspDWpwGnX+GQbXHLqLhA9yzZzdtB1Ki9Qs8+skOkQtj2pH7e5tP79XZIwiHo+fc0IGLuoQS+Rl1QLL+KXmdSmhY5bLSzFqcNaixEJfBVXQ7ASllK3TFLI+/edqAk8kTsUx6IAutVKjsNgT4Xo9OqfMY/NxTt/G7/JeFGvea3E7zdkcMiBi7G5JBEo/TP05bV5LU2cTf1/CBF2fqHKpD8D6GauVsGD745kF/oIMUbkXLa2/P7fVGvv2tqnFD/d+aCjxT7CWUVrc7Wev7M4Chs3Hxgh6xWgmph5HOTXc+07B0znTi7f7lMJnjhlqrk04bfWouHgST1RDMJG5AaMSqmEYQjEz/xYGN+TWnRlUcXGtvMSaBMfBXskuuDfbIc28Wfc8R8vmqqF9pKw4pMA2PG2YjQPp2A9VqAL4bG6pJyzyZSNimn7dMPLlhjyHrGrbJTiblmg4QqTPDXkN/vwfK+e6//tMg+J98ki9TQcaPIIz/PfRR0Sk/hxd6htbA7WVBAN/PPYOZj2Ky6+5pBKUPnMW7XKCSWdRTMo8gGB8UBvV6UYFg/f8ER0Llv//kaYwt5n+Jh9NuJ3voPzZWdrltmiIl9khQIwmemnw453/VAsXOtkbizHC8TKpYcLfyPrWm2pYoL0IqOR/hIVkpviIiRUuCcZoPZI5nUBX1qVLaCeedsz5QK3/DpDeeuxYQqdNcbjp6Ksrt8o0RaPvNqjEhBfSqgi8FzqD/FJCsLLj/9Vcebu0RoNwx8B784S2IwRXfr1vsqHfKjsG3C/8tTDsPrYliCOTBr4U/2gLBmEUmyG7HmSXXSDrnr2B3pRTzqNsHUt9SJlaopYy5yNbfKDko358AkCLw+BbWn9MtNJKW121QDjWxubRhIUGYmQa+WahTF0lvHTpcKFbfi0CEGFMd/MPuCg6t6B1aEKvYSKJFxuaLKcHLDV+8g+9ez8eNoplQAB8qf4m1RKw1qpWizjLkih52JnB2XCE3VfR+HJMNbA7U/4ziI+K86TV0+hqyEqzr2DjtGrVC8E3wvW3pG0GijlBJ/ZYi3vPkjd/Bl3qXCwWB8kb5k9RX9tl9ky4Md/5nvbqdOTQJVt9rUu+R90xcGuGuOl7Dn6whR9tHiz5NNudBtIGxMxASO6hV1COq2cIPZQnIImhXiL56syRmbhLQtGueGZ0bhZ9l7lFD7Yl/SBD8R+CS03j6z4yxCR0hk/0hAImYaLmCYzFB4iqBd6DN23Eq2GAb54jCtcdW5vmLjMurlQ7liCMldQ2GaQeYrdA4J7xeNUC2nOPX8JiHfoA4HXLGB7amfXueGiEAMR4qwTEIwjLBB4Ug1Y4fZANRpRlC0pegJfqIhQZuhL7OXL6OSdgSYB/iSFqLWZt1lQMzdGpy6r5lPLQkj1k4t/LjcDB5CVB0/UC40ZV7bknAvLDJH2L4aZT3QNqxE6G1eT41kF0lPzxlBIrQ8fa9B0rg38YcT34AUkUOpu2wHBJ7bYfMfHsQwXZfgr0UZeiRig6LlW/LI/oQLd0HshC3RTOuyxRhIPR39Sv4qpBbHuIMW+vPlkwa5HBudGaOrhg1B64t+EJ2cEMN3k+TQdxHzTOSGQbP7NOUoe+YPKm4VSKcuiVDMsRK5jgXf/FZ0PulQqFAYOiHURjWz+8Nj4aLGAjFFApvVG/O8/NghQIib3c5H6sZ1/dOezIT+STmYeppLUdRtmKhkUU8LQ3G9QBTD8RIYAC7W1S5+kDZ+47cO+XqvaR7Q9s7WFfoSs6fHznp/EmZTYmDv6tXQ8giQSYXOQ1dd1JyKBItTWSSf1rEYHy8pgLneB5HN5UOj7OHVU7mneO0i/f+a+QZqMdsb9AiV3i6QpL/t/erg1O9ldKOM8TBq2jkc1nDT5dNrTjzKfHPesHLtzs+Q8nYzRT+mwvxGwOeRLNus+SNpNK+TPdns8BBm2Br+jxv7EXqN5jkbUKfcq2tWWM6LHaVTwbVx6W0v0boOtEZxCH7U5DdIsIcTsIaG0ksw8XqpzJ/N2XWQibix4v2jQ/zdASDX6onsst4Rh3v0MssHw1/4PHtHEjViOMxSS0KYv+vLOK//nhOD+TlqupCkg1wlx3Ga2sO8ELIt0hA1xVaRddGKCl1EadMcnjgfXMyNLZ9n1Sk9NL4Sfbel4zqd5M/tj9UZnS/+bS16xPx+WIaIZvnhoHPR8FM/8R6nAFaBadQ1XkQKUIZiE1QRuBO6rV+OlLc7hHhimwpzn7QygTDmSB4QrVM0cjB/W7NzszQutBwQDTjHOT1cmEiTgnmfuGm2DBiMI6jhJSZZ9Se/1Uo0vij6BmCsZqKR8NJuMpGMTpbhLJUALN0YS5Et7/XDwWOhEz3y0xnFQc4hSGDQFOZBg6HJBq7ONFeELDateW4p11eRYpMW2Tc4JSWujs6dOF9gu29Vr/Ad44XynGs+937folSkdYJe8zjCVhB+QS8Z0MCL602PkrT5XMn/3Rthteenqlq5Nyx9IVMFEKs6POp9FyMiJGQCpNdu1nXcB4hXA2M4JY1SPZG6keESdoa5nP+JCMAqDZM3zf4BVcZ/5DapqDeo3giDQgPTl9cIEWjMgGdgSkz4FBLYqMLOM02zD3QPVSktvJIbxueM14aDANjQ+9od7WIfutEsLqqO5ShZZIGKs49dQQVlI0IG1Umx3QZ7gLF9fJx/NXLMTHQJZ3wu49L9BhedbXlV8J6tIzhMNDFDMYQZm1A3bJadGh1+rGgV/LjDZEZjfAtRrJv4pASIkBkzU2nsjAfRU1EeVyZeAsLpcaLHn41J3pDfQkmYJPnKCK8F9mbOopNGQ0sX+PsLNsVEXparPo5jwNSnzv7gBPLuo/CfLU9oCi51NyTP45ijR5YN9njiMyvLBHJc97k6eRg/o/BUzYbsqEWz0LumHcjU5QpH8YXYVR2JC+kT9TO3dHFIifNPP7mp0Gh79DpbX5KzwXMYjPe/46YHf2nfwfU/1lvFsW4FqKSP/s2hyRRS9lkluCHCMmE2drzMpdlCBAiALgFpnGjwU7z1zVDPc480HEY9m8DVxxZ8OyDAmX9Aj30jYzWOaXoNpLLavfzpOREGk677NpxQ8d0lx7hWyemEC1kxXcJ3I7+t3k+NypARlCFdhupFSDLVFTbR73A3UCkWB+n/A5pZ1vpksITgFouV8JpfIm6/uRqVP6x4ErMk0UNQLaGexXDnOGRxCu6jrykM/5FfpY6M6XP1WeoQfhPwXcFVZrrbzckz+1caOJCtgbUi6jctjA3jKhN5RQ+Sts2T86yQADfOYULoh1sCiGZFM7pQppzxHcfpYW4fCT73zov3WHo+3EjOOahTGtZiULPU3YZFHOMYG1MGkP/+04DNWzyPOg7n/dej4dNVvhvZRQq/9MsrRQBogVlv+p3KMLpjIh+z/vtk97KQrYW25YVMujBxfhbP2b6S/USZJQ1inZ1GHtBlHlFrBSTkL3bwTG3L+WkpE4VBfcK4KMl47Z9a8GY4lCgXvWaFUgy3LpKUzfU9jmowkcMpxu5K6tSIM1AyY1QU+qlU/fOJqV2dkhM3wP2Ztn5KI4UQFbdJyprMJoGGZ6A7OyEmNI9PPUZ8IQ0HiImIO/8NcKnGPIeQiQ0POUaf8h1QEWngb1rHbo+k8XvujkGZyYNfstf0t+AueunezhBEWxpqz6hcYpR7hEhmzWAonf/FeoW3OIm8vHBAqlklEblDAAIrpQzefxS544liAC0IyG5jSPk6TG5iCxmFH6WiN7qU53Z5qOpb5y09+11mMBDDi3D6ofeH5cnZaMQBTyOAug32vb4OfCUGpz4dZuXAbx0hYRQZm2sdAWySPLDbH+DRd1fhnMy4uuwCnDBB8rse7BRok/4zOcQuzFuNh/sVA2fQauFnSoFyc995mMBoMxHY84pRinGjp7Eb4OQh6utFdZbHEhwzP5jkOtORx0FieOYvXphswfh5yIiSXw8XHqU7V5muLbjr4RW8OUd4v/f5Tgg9Ivqk4hTSKCZIHOe+Lj1kyItaY1YtbGVwKp7yGKyZ4tPIFmvZ4m9FkuuxuGCyJtdVWe0hM5AWlSYneiK/tfHI74MVZUPcroUc9ryxFMqxGGeQnZVyF4bat5hmUDxnraUJ44hZhdpCIA8+mnOPlbpO5RtYRkQGO7GkERvqcU4ucsEN2oVpCxSIHbt5FdCZzCmLGt6AgH9GLzF/DtgyUaejsPziAUehjAEJL/nSSqTzxmHiqZAAnLz6z9C/OQ4p1Dm2a42Yni2g2wxJZmotmR+VGIIb/4ut1gf4vjzrsA2j+9aLBF6f5UHhXcCX8aIlLvdGtenGfkoNgLi3K8saL4qlpxtRDQZQmFUO3aqcxd1tQ00Ue+7KgZbNwYqvuryuH1inqXSnYz+KNgGSuycdCe8R7GYgzn2uXaT70lW77/FtIOEZ6YICkkaXgwNVGsoX1N1zrg82preNohlcR8w10eBi+91ibFOWLw9ywmBWb4bJSXu1xuS1tzgrw9LEPS0a1OhVs66NAyRiatdBBZ69MXqfCPWAtly+sLl+VB8mga59AxCaABZPiqDBv6Ql2zzXOk1rDwvJuHeZtM8qmhXjLB6GW9NQC6u7I/dQetmKQMYx9xBR1tRQ6aPDjMKo5e2vKB5Mgfbk/QmPKW60ezMIHtIhppE6unsp9IahGou/uvTxMrv8kXvYCH4zLeLk39NTOnwkex7x1ZnkPGLk+IB4E8JWShYlY8kX/V/ZiUVNUuJsW/mkUJ9OCGCWMqji++PXPU3FDbhY3hkVTkrWQ2O9P4sxNMYgy1AM8MKMw+shx0HE/NwvDaq8nLmyYodPxnBItDDaOmcRxPeZOUOWzw42nty9Guhth3LbN553dTK5QwiynLOSpmPyyMnF+Shvxr1kswnPLXkOsxm+B2e4vwp3cWmI1s5nJkqguIXtxSXwrN9wcjR7jioLcGjA6ZLd0ek2NOQpz1B+LnU3GfBfRqs4cl2B5HnH17fNfuGWNfREIbfy4y+4CN/7Rc+baDAvX52Fd+Vg1a+Hqdw0df7BHKOflRFyF3+hxrVDbYisuRrt+E2pi5OHjx71ZvDgd5uIc8mLb4Gfxvv2epEacSFONo447Okwul9Wx7OHXIYVrR69N900B46DYNsNoLoqUgFahu8tUTAadP//8Jq0kxZOlpCXUDAw1RyDB9U/KgIHWSyhuSIahRiHqGhyOEo59kGDt80bJLwPiv0/qEFo49up2Wz0t6MTmYJZW+0Xl1CO5y34ZJUXcZ/lYg3MOSBTPQ5+EsV3qc7nx67M+SUP1bwSEZIjrb7hsTIIaflQyaAEwLzSpPebk99KRBs58LlQAfpCip0WfoxquLDR9aGWCfFurL+14nxacEfUniUovL1MrG79pkV3+7pb4LBf3EHG1T7LJT/zKOcOcIOrRMf9ZJAGBuZ32TbRxP0Ir62NmggAVcpJmmgdg8lGtFQWfL+foG/l9wlKU6qFoHnGMV66DbW6r8IIDStr4DDMYPOxXdZfvuA21ahWGRu/e85NUEUBoqGC3JIKySMhTBAggqRclxss7cU5O3fFFzBXlTjRy89wx/HFWzSeZcQOnfFcXzYFjbvqXHNbnTbmqgRGmqDgxXgSAIYl2RfkFbONLv+yLW/sw3yJoiMm7sSz9HKphRgMHZEtJAKC8kP1yKM0DbQtoRlNnD/ed+lhL+4+05jGr9XIXsw3vdMic4A6ElAlYroxrVHPvl3cGB9nJak7E+hizwuETtc9yfkLiz0AwxvXzom80S5Lm5RBIcIiIYetzagsj0D+vdi/rfu7NF1/GEk5qC9dbZ8Wx9nTLuHBWSI+JMi3tFVTSuVBNsbmG2nHcVt9EVlS+KcHlKE36MEy3KWVMcQax5I32ZtYaCrDAjvbrEFZOONXgld3NemL/AMTKHsv2RHXx5edZoyUUczmGbh7l9my4vwpuCg99RMf+RlRNnFXYDcnK95P9GZljnupPJfi6uq1M7R3PaiKVKRhLlEYGxwtOZbSUiFjnYbSElsKa030Vh1smAEedFNhA59AkJx1538vuQRsUJoJsRtYVYZfIBMJ9R5tfrdJvSiU22gHGmnQk+G/fGTEFyPoB4x96cQ6d4YZ3qXsNKeYb2nLEgUmdOGdeVh02JdThkEaSPGn17ULZrGA06CJD3mIKBX0BY7QPQ314LTW97nxb1WCVTc23Z5SMDyXNpIvD9x5cuT5kTAvVEbU0jKwi5ywu9YvA+B6WpG8GUyAOShONzxXuQjwxh15I6+V46PkyHWFFxZPBQCE5dvRKLpM4ojrOkAub8TkDCn4PduhwKRyFyGAZshBkyk46lr2YXB/LbzLJO4rJaSK9TjDPCdDBAjp8mLB4t8b3JUXGkuIrx0d3FyG4+fDQ+Pqhh7FvqvvG8W2PFYTN+KoORhk2Vu+79OlX8tDXKn0LWZweBEmfglWI7/MSS6VDOPC0hEkYSNWFaG85FyHxoOuxRUiu2vgmkhP4q1dhim6uCBagm68gF5sKsCDdr8JafJeuoL/Jpl6lxJXoWv2IH01e6iJ/pOiIX1YazBqFqPJXIPjD8hq2qRB99DUGyrHwQGRTaKdAftUG1NMuZXG+SwNxaLGJRvcNWcD524s823i2dYS2ooy3/dwnTnme5/pTKzJreVK6cmfdEO462xSFBMzREd10Js2tLUS9d/+vFNJbmWZeMrEsZrME/GdeY93Y+jDGGPGxBR+2q8xZtk8icIURIaxbKmhvlfP4SFqYEWmLXLanJLVyLN+aaufyraCYwmjgo6PMH1+aV4il5CmtIZqDA6WZg22PIo7uCllH8vRup22zoxpMNDSg9lKVF0IztzdOlWzTlcOCWtF1q0s/nygmmZoR5lFLXQt9TvAp71/xrbQO0hvfVrwSmp4nPHic3ArS+0AH63bXpoXA3uUcs124M99zQNNxB+d8XnmoCE1QRwiLbR2mSaZU+W9PP49h1WJqe6/AE/yDgUhR+4xNz+eyBU5FGDSdA2TJ2tFUwX/nPufATh+DexFcRPpeQsydTkN0R/EVQfiKfqIvbpc2wTa4Wpz9De0vD16rD0BA+PF6y8F4epJzLZG5Yx4SuuAh4hYUNqze3asXbYOyaZCmEyCBK+1BssHX4h6IFF/lscMF6kcPODPu/z0ImiNUl8dScmdcPqZHe9g/5y0mRor8tZrf4RYPYI3eqqUyuKsDjMTNjLOP1VhiUFUGUMt/ueh2eWOLokgOL5n8iFsfKNr+XCS2tSoDFnZhpCVAaUSI9ZAgatycYZYIRz3SATu2Vyk5aVH2iUX4dMzZhGEud2VzmdzsdIJ7rJ7Bd00SAouwxXqEJeWQ/Yw7D6tdoRxvmwIPAPdgACjRNOjSucMz1bhR2dOj55Bmi/SLWxUuptOqO2Jw8I/tsQBvTckcUvwclKZBETwyZjNnBmQ7psXIBQhEj+gEwi3iufm/Xefrlq7TMd2X0/7+qPSHlUl2QUbk01x4RGQSGoXLF68VOauLumcfMJc1qduYQVStbiRS42vIYEiuLJVMJ4JRH1wxHLw8zQ4EUNuFARtxEaSht9ddgUTL2FKWUnRjqUeCfMzonYmkBQXOwQ+Zg0YjUDTv1SEvUMtaFEziWUN/JpR0AueHmN5Iz/sfJtEZr+57KseSpz6SpRbinTH60odmXalFhAN5AGSC+1HAlNv96enxP2id5gxRsT8bCOToBcppkY77LK86ikq1Xj3Y2IHMPFmyQZgNNGu23B6gnjsFt0GcWXcyg3XXH834TcDzu1XwrXRDaj6sroBZLAL28TB8wcKeCNj/6foc5x1MWTk/EdbB6Sv8vsaS1ZN2lbU3nKLPk55KUUnKMcuu0HAVYWElka92qMOUZIyO7KKcTgFVyrcLkQeUobLcoAfvSUyT9/55Bjb569UmnJfPFvy9L/+UbT3qO+AI1Fvj0PexMJbNqLYW+UXa5wAKXPb+vdxbU7J16IulA6VoMY43JmaLXt7o5Eeq5K0Kk59T1vtt/OAd6vNE/CVGkSqRxn/s3Us8eF6yVFLThjcpKvloPxGYXb0ZKnS5uW6drvhfYjiCaOAYp+NVkf4EOFHvmaCGXXUmhuT5ATFZyfJggO1Pv9kLKJbiNdcGmantlicAdT4uDDURFM/g8fkA75aKm+QFUQbs8ca9kODzxOwjPhu/lU1uQwbZ4KqDYKmooLmivuVYAHMmJpdIQ0l2dFxFQxI3y4oLRVLf27BF7abMlDBi6PxAxN9yAX2d/8Lqs5m+nJw/sR3UGjfd8szFJlxLf23OE1fAP/lH4rgN/fpjot9TVsWNreFA+a08YeGOl1KOepCrflsy55XTstGDMPLKv4phN6D74OxOctqyTpviCFRDsVCx3JDGWwdBZ9JHIEatiHgkWv/cUGjJRvlTLv9sLMy4OSz0kQS3e4/JqsXAIRRDRxnQuR3nTL5a/eza+HpDhHrOjH8jBv9ouX21kxntSqaJqe2ZrEaXZCNx1tdbOPp4cr1PQosivfDsCq7iH0Xdm68JpKzHvuhsl/5gyfBFAUrACSioBiwm6c0uyI5ycgbbwbCc44ZpkRIivbNi58Q507WC0S2eI5/ljPlrXhBppy4qvDvtrVQ8XCoG4UeS11De5tBKpJU97VOF9acq0rgBpHdfyXfSbwnUzPT8aiK0z1wU721w1OyluJhDy9b1p14YSlLIqROeI4KTEPCWnieuodxJWqGlInejrd7XguhFaLFY2vWpyjCNlxIXI0s4tW3mgVGZyH13Lyc+LjKaWIMMv8lVl5dtVhL4ca+mJmFDeKkIZXE6twW26i2lr4OKMzGD79oJ2xDM3Jlv0YQbzFC5/pnA+2pYArC8XbFqJTWA1Ci1bGrlGcTumoP26K51DZr6wDYog1MM0L6GcZHCrA3Le9UXvYRz+PrvL9fgA/tJm0y97zO+1tk3lTwaGGvrsksJmQnq2miBm8/yotVu8+ASymd7KStvBRvk7rfnfm7gxoBg950FziQBwkn/HvQQZA66maN90PUAw4yYNS1NAvqFqC8+EEfMLBfm20JU3UlKCSiEdVCJULYsarih2phh7ql1Igb0FnWpZLhZwHYEMnVMA7lSoy45d+Ihji3NKMzPefo4o7luyTVnatCVHmehmPMopTIZ96Us3szNuonlc7EcIl/HpIr67gRvyQAT+k1mktinkWMJPYSIwpYfjh/IMztybhnPhMVwk25u2k5SIMMhOdD9vPSag0BHkvWXfqpQfohSZn1SvSXBgY1Oyx/Cv/Cv4L9fTtlCLSDLscierPCUpilbgQU2mrNrsungMznY7ToH+BXMnNyjpB7ZByZLTAr6KS8cMXwKKriKFdFdNTlhjXN9B/s0EqBT9rdDGEwnc2bYUUZQc6M76OswAA='],
            'mark' => ['image/webp', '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'],
        ];
        [$type, $data] = $icons[$_GET['s'] ?? ''] ?? $icons['512'];
        header('Content-Type: ' . $type);
        header('Cache-Control: public, max-age=604800');
        echo base64_decode($data);
        exit();
    }
    if ($appFile === 'sw') {
        // Page shell: network first, last copy when offline. Fonts and the QR library: cached copy first.
        // Account data (/info, /usage) is never cached here; the page keeps its own last copy.
        header('Content-Type: application/javascript; charset=UTF-8');
        header('Cache-Control: no-cache');
        echo str_replace('__V__', json_encode($etag), <<<'JS'
const C=__V__;
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==C).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{const r=e.request;if(r.method!=='GET')return;const u=new URL(r.url);
if(r.mode==='navigate'){e.respondWith(fetch(r).then(res=>{if(res.ok){const c=res.clone();caches.open(C).then(x=>x.put(r,c))}return res}).catch(()=>caches.match(r,{ignoreSearch:true}).then(m=>m||Response.error())));return}
if(/^(fonts\.googleapis\.com|fonts\.gstatic\.com|cdnjs\.cloudflare\.com)$/.test(u.hostname)){e.respondWith(caches.open(C).then(c=>c.match(r).then(m=>{const n=fetch(r).then(res=>{if(res.ok||res.type==='opaque')c.put(r,res.clone());return res});return m?(n.catch(()=>{}),m):n})))}});
JS);
        exit();
    }

    $isHtmlRequest = str_contains($_SERVER['HTTP_ACCEPT'] ?? '', 'text/html');

    // ------------------------------------------------------------------
    // Browser request: serve the page immediately.
    // The page loads its own data from JS (/info and /usage), so calling the
    // panel here was wasted work that blocked every refresh until the panel
    // answered (up to 17s) and showed a raw "cURL error" if it was down.
    // ------------------------------------------------------------------
    if ($isHtmlRequest) {
        header('Vary: Accept');
        header('Cache-Control: no-cache');
        header('ETag: "' . $etag . '"');
        header('X-Frame-Options: DENY');
        header("Content-Security-Policy: frame-ancestors 'none'");
        if (str_contains($_SERVER['HTTP_IF_NONE_MATCH'] ?? '', $etag)) {
            http_response_code(304);
            exit();
        }
        header('Content-Type: text/html; charset=UTF-8');
        if (extension_loaded('zlib') && !ini_get('zlib.output_compression')) {
            ob_start('ob_gzhandler');
        }
        $cfgJs = json_encode([
            'brand' => $brand,
            'theme' => $theme,
            'mode'  => $mode,
            'planDays' => (int) $CONFIG['plan_duration_days'],
            'sup'   => [
                'id'   => (string) $CONFIG['support_id'],
                'from' => (int) $CONFIG['support_from'],
                'to'   => (int) $CONFIG['support_to'],
                'tz'   => (string) $CONFIG['support_tz'],
            ],
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP);
        $brandHtml = htmlspecialchars($brand, ENT_QUOTES, 'UTF-8');
        $pathHtml  = htmlspecialchars($pagePath === '' ? '/' : $pagePath, ENT_QUOTES, 'UTF-8');
        $iconHtml  = htmlspecialchars($iconUrl, ENT_QUOTES, 'UTF-8');
        ?>
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#000000">
<meta name="referrer" content="no-referrer">
<link rel="manifest" href="<?= $pathHtml ?>?xpn=manifest"><link rel="icon" type="image/png" href="<?= $iconHtml ?>192"><link rel="apple-touch-icon" href="<?= $iconHtml ?>192"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-title" content="<?= $brandHtml ?>">
<script>window.CFG=<?= $cfgJs ?>;</script>
<script>try{var d=document.documentElement,l=localStorage;d.dataset.theme=l.getItem("th")||CFG.mode;d.dataset.accent=l.getItem("ac")||CFG.theme}catch(e){}document.documentElement.classList.add("ld");try{var n=navigator,h=document.documentElement;if((n.deviceMemory||8)<=4||(n.hardwareConcurrency||8)<=4||(n.connection&&n.connection.saveData)){h.dataset.weak="1";h.classList.add("gl-lite")}if(localStorage.getItem("lite")==="1")h.classList.add("calm","gl-lite")}catch(e){}</script>
<script>function mi(l){l.media="all";var c=document.documentElement.classList,f=document.fonts;f&&f.load?f.load("24px Material Icons").then(function(){c.add("mi")},function(){}):c.add("mi")}</script>
<link rel="stylesheet" href="https://fonts.googleapis.com/icon?family=Material+Icons" media="print" onload="mi(this)">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=<?= $fontCss ? '' : 'Vazirmatn:wght@300..800&' ?>Inter:wght@400..800&display=swap" rel="stylesheet" media="print" onload="this.media='all'">
<?php if ($fontCss): ?><link rel="preload" as="font" type="font/<?= $fontPreload[1] ?>" href="<?= htmlspecialchars($fontPreload[0], ENT_QUOTES, 'UTF-8') ?>" crossorigin><style><?= $fontCss ?>html[lang=fa] body{font-family:'Yekan Bakh','Inter',Tahoma,system-ui,sans-serif}html[lang=en] body{font-family:'Inter','Yekan Bakh',Tahoma,system-ui,sans-serif}</style><?php endif ?>
<script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js" async onload="window.__qr&&__qr()"></script>
<title><?= $brandHtml ?></title>
<style>
:root{--bg:#03024E;--bg2:#041b9c;--card:rgba(9,22,118,.55);--bd:rgba(96,130,255,.28);--tx:#eef2ff;--mut:#9aaae0;--acc:#0135FC;--acc2:#4a7bff;--grn:#22e6b0;--hi:#5aa2ff;--ar:1,53,252;--on:#fff;--at:#7ea3ff;--d:rtl;--pop:#08126b;--hh:60px;--ch:190px}
html[dir=ltr]{--d:ltr}
[data-theme=light]{--bg:#eef2ff;--bg2:#cdd9ff;--card:rgba(255,255,255,.88);--bd:rgba(1,53,252,.18);--tx:#03024E;--mut:#4f5b94;--acc:#0135FC;--acc2:#3b6bff;--grn:#09a47c;--hi:#2f7bff;--at:#0135FC;--pop:#fff}
[data-accent=green]{--bg:#2d531a;--bg2:#477023;--card:rgba(7,30,7,.46);--bd:rgba(176,205,135,.28);--tx:#f1f7ea;--mut:#c2d2ab;--acc:#6e8649;--acc2:#9bb56f;--hi:#b5d17f;--ar:110,134,73;--pop:#0d330e;--on:#071e07;--at:#c8de9c}
[data-theme=light][data-accent=green]{--bg:#f1f6ec;--bg2:#d3e1c3;--card:rgba(255,255,255,.88);--bd:rgba(45,83,26,.22);--tx:#0d330e;--mut:#506b3f;--acc:#2d531a;--acc2:#477023;--hi:#6e8649;--ar:45,83,26;--pop:#fff;--on:#fff;--at:#2d531a}
[data-accent=yellow]{--bg:#120a02;--bg2:#5c3400;--card:rgba(48,29,6,.62);--bd:rgba(255,176,32,.24);--tx:#fff4e0;--mut:#cdb08a;--acc:#f59e0b;--acc2:#ffc247;--hi:#ff7a21;--ar:245,158,11;--pop:#2e1c06;--on:#2a1c00;--at:#ffc653}
[data-theme=light][data-accent=yellow]{--bg:#fff8eb;--bg2:#ffe0a3;--card:rgba(255,255,255,.9);--bd:rgba(194,120,3,.26);--tx:#2b1a00;--mut:#80622e;--acc:#f59e0b;--acc2:#ffb73a;--hi:#f97316;--ar:245,158,11;--pop:#fff;--on:#2a1c00;--at:#a65a00}
[data-accent=purple]{--bg:#320850;--bg2:#5B1690;--card:rgba(91,22,144,.42);--bd:rgba(176,120,216,.3);--tx:#f6ecff;--mut:#c4a6de;--acc:#8230C0;--acc2:#9954CC;--hi:#B078D8;--ar:130,48,192;--pop:#411069;--on:#fff;--at:#d2aef0}
[data-theme=light][data-accent=purple]{--bg:#f6effc;--bg2:#E0C8F0;--card:rgba(255,255,255,.88);--bd:rgba(91,22,144,.2);--tx:#320850;--mut:#6b4a88;--acc:#5B1690;--acc2:#8230C0;--hi:#B078D8;--ar:91,22,144;--pop:#fff;--on:#fff;--at:#5B1690}
/* Christmas: pine night + cranberry + gold (dark) / snow + pine + cranberry (light) */
:root[data-accent=xmas]{--bg:#04100c;--bg2:#0b2a20;--card:rgba(8,26,20,.8);--bd:rgba(216,184,120,.18);--tx:#f7f3ea;--mut:#a7bab0;--acc:#d8b878;--acc2:#f1dcae;--hi:#fff1cf;--ar:216,184,120;--pop:#081a14;--on:#1b1509;--at:#e9d29e;--gl-hl:rgba(255,238,205,.26);--gl-bd:rgba(216,184,120,.24);--sn:rgba(246,228,186,.95)}
:root[data-theme=light][data-accent=xmas]{--bg:#f6f3ec;--bg2:#e3ece6;--card:rgba(255,255,255,.88);--bd:rgba(15,74,56,.14);--tx:#0e2b21;--mut:#5b6f66;--acc:#0f4a38;--acc2:#1f6e55;--hi:#c9a254;--ar:15,74,56;--pop:#fff;--on:#fff;--at:#8a6a2c;--gl-hl:#fff;--gl-bd:rgba(255,255,255,.9);--gl-sh:0 24px 44px -28px rgba(10,60,44,.32),0 2px 8px -4px rgba(10,60,44,.12);--sn:rgba(176,138,62,.7)}
:root[data-accent=yalda]{--bg:#13050f;--bg2:#3a0c22;--card:rgba(34,9,22,.84);--bd:rgba(255,206,150,.2);--tx:#fff6ef;--mut:#d3afbb;--acc:#c0143c;--acc2:#e23c5e;--hi:#f5b955;--ar:192,20,60;--pop:#250916;--on:#fff;--at:#ffcf86;--gl-hl:rgba(255,226,190,.3);--gl-bd:rgba(255,214,160,.2)}
:root[data-theme=light][data-accent=yalda]{--bg:#fdf6ee;--bg2:#f3dcc8;--card:rgba(255,255,255,.9);--bd:rgba(122,20,48,.18);--tx:#3b0a1c;--mut:#7a5260;--acc:#b3123a;--acc2:#d63456;--hi:#c98a1a;--ar:179,18,58;--pop:#fff;--on:#fff;--at:#a3102f;--gl-hl:#fff;--gl-bd:rgba(255,255,255,.85);--gl-sh:0 26px 46px -28px rgba(110,20,45,.4),0 2px 8px -4px rgba(110,20,45,.16)}
[data-accent=green] body,[data-accent=yellow] body,[data-accent=purple] body{background:radial-gradient(900px 520px at 85% -10%,var(--bg2),transparent),radial-gradient(700px 420px at 0 105%,color-mix(in srgb,var(--hi) 16%,transparent),transparent),var(--bg)}
/* mono theme (default): dark = black bg / white fg, light = white bg / black fg */
:root[data-accent=mono]{--bg:#000;--bg2:#1f1f1f;--card:rgba(26,26,26,.62);--bd:rgba(255,255,255,.2);--tx:#fff;--mut:#a3a3a3;--acc:#fff;--acc2:#d4d4d4;--hi:#e5e5e5;--ar:255,255,255;--pop:#111;--on:#000;--at:#fff;--gl-f1:rgba(255,255,255,.1);--gl-f2:rgba(255,255,255,.03);--gl-hl:rgba(255,255,255,.3);--gl-bd:rgba(255,255,255,.18);--gl-bo:.3}
:root[data-theme=light][data-accent=mono]{--bg:#fff;--bg2:#ebebeb;--card:rgba(244,244,245,.92);--bd:rgba(0,0,0,.16);--tx:#000;--mut:#555;--acc:#000;--acc2:#2e2e2e;--hi:#404040;--ar:0,0,0;--pop:#fff;--on:#fff;--at:#000;--gl-f1:rgba(255,255,255,.55);--gl-f2:rgba(255,255,255,.2);--gl-hl:#fff;--gl-bd:rgba(0,0,0,.14);--gl-sh:0 22px 40px -28px rgba(0,0,0,.4),0 2px 8px -4px rgba(0,0,0,.16);--gl-bo:.14}
h3{font-size:15px}
html:not(.mi) .material-icons{font-size:0!important}html:not(.mi) summary::after{font-size:0}
.ths{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin-top:16px}
.tc{position:relative;display:grid;gap:12px;padding:10px 10px 14px;border:1px solid var(--bd);border-radius:24px;background:rgba(var(--ar),.05);cursor:pointer;text-align:start;font-size:14px;font-weight:600;transition:transform .2s,box-shadow .3s,border-color .3s,background .3s}
.tc:active{transform:scale(.97)}
.tc i{position:relative;display:block;height:88px;border-radius:16px;overflow:hidden;background:linear-gradient(135deg,var(--p1),var(--p2) 55%,var(--p3));box-shadow:inset 0 1px 0 rgba(255,255,255,.45),0 10px 20px -10px var(--p1)}
.tc i::before{content:"";position:absolute;inset-inline-start:10px;bottom:10px;width:40%;height:22px;border-radius:999px;background:rgba(255,255,255,.92);box-shadow:0 4px 10px rgba(0,0,0,.18)}
.tc i::after{content:"";position:absolute;inset-inline-end:12px;bottom:12px;width:50px;height:30px;opacity:.9;filter:drop-shadow(0 1px 2px rgba(0,0,0,.25));background:linear-gradient(#fff,#fff) 0 100%/8px 40% no-repeat,linear-gradient(#fff,#fff) 14px 100%/8px 70% no-repeat,linear-gradient(#fff,#fff) 28px 100%/8px 100% no-repeat,linear-gradient(#fff,#fff) 42px 100%/8px 55% no-repeat}
.tc>span:not(.ck){padding:0 4px}
.tc .ck{position:absolute;top:18px;inset-inline-end:18px;display:grid;place-items:center;width:26px;height:26px;border-radius:50%;font-size:18px;line-height:1;color:color-mix(in srgb,var(--p1),#000 35%);background:#fff;box-shadow:0 4px 12px rgba(0,0,0,.28);opacity:0;transform:scale(.4);transition:opacity .2s,transform .35s cubic-bezier(.3,1.7,.5,1)}
.tc[aria-pressed=true]{border-color:var(--p2);background:rgba(var(--ar),.1);box-shadow:0 0 0 3px rgba(var(--ar),.2),0 18px 36px -18px var(--p1)}
.tc[aria-pressed=true] .ck{opacity:1;transform:none}
@media(prefers-reduced-motion:reduce){.tc,.tc .ck{transition:none}.tc:active{transform:none}}
#st h3{display:flex;align-items:center;gap:10px;font-size:16px}
#st h3::before{content:'palette';font-family:'Material Icons';display:grid;place-items:center;flex:none;width:34px;height:34px;border-radius:12px;font-size:20px;line-height:1;color:var(--on);background:linear-gradient(135deg,var(--acc),var(--acc2));box-shadow:0 8px 18px -8px rgba(var(--ar),.8)}
html:not(.mi) #st h3::before{font-size:0}
#st h3+.mut{margin-top:6px}
*{box-sizing:border-box;margin:0;-webkit-tap-highlight-color:transparent}
html{-webkit-text-size-adjust:100%;overflow-x:hidden}body{overflow-x:clip}
body{font-family:'Inter',Vazirmatn,Tahoma,system-ui,sans-serif;font-weight:450;color:var(--tx);background:radial-gradient(900px 520px at 85% -10%,var(--bg2),transparent),var(--bg);min-height:100vh;line-height:1.6}
button,select,a{font:inherit;color:inherit}
.top{position:sticky;top:0;z-index:30;display:flex;justify-content:space-between;align-items:center;gap:12px;min-height:var(--hh);padding:10px 16px;direction:ltr;background:var(--card);backdrop-filter:blur(14px);border-bottom:1px solid var(--bd)}
.brand{display:flex;gap:10px;align-items:center;min-width:0}
:root{--lg:linear-gradient(140deg,#2d68f9,#0221a8)}:root[data-accent=mono]{--lg:linear-gradient(140deg,#2e2e2e,#050505)}:root[data-accent=green]{--lg:linear-gradient(140deg,#6e8649,#2d531a)}:root[data-accent=yellow]{--lg:linear-gradient(140deg,#e08f0b,#7a4300)}:root[data-accent=purple]{--lg:linear-gradient(140deg,#9a45d8,#4b0f7a)}
.logo{width:40px;height:40px;flex:none;display:grid;place-items:center;border-radius:13px;background:var(--lg);box-shadow:inset 0 1px 0 rgba(255,255,255,.3),0 8px 18px -8px rgba(var(--ar),.55)}.logo img{width:30px;height:30px;display:block;filter:drop-shadow(0 1px 1.5px rgba(0,0,0,.3))}
/* first load: the brand mark breathes until the data arrives */
.ldr{display:grid;place-items:center;min-height:52vh}.ldr[hidden]{display:none}.ldr img{width:72px;height:72px;padding:13px;border-radius:24px;background:var(--lg);box-shadow:inset 0 1px 0 rgba(255,255,255,.3),0 18px 40px -16px rgba(var(--ar),.6)}
@media(prefers-reduced-motion:no-preference){@keyframes ldP{50%{transform:scale(.92);opacity:.75}}html:not(.calm) .ldr img{animation:ldP 1.6s ease-in-out infinite}}
.bt{min-width:0}
.brand b{font-size:17px;display:block;line-height:1.3;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.brand small{display:block;color:var(--mut);font-size:11px;line-height:1.4;white-space:normal;overflow:hidden}
.ctl{display:flex;gap:8px;align-items:center;flex:none}
.ib,.lgb{background:var(--card);border:1px solid var(--bd);border-radius:12px;height:40px;padding:0 10px;cursor:pointer}
.ib{width:40px;padding:0;display:grid;place-items:center;flex:none}
.lg{position:relative}
.lgb{display:flex;align-items:center;gap:7px;padding:0 9px 0 11px;font-size:14px;white-space:nowrap}
.lgb:hover,.lgb.open{border-color:var(--acc2)}
.lgb svg{width:20px;height:20px;flex:none}.lgb .gl{color:var(--at)}
.lgb .cv{width:16px;height:16px;color:var(--mut);transition:transform .2s}.lgb.open .cv{transform:rotate(180deg)}
.lgm{position:absolute;top:calc(100% + 8px);right:0;width:max-content;min-width:max(100%,140px);margin:0;padding:6px;list-style:none;background:var(--pop);border:1px solid var(--bd);border-radius:14px;box-shadow:0 18px 40px rgba(0,0,0,.35);animation:pop .15s ease-out;z-index:40}
.lgm[hidden]{display:none}
.lgm li{display:flex;align-items:center;justify-content:space-between;gap:18px;min-height:42px;padding:0 12px;border-radius:10px;cursor:pointer;font-size:14px;outline:0}
.lgm li:hover,.lgm li:focus-visible{background:rgba(var(--ar),.22)}
.lgm li[aria-selected=true]{background:linear-gradient(135deg,var(--acc),var(--acc2));color:var(--on)}
.lgm li svg{width:16px;height:16px;flex:none;opacity:0}.lgm li[aria-selected=true] svg{opacity:1}
@keyframes pop{from{opacity:0;transform:translateY(-6px)}}
@media(prefers-reduced-motion:reduce){.lgm{animation:none}.lgb .cv{transition:none}}
.av{position:relative;width:40px;height:40px;flex:none;border:2px solid transparent;border-radius:50%;display:grid;place-items:center;color:var(--on);background:linear-gradient(135deg,var(--acc),var(--acc2)) padding-box,conic-gradient(from 210deg,var(--hi),var(--acc2),var(--acc),var(--hi)) border-box;background-origin:border-box;box-shadow:0 6px 18px rgba(var(--ar),.45)}
.av>svg{width:21px;height:21px}
.avb{position:absolute;right:-5px;bottom:-5px;width:17px;height:17px;border-radius:50%;display:grid;place-items:center;background:var(--grn);box-shadow:0 0 0 2px var(--bg)}.avb svg{width:11px;height:11px}
html[dir=rtl] .top{direction:rtl}
html[dir=rtl] .lg{margin-right:0;margin-left:auto}
html[dir=rtl] .lgm{right:0;left:auto}
.hero-wave svg{display:block;width:15px;height:15px}
.mdr{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-top:16px;font-size:14px;font-weight:600}
.seg{flex:1 1 220px;max-width:340px;display:flex;gap:4px;padding:4px;border:1px solid var(--bd);border-radius:14px;background:rgba(var(--ar),.05)}
.sg{flex:1;display:flex;align-items:center;justify-content:center;gap:7px;height:38px;padding:0 14px;border:0;border-radius:10px;background:transparent;cursor:pointer;font-size:14px;font-weight:600;transition:background .25s,color .25s,box-shadow .25s}
.sg .material-icons{font-size:19px}
.sg[aria-pressed=true]{background:linear-gradient(135deg,var(--acc),var(--acc2));color:var(--on);box-shadow:0 8px 18px -8px rgba(var(--ar),.6)}
.sg:focus-visible{outline:2px solid var(--acc2);outline-offset:2px}
@media(prefers-reduced-motion:reduce){.sg{transition:none}}
button:focus-visible{outline:2px solid var(--acc2);outline-offset:2px}
.app{display:grid;grid-template-columns:210px 1fr;direction:ltr;max-width:1200px;margin:auto}
.side,.main{direction:var(--d)}
.side{position:sticky;top:var(--hh);align-self:start;height:calc(100vh - var(--hh));padding:16px 12px;border-right:1px solid var(--bd)}
.side a{display:flex;gap:10px;align-items:center;padding:11px 14px;border-radius:12px;color:var(--mut);text-decoration:none;margin-bottom:6px}
.side a:hover,.side a.on{background:linear-gradient(135deg,var(--acc),var(--acc2));color:var(--on)}
.main{padding:20px 14px 100px;min-width:0}
h1{font-size:22px}.mut,small{color:var(--mut);font-size:13px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:18px;padding:16px;margin-top:14px;backdrop-filter:blur(10px)}
.c3{display:grid;grid-template-columns:repeat(auto-fit,minmax(215px,1fr));gap:12px;margin-top:16px}
.c3 .card{margin:0;display:flex;gap:12px;align-items:center}
.ico{width:46px;height:46px;border-radius:50%;display:grid;place-items:center;background:rgba(var(--ar),.18);color:var(--at);flex:none}
.c3 b{font-size:22px;display:block;color:var(--at);line-height:1.3}
.c3 .ok{border-color:rgba(34,230,176,.45);box-shadow:0 0 28px rgba(34,230,176,.14)}.ok b,.ok .ico{color:var(--grn)}
.bad b,.bad .ico{color:#ff7b8a}
.hd{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:12px}.hd h2{font-size:17px}
.pills{display:flex;gap:6px;flex-wrap:wrap}
.pills button{border:1px solid var(--bd);background:transparent;color:var(--mut);padding:4px 12px;border-radius:999px;cursor:pointer;font-size:13px}
.pills .on{background:linear-gradient(135deg,var(--acc),var(--acc2));color:var(--on);border-color:transparent}
.plot{display:flex;direction:ltr;gap:8px}
.yl{display:flex;flex-direction:column;justify-content:space-between;height:var(--ch);font-size:11px;color:var(--mut);min-width:54px;text-align:right}
.cw{flex:1;min-width:0}
.bars{height:var(--ch);overflow:hidden;display:flex;align-items:flex-end;gap:3px;background:repeating-linear-gradient(to top,var(--bd) 0 1px,transparent 1px 25%)}
.bars i{flex:1;min-width:2px;border-radius:6px 6px 2px 2px;background:linear-gradient(to top,var(--acc),var(--hi))}
.xl{position:relative;height:20px;margin-top:6px;font-size:11px;color:var(--mut)}
.xl span{position:absolute;transform:translateX(-50%);white-space:nowrap}
.sts{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-top:12px;padding:12px;border:1px solid var(--bd);border-radius:14px}
.sts b{font-size:18px;display:block}
details{border:1px solid var(--bd);border-radius:14px;margin-top:8px;background:rgba(var(--ar),.07)}
summary{list-style:none;cursor:pointer;display:flex;gap:10px;align-items:center;padding:12px 14px;font-weight:500}
summary::-webkit-details-marker{display:none}
summary::after{content:'expand_more';font-family:'Material Icons';margin-inline-start:auto;color:var(--mut)}
.in{padding:0 12px 12px}
.a1{padding:10px 0;border-top:1px solid var(--bd)}
.acts{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}
.btn{padding:6px 14px;border-radius:999px;background:linear-gradient(135deg,var(--acc),var(--acc2));color:var(--on);text-decoration:none;font-size:13px}
.lk{display:flex;gap:10px;align-items:center;padding:10px 10px 10px 12px;border:1px solid var(--bd);border-radius:14px;background:rgba(var(--ar),.08)}
.lk code{flex:1;min-width:0;direction:ltr;text-align:left;word-break:break-all;user-select:all;font:13px/1.7 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.qc{display:flex;flex-direction:column;align-items:center;gap:14px;text-align:center;background:linear-gradient(160deg,rgba(var(--ar),.22),var(--card) 60%)}
.qc .hd{margin:0}
.qf{position:relative;padding:22px;border-radius:28px;background:linear-gradient(135deg,var(--acc),var(--acc2) 50%,var(--hi));box-shadow:0 18px 44px rgba(var(--ar),.38)}
.qf #qp{background:#fff;padding:14px;border-radius:18px;line-height:0;min-height:60px}
.qf #qp:not(:has(img,canvas)){line-height:1.5;font-size:10.5px;color:#111;word-break:break-all;direction:ltr}
.qf i{position:absolute;width:26px;height:26px;border:0 solid var(--on)}
.qf i:nth-child(1){top:8px;left:8px;border-width:3px 0 0 3px;border-top-left-radius:12px}
.qf i:nth-child(2){top:8px;right:8px;border-width:3px 3px 0 0;border-top-right-radius:12px}
.qf i:nth-child(3){bottom:8px;left:8px;border-width:0 0 3px 3px;border-bottom-left-radius:12px}
.qf i:nth-child(4){bottom:8px;right:8px;border-width:0 3px 3px 0;border-bottom-right-radius:12px}
.qc .btn{border:0;cursor:pointer;display:inline-flex;align-items:center;gap:6px;padding:9px 20px;font-size:14px}.qc .btn .material-icons{font-size:18px}

#qrb{background:#fff;padding:8px;border-radius:10px;line-height:0;min-height:60px}
#qrb{word-break:break-all;line-height:1.4;color:#111;font-size:11px;max-width:290px}
.qm{position:fixed;inset:0;background:rgba(0,0,0,.65);display:grid;place-items:center;z-index:50}.qm[hidden]{display:none}
.bot{position:fixed;inset:auto 0 0;display:flex;justify-content:space-around;padding:8px 8px calc(8px + env(safe-area-inset-bottom));background:var(--card);backdrop-filter:blur(14px);border-top:1px solid var(--bd);z-index:20}
.bot a{display:grid;justify-items:center;gap:3px;min-width:84px;font-size:11px;color:var(--mut);text-decoration:none}.bot a.on{color:var(--tx)}.bot a.on .material-icons{padding:3px 20px;border-radius:999px;background:linear-gradient(135deg,var(--acc),var(--acc2));color:var(--on)}
#toast{position:fixed;bottom:88px;left:50%;transform:translateX(-50%);background:var(--acc);color:var(--on);padding:8px 18px;border-radius:999px;opacity:0;transition:.25s;pointer-events:none;z-index:60}
#toast.s{opacity:1}
.spb{display:inline-flex;align-items:center;gap:9px;padding:7px 16px;border-radius:999px;font-size:15px;font-weight:600;color:var(--grn);background:rgba(34,230,176,.12);border:1px solid rgba(34,230,176,.4)}
.spb i{position:relative;width:10px;height:10px;flex:none;border-radius:50%;background:currentColor}
.spb i::after{content:"";position:absolute;inset:0;border-radius:50%;background:currentColor;opacity:0;pointer-events:none}
.spb.off{color:#ff7b8a;background:rgba(255,123,138,.12);border-color:rgba(255,123,138,.4)}
@keyframes pl{0%{transform:scale(1);opacity:.6}70%,100%{transform:scale(2.8);opacity:0}}
.spm{max-width:460px;font-size:15px}
.qc .btn.big{padding:12px 30px;font-size:15px;font-weight:600}
html[dir=rtl] .fl{transform:scaleX(-1)}
@media(max-width:640px){.c3.t2 .card:first-child{grid-column:auto;flex-direction:column;align-items:flex-start;gap:8px}.c3.t2 b{font-size:17px}}
@media(prefers-reduced-motion:reduce){.spb i{animation:none}}
@media(min-width:900px){.bot{display:none}.main{padding-bottom:40px}}
@media(max-width:899px){.app{grid-template-columns:1fr}.side{display:none}}
@media(max-width:640px){
:root{--ch:160px}
.top{position:relative;flex-wrap:wrap;gap:10px;padding:max(10px,env(safe-area-inset-top)) max(14px,env(safe-area-inset-right)) 10px max(14px,env(safe-area-inset-left))}
.brand{flex:1 1 100%}.brand b{font-size:15px}
.ctl{flex:1 1 100%}.lg{margin-right:auto}.lgm{right:auto;left:0}
.main{padding:16px max(12px,env(safe-area-inset-right)) calc(84px + env(safe-area-inset-bottom)) max(12px,env(safe-area-inset-left))}
h1{font-size:19px;overflow-wrap:anywhere}
.card{padding:14px;border-radius:16px}
.c3{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.c3 .card:first-child{grid-column:1/-1}
.c3 .card:not(:first-child){flex-direction:column;align-items:flex-start;gap:8px}
.ico{width:40px;height:40px}
.c3 b{font-size:19px;overflow-wrap:anywhere}
.pills{width:100%}.pills button{flex:1 1 auto;padding:6px 8px;font-size:12.5px}
.plot{gap:6px}.yl{min-width:46px;font-size:10px}.bars{gap:2px}
.sts{gap:6px;padding:10px}.sts>div{min-width:0}.sts b{font-size:15px;overflow-wrap:anywhere}.sts small{display:block;font-size:11.5px;line-height:1.35}

#toast{bottom:calc(76px + env(safe-area-inset-bottom))}
}
@media(max-width:359px){.c3{grid-template-columns:1fr}}
.lgb .fl{display:none}
html[lang=fa] .lgb .f-fa,html[lang=en] .lgb .f-en{display:block}
.lgm li .ln{display:flex;align-items:center;gap:10px}
.lgm li svg.fl{width:20px;height:20px;opacity:1}
#ldg{position:fixed;inset:0;z-index:100;display:grid;place-items:center;padding:24px;direction:ltr;background:radial-gradient(560px 420px at 50% 42%,rgba(var(--ar),.2),transparent 70%),var(--bg);transition:opacity .5s ease,visibility .5s}
#ldg.out{opacity:0;visibility:hidden;pointer-events:none}
.ldg-box{display:grid;justify-items:center;gap:30px;max-width:100%;text-align:center}
.ldg-ico{position:relative;width:104px;height:104px;display:grid;place-items:center}
.ldg-glow,.ldg-track,.ldg-ring{position:absolute;border-radius:50%}
.ldg-glow{inset:-26px;background:radial-gradient(circle,rgba(var(--ar),.38),transparent 66%);animation:ldgPulse 2.4s ease-in-out infinite}
.ldg-track,.ldg-ring{inset:0;-webkit-mask:radial-gradient(farthest-side,transparent calc(100% - 5px),#000 calc(100% - 4px));mask:radial-gradient(farthest-side,transparent calc(100% - 5px),#000 calc(100% - 4px))}
.ldg-track{background:rgba(var(--ar),.18)}
.ldg-ring{background:conic-gradient(from 0deg,transparent 0 28%,var(--acc) 82%,var(--hi));animation:ldgSpin 1.15s linear infinite}
.ldg-ref{position:relative;width:44px;height:44px;animation:ldgRef 1.9s cubic-bezier(.7,0,.25,1) infinite}
.ldg-mk{position:relative;width:54px;height:54px;filter:drop-shadow(0 4px 10px rgba(0,0,0,.35));animation:ldgMk 2s ease-in-out infinite}
@keyframes ldgMk{50%{transform:scale(.9)}}
.ldg-line{font-family:'Inter',system-ui,sans-serif;font-weight:800;font-size:clamp(13px,4.2vw,20px);line-height:1.45;letter-spacing:.06em;text-wrap:balance;animation:ldgIn .6s .15s ease-out both}
.ldg-tx{color:var(--tx);background:linear-gradient(100deg,var(--mut) 35%,var(--acc2) 45%,var(--tx) 50%,var(--acc2) 55%,var(--mut) 65%) 100% 0/200% 100%;-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;animation:ldgShine 2.4s linear infinite}
.ldg-dots{color:var(--acc2)}
.ldg-dots span{animation:ldgDot 1.2s ease-in-out infinite both}
.ldg-dots span:nth-child(2){animation-delay:.2s}.ldg-dots span:nth-child(3){animation-delay:.4s}
@keyframes ldgSpin{to{transform:rotate(360deg)}}
@keyframes ldgRef{0%{transform:rotate(0)}65%,100%{transform:rotate(360deg)}}
@keyframes ldgPulse{50%{transform:scale(1.12);opacity:.6}}
@keyframes ldgShine{to{background-position:-100% 0}}
@keyframes ldgIn{from{opacity:0;transform:translateY(8px)}}
@keyframes ldgDot{0%,70%,100%{opacity:.25}35%{opacity:1}}
@media(prefers-reduced-motion:reduce){.ldg-glow,.ldg-ring,.ldg-ref,.ldg-mk,.ldg-tx,.ldg-dots span{animation:none}}

/* ===== modern layer ===== */
@supports(height:100dvh){body{min-height:100dvh}}
.side{height:calc(100vh - var(--hh) - 1px)}
@media(pointer:coarse),(hover:none){html{scrollbar-width:none}html::-webkit-scrollbar,body::-webkit-scrollbar{display:none;width:0;height:0}}
@media(pointer:coarse){html.ld{overflow:hidden}}
::selection{background:rgba(var(--ar),.4)}
a:focus-visible,.tc:focus-visible{outline:2px solid var(--acc2);outline-offset:2px}
summary:focus-visible{outline:2px solid var(--acc2);outline-offset:-3px}
.card{border-radius:22px;box-shadow:inset 0 1px 0 rgba(255,255,255,.07),0 26px 50px -34px rgba(var(--ar),.6);transition:border-color .3s,box-shadow .3s}
[data-theme=light] .card:not(.ok){box-shadow:inset 0 1px 0 #fff,0 26px 46px -32px rgba(var(--ar),.55)}
@media(max-width:640px){.card{border-radius:20px}}
.ico{border-radius:15px;background:linear-gradient(150deg,rgba(var(--ar),.32),rgba(var(--ar),.08));box-shadow:inset 0 0 0 1px rgba(var(--ar),.32)}
.ok .ico{background:linear-gradient(150deg,rgba(34,230,176,.32),rgba(34,230,176,.07));box-shadow:inset 0 0 0 1px rgba(34,230,176,.42)}
.bad .ico{background:linear-gradient(150deg,rgba(255,123,138,.32),rgba(255,123,138,.07));box-shadow:inset 0 0 0 1px rgba(255,123,138,.42)}
.top::after{content:"";position:absolute;inset:auto 0 -1px;height:1px;pointer-events:none;background:linear-gradient(90deg,transparent,rgba(var(--ar),.85),transparent)}
.bot{border-radius:22px 22px 0 0;box-shadow:0 -16px 34px -18px rgba(0,0,0,.55)}
.side a,.bot a{font-weight:600}
.side a.on{box-shadow:0 14px 26px -14px rgba(var(--ar),1)}
.ib,.lgb,.pills button,.side a,.bot a .material-icons{transition:border-color .25s,background .25s,color .25s,box-shadow .25s,transform .25s cubic-bezier(.3,1.5,.5,1),padding .35s cubic-bezier(.3,1.5,.5,1)}
.ib:active,.lgb:active,.pills button:active{transform:scale(.94)}
.pills .on{box-shadow:0 8px 18px -10px rgba(var(--ar),1)}
.lk{border-radius:16px;transition:border-color .25s,box-shadow .25s}
.lk:focus-within{border-color:rgba(var(--ar),.6);box-shadow:0 0 0 3px rgba(var(--ar),.15)}
.bars i{box-shadow:0 0 14px -4px rgba(var(--ar),.6);transform-origin:bottom;transition:filter .2s}
.bars i:hover{filter:brightness(1.3) saturate(1.15)}
/* OS picker */
details{border-radius:18px;margin-top:10px;overflow:hidden;background:linear-gradient(135deg,rgba(var(--ar),.1),rgba(var(--ar),.035));transition:border-color .3s,box-shadow .3s}
details[open]{border-color:rgba(var(--ar),.55);box-shadow:0 20px 38px -26px rgba(var(--ar),.85)}
summary{gap:13px;padding:11px 14px;font-weight:600;transition:background .2s}
summary::after{font-size:24px;transition:transform .35s cubic-bezier(.3,1.4,.5,1),color .2s}
details[open] summary::after{transform:rotate(180deg);color:var(--at)}
.osi{display:grid;place-items:center;flex:none;width:46px;height:46px;border-radius:15px;color:#fff;background:linear-gradient(145deg,var(--acc),var(--acc2));box-shadow:inset 0 1px 0 rgba(255,255,255,.3),0 10px 20px -10px rgba(0,0,0,.6);transition:transform .4s cubic-bezier(.3,1.6,.5,1)}
.osi svg{width:26px;height:26px;display:block}
details[open] .osi{transform:scale(1.07) rotate(-5deg)}
.osi[data-os=apple]{background:linear-gradient(145deg,#41414a,#0b0b0e)}
.osi[data-os=windows]{background:linear-gradient(145deg,#3fb8ff,#0a62e0)}
.osi[data-os=android]{background:linear-gradient(145deg,#6cf5ac,#10b562)}
.osi[data-os=linux]{background:linear-gradient(145deg,#fff,#e3e7f4);box-shadow:inset 0 0 0 1px rgba(20,25,60,.1),0 10px 20px -10px rgba(0,0,0,.6)}
.osi[data-os=device]{color:var(--on)}
.osi[data-os=linux] svg{width:33px;height:33px}
.a1:first-child{margin-top:0}
.in{padding:2px 12px 12px}
.a1{margin-top:8px;padding:12px 14px;border:1px solid var(--bd);border-radius:14px;background:rgba(var(--ar),.06)}
.a1>b{font-size:15px}.a1 p{margin-top:2px}
.btn{display:inline-flex;align-items:center;gap:6px;padding:7px 16px;font-weight:600;box-shadow:inset 0 1px 0 rgba(255,255,255,.28),0 8px 16px -10px rgba(var(--ar),.95);transition:transform .25s cubic-bezier(.3,1.5,.5,1),box-shadow .25s}
.btn:active{transform:scale(.95)}
.btn.dl::before,.btn.cfg::before,.btn.tut::before{font-family:'Material Icons';font-size:17px;line-height:1;font-weight:400}
.btn.dl::before{content:'file_download'}.btn.cfg::before{content:'link'}.btn.tut::before{content:'play_circle_filled'}
html:not(.mi) .btn::before{display:none}
.qm{background:rgba(0,0,0,.72);backdrop-filter:blur(8px)}
#qrb{padding:15px;border-radius:20px;box-shadow:0 30px 80px -20px rgba(0,0,0,.7)}
#toast{font-weight:600;box-shadow:0 14px 30px -12px rgba(var(--ar),1);transform:translate(-50%,14px) scale(.95);transition:opacity .25s,transform .4s cubic-bezier(.3,1.5,.5,1)}
#toast.s{transform:translate(-50%,0)}
@media(hover:hover){
.ib:hover{border-color:var(--acc2);box-shadow:0 10px 20px -12px rgba(var(--ar),1);transform:translateY(-2px)}
.pills button:not(.on):hover{border-color:var(--acc2);color:var(--tx)}
.side a:not(.on):hover{background:rgba(var(--ar),.15);color:var(--tx)}
details:not([open]):hover{border-color:rgba(var(--ar),.45)}
summary:hover{background:rgba(var(--ar),.08)}
.btn:hover{transform:translateY(-2px);box-shadow:inset 0 1px 0 rgba(255,255,255,.28),0 14px 22px -10px rgba(var(--ar),1)}
}
/* one load sequence + motion that answers an action */
@media(prefers-reduced-motion:no-preference){
@keyframes rise{from{opacity:0;transform:translateY(14px)}}
@keyframes fade{from{opacity:0}}
@keyframes grow{from{transform:scaleY(0)}}
@keyframes dIn{from{opacity:0;transform:translateY(-6px)}}
@keyframes zin{from{opacity:0;transform:scale(.88)}}
html.ent #ui>*{animation:rise .5s cubic-bezier(.2,.8,.2,1) both}
html.ent #ui>:nth-child(n+2){animation-delay:.05s}html.ent #ui>:nth-child(n+3){animation-delay:.1s}html.ent #ui>:nth-child(n+4){animation-delay:.16s}html.ent #ui>:nth-child(n+5){animation-delay:.22s}html.ent #ui>:nth-child(n+6){animation-delay:.28s}html.ent #ui>:nth-child(n+7){animation-delay:.34s}
#ui,#sp,#st{animation:fade .2s both}
.bars.g i{animation:grow .6s cubic-bezier(.2,.8,.2,1) both;animation-delay:calc(min(var(--i,0),40)*10ms)}
details[open]>.in{animation:dIn .35s cubic-bezier(.2,.8,.2,1)}
.qm{animation:fade .2s}.qm #qrb{animation:zin .35s cubic-bezier(.3,1.5,.5,1)}
}
/* ===== bento grid (dashboard) ===== */
.bento{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-top:16px}
.bento>.c3{display:contents}
.bento .card{margin:0;min-width:0;border-radius:20px}
.bento #stats,.bento #os,.bento #sub,.bento #qrs,.bento #fc{grid-column:1/-1}
.bento .qf{width:100%;max-width:236px;padding:16px;border-radius:26px}
.bento .qf #qp{padding:10px;border-radius:14px}
.bento .qf #qp img,.bento .qf #qp canvas{width:100%!important;height:auto!important}
#ol{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,250px),1fr));gap:10px;align-items:start}
#ol details{margin:0}
@media(max-width:640px){
.bento #qrs{display:grid;grid-template-columns:auto 1fr;grid-template-areas:"f h" "f s" "f b";align-items:center;justify-items:start;gap:4px 16px;text-align:start}
.bento #qrs .hd{grid-area:h;margin:0}
.bento #qrs .qf{grid-area:f;width:118px;padding:10px;border-radius:20px}
.bento #qrs .qf #qp{padding:6px;border-radius:8px}
.bento #qrs .qf i{display:none}
.bento #qrs>small{grid-area:s}
.bento #qrs>.btn{grid-area:b;margin-top:6px}
}
@media(max-width:359px){.bento{grid-template-columns:minmax(0,1fr)}}
@media(min-width:641px){
.bento{grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.bento .card{border-radius:24px;padding:18px}
.bento .c3>.card{grid-row:1;flex-direction:column;align-items:flex-start;justify-content:space-between;gap:14px}
.bento .c3 b{font-size:26px}
.bento #stats{grid-column:1/3;grid-row:2}
.bento #sub{grid-column:1/3;grid-row:3}
.bento #qrs{grid-column:3;grid-row:2/4;justify-content:center}
.bento #os{grid-column:1/-1;grid-row:4}
}
/* ===== typography + badges ===== */
h1{font-size:clamp(21px,5.2vw,30px);font-weight:800;line-height:1.3;text-wrap:balance}
html[lang=en] h1{letter-spacing:-.02em}
h3,.hd h2{font-weight:700}
.c3 b,.sts b,#used{font-weight:800;font-variant-numeric:tabular-nums}
.c3 .card div>small:first-child{font-weight:600}
.yl,.xl{font-variant-numeric:tabular-nums}
.pills button{font-weight:600}
#s2,#s3,.c3 #v1{display:flex;align-items:center;gap:7px;width:fit-content;border:1px solid var(--bd);border-radius:999px;background:rgba(var(--ar),.1);line-height:1.7}
#s2,#s3{margin-top:5px;padding:1px 10px;font-size:12px;font-weight:700}
#s2:empty,#s3:empty{display:none}
.c3 #v1{margin:3px 0;padding:2px 13px 2px 11px;font-size:15px;font-weight:800}
.c3 #v1::before{content:"";width:8px;height:8px;flex:none;border-radius:50%;background:currentColor}
.ok #v1{background:rgba(34,230,176,.12);border-color:rgba(34,230,176,.4)}
.bad #v1{background:rgba(255,123,138,.12);border-color:rgba(255,123,138,.4)}
#c1[data-s=on_hold] #v1{color:#ffc857;background:rgba(255,200,87,.12);border-color:rgba(255,200,87,.4)}
:is(#s2,#s3)[data-tone=ok]{color:var(--grn);background:rgba(34,230,176,.12);border-color:rgba(34,230,176,.38)}
:is(#s2,#s3)[data-tone=warn]{color:#ffc857;background:rgba(255,200,87,.12);border-color:rgba(255,200,87,.4)}
:is(#s2,#s3)[data-tone=bad]{color:#ff7b8a;background:rgba(255,123,138,.12);border-color:rgba(255,123,138,.4)}
[data-theme=light] .ok #v1,[data-theme=light] :is(#s2,#s3)[data-tone=ok]{color:#067a5c}
[data-theme=light] .bad #v1,[data-theme=light] :is(#s2,#s3)[data-tone=bad]{color:#d3354d}
[data-theme=light] #c1[data-s=on_hold] #v1,[data-theme=light] :is(#s2,#s3)[data-tone=warn]{color:#a86a00}
.avb::after{content:"";position:absolute;inset:0;border-radius:50%;pointer-events:none}
.c3 #v1{position:relative}
.ok #v1::after{content:"";position:absolute;top:50%;width:8px;height:8px;margin-top:-4px;inset-inline-start:11px;border-radius:50%;background:currentColor;opacity:0;pointer-events:none}
html[dir=rtl] .ok #v1::after{inset-inline-start:13px}
.avb svg{position:relative;z-index:1}
@media(prefers-reduced-motion:no-preference){
.spb:not(.off) i::after,.ok #v1::after{animation:pl 1.8s ease-out infinite}
html[data-svc=ok] .avb::after{background:var(--grn);animation:pl 2.2s ease-out infinite}
}
@media(prefers-reduced-motion:reduce){.spb i{animation:none}}
/* ===== page + theme transitions (View Transitions API; older browsers keep the existing fades) ===== */
@media(prefers-reduced-motion:no-preference){
html.vt-theme::view-transition-old(root),html.vt-theme::view-transition-new(root){animation:none;mix-blend-mode:normal}
}
/* ===== glassmorphism layer: animated mesh + frosted surfaces ===== */
:root{--gl-f1:rgba(255,255,255,.14);--gl-f2:rgba(255,255,255,.035);--gl-hl:rgba(255,255,255,.36);--gl-bd:rgba(255,255,255,.13);--gl-b:12px;--gl-s:1.4;--gl-br:.95;--gl-sh:0 26px 50px -30px rgba(0,0,0,.7),0 2px 10px -4px rgba(0,0,0,.35);--gl-bo:1;--gl-n:.06}
[data-theme=light]{--gl-f1:rgba(255,255,255,.72);--gl-f2:rgba(255,255,255,.38);--gl-hl:#fff;--gl-bd:rgba(255,255,255,.8);--gl-s:1.6;--gl-br:1.03;--gl-sh:0 26px 46px -28px rgba(var(--ar),.55),0 2px 8px -4px rgba(var(--ar),.2);--gl-bo:.6;--gl-n:.04}
@media(max-width:640px){:root{--gl-b:10px}}
html.gl-lite{--gl-b:10px}
html::before,body::before,body::after{content:"";position:fixed;z-index:-1;pointer-events:none;border-radius:50%;opacity:var(--gl-bo)}
html::before{width:70vmax;height:70vmax;top:-26vmax;right:-20vmax;background:radial-gradient(closest-side,rgba(var(--ar),.5),transparent 72%)}
body::before{width:58vmax;height:58vmax;bottom:-24vmax;left:-18vmax;background:radial-gradient(closest-side,rgba(var(--ar),.34),transparent 72%)}
body::after{width:44vmax;height:44vmax;top:34%;left:38%;background:radial-gradient(closest-side,color-mix(in srgb,var(--hi) 30%,transparent),transparent 72%)}
html::after{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;opacity:var(--gl-n);background:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='160' height='160'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.8' numOctaves='2' stitchTiles='stitch'/%3E%3CfeColorMatrix type='saturate' values='0'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)'/%3E%3C/svg%3E")}
html.gl-lite::after{display:none}
@media(pointer:coarse){html::after{display:none}}
@media(prefers-reduced-motion:no-preference) and (hover:hover) and (pointer:fine){
html:not(.gl-lite)::before,html:not(.gl-lite) body::before,html:not(.gl-lite) body::after{will-change:transform}
@keyframes glA{to{transform:translate3d(-16vmax,12vmax,0) scale(1.18)}}
@keyframes glB{to{transform:translate3d(18vmax,-10vmax,0) scale(.88)}}
@keyframes glC{to{transform:translate3d(-12vmax,-14vmax,0) scale(1.25)}}
html::before{animation:glA 44s ease-in-out infinite alternate}
body::before{animation:glB 56s ease-in-out infinite alternate}
body::after{animation:glC 38s ease-in-out infinite alternate}
html.gl-lite::before,html.gl-lite body::before,html.gl-lite body::after{animation:none}
}
.card,.top,.bot,.side{background:linear-gradient(145deg,var(--gl-f1),var(--gl-f2)),var(--card);background:linear-gradient(145deg,var(--gl-f1),var(--gl-f2)),color-mix(in srgb,var(--card) 56%,transparent);-webkit-backdrop-filter:none;backdrop-filter:none;border-color:var(--gl-bd)}
.top,.bot{-webkit-backdrop-filter:blur(var(--gl-b)) saturate(var(--gl-s));backdrop-filter:blur(var(--gl-b)) saturate(var(--gl-s))}
html.gl-lite .top,html.gl-lite .bot{-webkit-backdrop-filter:none;backdrop-filter:none;background:var(--card)}
.card{position:relative;box-shadow:inset 0 1px 0 var(--gl-hl),inset 0 -1px 0 rgba(0,0,0,.1),var(--gl-sh)}
[data-theme=light] .card:not(.ok){box-shadow:inset 0 1px 0 var(--gl-hl),var(--gl-sh)}
.card.qc{background:linear-gradient(160deg,rgba(var(--ar),.24),transparent 72%),linear-gradient(145deg,var(--gl-f1),var(--gl-f2)),var(--card);background:linear-gradient(160deg,rgba(var(--ar),.24),transparent 72%),linear-gradient(145deg,var(--gl-f1),var(--gl-f2)),color-mix(in srgb,var(--card) 56%,transparent)}
.card::before{content:"";position:absolute;inset:-1px;border-radius:inherit;padding:1px;pointer-events:none;background:linear-gradient(140deg,var(--gl-hl),transparent 38%,transparent 62%,var(--gl-bd));-webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);mask-composite:exclude}
.card::after{content:"";position:absolute;inset:0;border-radius:inherit;pointer-events:none;opacity:0;transition:opacity .4s;background:radial-gradient(300px circle at var(--mx,50%) var(--my,0%),rgba(255,255,255,.14),transparent 62%)}
[data-theme=light] .card::after{background:radial-gradient(300px circle at var(--mx,50%) var(--my,0%),rgba(var(--ar),.1),transparent 62%)}
@media(hover:hover){.card:hover::after{opacity:1}}
.top{box-shadow:0 14px 32px -22px rgba(0,0,0,.6)}
[data-theme=light] .top{box-shadow:0 14px 32px -22px rgba(var(--ar),.5)}
.bot{--gl-b:14px;inset:auto max(12px,env(safe-area-inset-right)) calc(10px + env(safe-area-inset-bottom)) max(12px,env(safe-area-inset-left));padding:8px;border:1px solid var(--gl-bd);border-radius:26px;box-shadow:inset 0 1px 0 var(--gl-hl),var(--gl-sh)}
@media(max-width:899px){#toast{bottom:calc(90px + env(safe-area-inset-bottom))}}
.ib,.lgb{background:linear-gradient(145deg,var(--gl-f1),var(--gl-f2));border-color:var(--gl-bd);box-shadow:inset 0 1px 0 var(--gl-hl)}
.lgm{background:color-mix(in srgb,var(--pop) 94%,transparent);border-color:var(--gl-bd);box-shadow:inset 0 1px 0 var(--gl-hl),0 22px 48px -14px rgba(0,0,0,.5)}
@supports not ((backdrop-filter:blur(1px)) or (-webkit-backdrop-filter:blur(1px))){.card,.top,.bot,.side{background:var(--card)}.card.qc{background:linear-gradient(160deg,rgba(var(--ar),.22),var(--card) 60%)}}
@media(prefers-reduced-transparency:reduce){.card,.top,.bot,.side{background:var(--card);-webkit-backdrop-filter:none;backdrop-filter:none}.card.qc{background:linear-gradient(160deg,rgba(var(--ar),.22),var(--card) 60%)}html::after{display:none}}
@media(prefers-contrast:more){:root{--gl-bd:rgba(255,255,255,.4)}[data-theme=light]{--gl-bd:rgba(1,53,252,.5)}:root[data-accent=mono]{--gl-bd:rgba(255,255,255,.5)}:root[data-theme=light][data-accent=mono]{--gl-bd:rgba(0,0,0,.6)}}
/* ===== hero greeting card ===== */
@property --ha{syntax:"<angle>";inherits:false;initial-value:0deg}
@keyframes heroSpin{to{--ha:360deg}}
@keyframes heroPing{0%{box-shadow:0 0 0 0 rgba(34,230,176,.55)}70%,100%{box-shadow:0 0 0 10px rgba(34,230,176,0)}}
@keyframes heroWave{0%,60%,100%{transform:rotate(0)}10%,30%,50%{transform:rotate(16deg)}20%,40%{transform:rotate(-8deg)}}
.card.hero{--hw:.22;display:flex;align-items:center;gap:20px;padding:22px 26px;margin-top:0;border-radius:28px;isolation:isolate;background:radial-gradient(110% 160% at 100% 0%,rgba(var(--ar),var(--hw)),transparent 62%),linear-gradient(145deg,var(--gl-f1),var(--gl-f2)),color-mix(in srgb,var(--card) 56%,transparent)}
[data-theme=light] .card.hero{--hw:.09}
.hero-bg{position:absolute;inset:0;z-index:-1;border-radius:inherit;overflow:hidden;contain:paint;pointer-events:none}
.hero-bg i{position:absolute;inset-inline-end:-56px;top:-70px;width:220px;height:220px;border-radius:50%;background:conic-gradient(from 140deg,rgba(var(--ar),.55),transparent 55%,rgba(var(--ar),.3));filter:blur(26px);opacity:.4}
[data-theme=light] .hero-bg i{opacity:.14}
.hero-av{position:relative;flex:none;display:grid;place-items:center;width:64px;height:64px;border-radius:22px;font-size:28px;font-weight:800;line-height:1;color:var(--on);background:linear-gradient(135deg,var(--acc),var(--acc2));box-shadow:inset 0 1px 0 rgba(255,255,255,.4),0 14px 26px -12px rgba(var(--ar),.7)}
.hero-av::before{content:"";position:absolute;inset:-5px;padding:2px;border-radius:27px;pointer-events:none;background:conic-gradient(from var(--ha),var(--hi),transparent 35%,var(--acc2) 55%,transparent 85%,var(--hi));-webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);mask-composite:exclude;animation:heroSpin 7s linear infinite}
.hero-av::after{content:"";position:absolute;inset-inline-end:-4px;bottom:-4px;width:17px;height:17px;border-radius:50%;background:var(--grn);border:3px solid var(--bg);animation:heroPing 2.4s ease-out infinite}
html[data-svc=bad] .hero-av::after{background:#ff5d73;animation:none}
.hero-tx{min-width:0;display:grid;gap:7px;justify-items:start}
.hero-chip{display:inline-flex;align-items:center;gap:7px;padding:4px 13px 4px 11px;border-radius:999px;font-size:12px;font-weight:700;color:var(--at);background:rgba(var(--ar),.12);border:1px solid rgba(var(--ar),.24)}
.hero-wave{display:inline-block;font-style:normal;line-height:1;transform-origin:70% 75%;animation:heroWave 2.4s ease-in-out .7s 2}
.hero h1{font-size:clamp(22px,5.6vw,32px);line-height:1.3;font-weight:800;letter-spacing:-.01em;overflow-wrap:anywhere}
.hero-nm{background:linear-gradient(100deg,var(--tx),var(--acc2) 75%);-webkit-background-clip:text;background-clip:text;color:transparent}
.hero p{font-size:14px;line-height:1.8}
@media(max-width:520px){.card.hero{gap:15px;padding:18px;border-radius:24px}.hero-av{width:52px;height:52px;border-radius:18px;font-size:23px}.hero-av::before{border-radius:23px}.hero p{font-size:13px}}
@media(prefers-reduced-motion:reduce){.hero-av::before,.hero-av::after,.hero-wave{animation:none}}
/* ===== running-low reminder: tone colors match the data/days chips (warn = amber, bad = red) ===== */
#rm{--nr:255,200,87;display:flex;align-items:flex-start;gap:14px;border-color:rgba(var(--nr),.4);background:linear-gradient(150deg,rgba(var(--nr),.13),transparent 60%),var(--card)}
#rm[hidden],.rm-r[hidden],.rm-bar[hidden]{display:none}
#rm .ico{color:rgb(var(--nr));background:linear-gradient(150deg,rgba(var(--nr),.3),rgba(var(--nr),.07));box-shadow:inset 0 0 0 1px rgba(var(--nr),.4)}
.rm-tx{flex:1;min-width:0;display:grid;gap:10px}
.rm-tx h2{font-size:15px;font-weight:700;line-height:1.4}.rm-tx>p{font-size:13px;line-height:1.8;margin-top:-6px}
.rm-r{--nr:255,200,87;display:grid;gap:6px;font-size:13px}
.rm-r>span{display:flex;justify-content:space-between;align-items:baseline;gap:10px}
.rm-r b{color:rgb(var(--nr));font-variant-numeric:tabular-nums;white-space:nowrap}
.rm-bar{display:block;height:6px;border-radius:999px;overflow:hidden;background:rgba(var(--ar),.14)}
.rm-bar i{display:block;height:100%;border-radius:inherit;background:rgb(var(--nr))}
:is(#rm,.rm-r)[data-tone=bad]{--nr:255,123,138}
[data-theme=light] :is(#rm,.rm-r){--nr:168,106,0}[data-theme=light] :is(#rm,.rm-r)[data-tone=bad]{--nr:211,53,77}
#rma{justify-self:start;display:inline-flex;align-items:center;gap:6px;padding:8px 18px}#rma .material-icons{font-size:17px}
#rmx{margin:-4px;margin-inline-start:0;border-color:transparent;background:none;box-shadow:none;color:var(--mut)}#rmx:hover{color:var(--tx)}
@media(max-width:520px){#rm{gap:12px}#rm .ico{width:40px;height:40px}}
/* ===== expiry / data-limit notice (modal): colors come from the theme variables, text from T[L] ===== */
.nx{--nt:#ff7b8a;--nr:255,123,138;position:fixed;inset:var(--hh) 0 0;z-index:25;display:flex;padding:16px max(16px,env(safe-area-inset-right)) max(16px,env(safe-area-inset-bottom)) max(16px,env(safe-area-inset-left));overflow-y:auto;overscroll-behavior:contain;background:rgba(0,0,0,.68);-webkit-backdrop-filter:blur(8px);backdrop-filter:blur(8px)}
.nx[hidden]{display:none}
.nx[data-k=vol]{--nt:#ffc857;--nr:255,200,87}
[data-theme=light] .nx{--nt:#d3354d;--nr:211,53,77;background:rgba(14,20,60,.4)}
[data-theme=light] .nx[data-k=vol]{--nt:#a86a00;--nr:240,150,10}
.nx .nxc{width:min(100%,400px);margin:auto;padding:30px 24px 18px;display:grid;justify-items:center;gap:10px;text-align:center;border-radius:28px;border-color:rgba(var(--nr),.4);background:radial-gradient(120% 80% at 50% 0%,rgba(var(--nr),.2),transparent 65%),linear-gradient(145deg,var(--gl-f1),var(--gl-f2)),var(--pop)}
.nxi{position:relative;display:grid;place-items:center;width:96px;height:96px;margin-bottom:6px;border-radius:32px;color:var(--nt);background:linear-gradient(150deg,rgba(var(--nr),.36),rgba(var(--nr),.08));box-shadow:inset 0 0 0 1px rgba(var(--nr),.45),0 18px 34px -14px rgba(var(--nr),.75)}
.nxi svg{position:relative;z-index:1;width:52px;height:52px}
.nxi::before,.nxi::after{content:"";position:absolute;inset:-6px;border-radius:38px;border:2px solid rgba(var(--nr),.55);opacity:0;pointer-events:none}
.nx[data-k=exp] .i-v,.nx[data-k=vol] .i-e{display:none}
.nxc h2{margin:0;font-size:clamp(20px,5.4vw,24px);line-height:1.45;font-weight:800;color:var(--tx);overflow-wrap:anywhere}
.nxd{margin:0;font-size:14px;line-height:1.9}
.nxm{margin:0;display:inline-flex;align-items:center;padding:5px 14px;border-radius:999px;font-size:12.5px;font-weight:700;color:var(--nt);background:rgba(var(--nr),.12);border:1px solid rgba(var(--nr),.4)}
.nxm:empty{display:none}
.nxb{display:flex;align-items:center;justify-content:center;gap:12px;width:100%;margin-top:8px;padding:12px 22px;border-radius:999px;color:var(--on);text-decoration:none;font-weight:700;font-size:15px;background:linear-gradient(135deg,var(--acc),var(--acc2));box-shadow:inset 0 1px 0 rgba(255,255,255,.28),0 14px 26px -12px rgba(var(--ar),.95);transition:transform .25s cubic-bezier(.3,1.5,.5,1),box-shadow .25s}
.nxb svg{flex:none;width:22px;height:22px}
.nxl{display:grid;gap:1px;text-align:center;line-height:1.4}
.nxbi{font-size:12px;font-weight:600;opacity:.8;letter-spacing:.2px;unicode-bidi:isolate}
.nxb:hover{transform:translateY(-2px)}.nxb:active{transform:scale(.97)}
.nxk{margin-top:2px;padding:8px 18px;border:0;border-radius:999px;background:none;color:var(--mut);font:inherit;font-size:13px;cursor:pointer;transition:color .2s,background .2s}
.nxk:hover{color:var(--tx);background:rgba(var(--ar),.1)}
.nxb:focus-visible,.nxk:focus-visible{outline:2px solid var(--acc2);outline-offset:3px}
@media(max-width:520px){.nx .nxc{padding:26px 18px 16px;border-radius:24px}.nxi{width:84px;height:84px;border-radius:28px}.nxi svg{width:46px;height:46px}}
@media(prefers-reduced-motion:no-preference){
@keyframes nxFade{from{opacity:0}}
@keyframes nxIn{from{opacity:0;transform:translateY(18px) scale(.94)}}
@keyframes nxPop{from{opacity:0;transform:scale(.5) rotate(-12deg)}}
@keyframes nxRing{0%{transform:scale(.9);opacity:.8}100%{transform:scale(1.42);opacity:0}}
.nx:not([hidden]){animation:nxFade .25s both}
.nx:not([hidden]) .nxc{animation:nxIn .45s cubic-bezier(.3,1.4,.5,1) both}
.nxi svg{animation:nxPop .6s .15s cubic-bezier(.3,1.5,.5,1) both}
.nxi::before{animation:nxRing 2.4s ease-out .5s infinite}.nxi::after{animation:nxRing 2.4s ease-out 1.7s infinite}
}
@media(prefers-reduced-motion:reduce){.nxi::before{opacity:.45}}
/* ===== Christmas theme: "midnight emerald & champagne". Quiet and luxurious: deep emerald night, fine gold rays and rings,
   drifting gold dust (canvas), champagne-gold buttons and chart, a line-art gold tree on the hero. ===== */
:root[data-accent=xmas]{--xg1:#d8b878;--xg2:#f3e2b8;--xg3:#a8823f;--lg:linear-gradient(140deg,#17503f,#04120d)}
:root[data-theme=light][data-accent=xmas]{--xg1:#b08a3e;--xg2:#c9a254;--xg3:#8a6a2c;--lg:linear-gradient(140deg,#17604a,#062a1f)}
:root[data-accent=xmas] body{background:radial-gradient(1200px 700px at 50% -16%,rgba(30,104,78,.36),transparent 65%),radial-gradient(900px 600px at 100% 110%,rgba(216,184,120,.07),transparent 60%),linear-gradient(180deg,#030b08,var(--bg) 50%,#020705)}
:root[data-theme=light][data-accent=xmas] body{background:radial-gradient(1200px 700px at 50% -16%,rgba(214,232,222,.95),transparent 65%),radial-gradient(900px 600px at 100% 110%,rgba(201,162,84,.12),transparent 60%),linear-gradient(180deg,#fbf9f4,var(--bg) 50%,#f1ede3)}
:root[data-accent=xmas]::before{background:radial-gradient(closest-side,rgba(30,120,90,.2),transparent 72%)}
:root[data-accent=xmas] body::before{background:radial-gradient(closest-side,rgba(216,184,120,.09),transparent 72%)}
:root[data-accent=xmas] body::after{background:radial-gradient(closest-side,rgba(20,80,60,.16),transparent 72%)}
:root[data-theme=light][data-accent=xmas]::before{background:radial-gradient(closest-side,rgba(150,200,175,.22),transparent 72%)}
:root[data-theme=light][data-accent=xmas] body::before{background:radial-gradient(closest-side,rgba(201,162,84,.12),transparent 72%)}
:root[data-accent=xmas] .logo{box-shadow:inset 0 0 0 1px rgba(216,184,120,.6),0 8px 22px -10px rgba(216,184,120,.5)}
/* sky layer: a soft gold halo, a slowly turning starburst of hairline rays, and fine concentric rings in the corner */
#xbg{display:none}
:root[data-accent=xmas] #xbg{display:block;position:fixed;inset:0;z-index:-1;pointer-events:none;overflow:hidden}
#xbg i{position:absolute;display:block}
.xb-glow{left:50%;top:-26vh;width:130vw;height:62vh;transform:translateX(-50%);background:radial-gradient(closest-side,rgba(216,184,120,.11),transparent 72%)}
[data-theme=light] .xb-glow{background:radial-gradient(closest-side,rgba(201,162,84,.16),transparent 72%)}
.xb-ray{left:50%;top:0;width:200vmax;height:200vmax;margin:-100vmax 0 0 -100vmax;background:repeating-conic-gradient(rgba(232,207,152,.075) 0 .28deg,transparent .28deg 5deg);-webkit-mask-image:radial-gradient(closest-side,#000,rgba(0,0,0,.35) 24%,transparent 48%);mask-image:radial-gradient(closest-side,#000,rgba(0,0,0,.35) 24%,transparent 48%)}
[data-theme=light] .xb-ray{background:repeating-conic-gradient(rgba(168,130,63,.11) 0 .28deg,transparent .28deg 5deg)}
.xb-ring{left:-34vmax;bottom:-34vmax;width:84vmax;height:84vmax;background:repeating-radial-gradient(circle,transparent 0 46px,rgba(216,184,120,.09) 47px 48px);-webkit-mask-image:radial-gradient(closest-side,#000 25%,transparent);mask-image:radial-gradient(closest-side,#000 25%,transparent)}
[data-theme=light] .xb-ring{background:repeating-radial-gradient(circle,transparent 0 46px,rgba(168,130,63,.13) 47px 48px)}
/* gold dust: one low-res canvas (js), above the blurred header/nav so moving particles never force their backdrop blur to recompute */
#snow{display:none}
:root[data-accent=xmas] #snow{display:block;position:fixed;inset:0;width:100%;height:100%;z-index:31;pointer-events:none}
/* header: a single gold hairline */
:root[data-accent=xmas] .top::after{height:1px;background:linear-gradient(90deg,transparent,var(--xg3) 15%,var(--xg2) 50%,var(--xg3) 85%,transparent)}
:root[data-theme=light][data-accent=xmas] .top{box-shadow:0 14px 32px -22px rgba(10,60,44,.35)}
.gar{display:none}
.gar i{position:absolute;inset:0;background-repeat:repeat-x;background-size:120px 28px}
/* surfaces: deep glass with a champagne edge */
:root[data-accent=xmas] .card:not(.hero):not(.qc):not(.nxc){background:linear-gradient(145deg,var(--gl-f1),var(--gl-f2)),color-mix(in srgb,var(--card) 92%,transparent)}
:root[data-accent=xmas] .card.hero{background:radial-gradient(120% 160% at 100% 0%,rgba(216,184,120,.1),transparent 55%),radial-gradient(90% 140% at 0% 100%,rgba(30,110,82,.22),transparent 60%),linear-gradient(145deg,var(--gl-f1),var(--gl-f2)),color-mix(in srgb,var(--card) 92%,transparent)}
:root[data-theme=light][data-accent=xmas] .card.hero{background:radial-gradient(120% 160% at 100% 0%,rgba(201,162,84,.14),transparent 55%),radial-gradient(90% 140% at 0% 100%,rgba(31,110,85,.08),transparent 60%),linear-gradient(145deg,var(--gl-f1),var(--gl-f2)),color-mix(in srgb,var(--card) 92%,transparent)}
:root[data-accent=xmas] .side{background:transparent;border-color:transparent}
:root[data-accent=xmas] .card{box-shadow:inset 0 1px 0 var(--gl-hl),0 30px 60px -38px rgba(0,0,0,.9)}
:root[data-theme=light][data-accent=xmas] .card:not(.ok){box-shadow:inset 0 1px 0 #fff,0 24px 44px -30px rgba(10,60,44,.3),0 2px 8px -4px rgba(10,60,44,.1)}
:root[data-accent=xmas] .ico{color:var(--xg2);background:linear-gradient(150deg,rgba(216,184,120,.16),rgba(216,184,120,.03));box-shadow:inset 0 0 0 1px rgba(216,184,120,.38)}
:root[data-theme=light][data-accent=xmas] .ico{color:var(--acc);background:linear-gradient(150deg,rgba(15,74,56,.1),rgba(15,74,56,.03));box-shadow:inset 0 0 0 1px rgba(176,138,62,.45)}
:root[data-accent=xmas] .ok .ico{color:var(--grn);background:linear-gradient(150deg,rgba(34,230,176,.28),rgba(34,230,176,.06));box-shadow:inset 0 0 0 1px rgba(34,230,176,.4)}
:root[data-accent=xmas] .bad .ico{color:#ff7b8a;background:linear-gradient(150deg,rgba(255,123,138,.3),rgba(255,123,138,.06));box-shadow:inset 0 0 0 1px rgba(255,123,138,.42)}
:root[data-accent=xmas] .card.qc{background:radial-gradient(90% 60% at 50% 0%,rgba(216,184,120,.12),transparent 70%),linear-gradient(145deg,var(--gl-f1),var(--gl-f2)),color-mix(in srgb,var(--card) 92%,transparent)}
:root[data-theme=light][data-accent=xmas] .card.qc{background:radial-gradient(90% 60% at 50% 0%,rgba(201,162,84,.12),transparent 70%),linear-gradient(145deg,var(--gl-f1),var(--gl-f2)),color-mix(in srgb,var(--card) 92%,transparent)}
:root[data-accent=xmas] .qf{background:linear-gradient(135deg,#8a6a2c,#f1dcae 42%,#c9a35c 70%,#f6e7c1);box-shadow:0 18px 44px -14px rgba(216,184,120,.45),0 0 0 1px rgba(255,240,210,.35) inset}
:root[data-accent=xmas] .hero-nm{background:linear-gradient(100deg,#f6e7c1,#d8b878 50%,#fff4d6);-webkit-background-clip:text;background-clip:text}
:root[data-theme=light][data-accent=xmas] .hero-nm{background:linear-gradient(100deg,#0f4a38,#8a6a2c 80%);-webkit-background-clip:text;background-clip:text}
:root[data-accent=xmas] .hero-chip{color:var(--xg2);background:rgba(216,184,120,.07);border-color:rgba(216,184,120,.32)}
:root[data-theme=light][data-accent=xmas] .hero-chip{color:#7a5c22;background:rgba(201,162,84,.09);border-color:rgba(176,138,62,.38)}
/* chart: champagne bars with a bright rim (emerald in light mode) */
:root[data-accent=xmas] .bars i{background:linear-gradient(to top,rgba(168,130,63,.5),var(--xg1) 55%,var(--xg2));box-shadow:inset 0 1px 0 rgba(255,255,255,.7)}
:root[data-theme=light][data-accent=xmas] .bars i{background:linear-gradient(to top,#0f4a38,#1f6e55 62%,#c9a254);box-shadow:inset 0 1px 0 rgba(255,255,255,.5)}
:root[data-accent=xmas] .bars{background:repeating-linear-gradient(to top,rgba(216,184,120,.12) 0 1px,transparent 1px 25%)}
/* hero: countdown chip and the line-art tree */
.hero-chips{display:flex;flex-wrap:wrap;gap:6px}
.xchip,.xdec{display:none}
:root[data-accent=xmas] .xchip{display:inline-flex}
.xchip svg{width:13px;height:13px;flex:none}
:root[data-accent=xmas] .xdec{display:block;position:absolute;bottom:12px;inset-inline-end:28px;width:92px;pointer-events:none;z-index:1;filter:drop-shadow(0 0 10px rgba(216,184,120,.25))}
.xdec svg{display:block;width:100%;height:auto;overflow:visible}
:root[data-accent=xmas] .card.hero{padding-inline-end:140px}
.xst,.xsp,.xdt,.xgw{transform-box:fill-box;transform-origin:50% 50%}
@media(max-width:520px){:root[data-accent=xmas] .card.hero{padding-inline-end:84px}:root[data-accent=xmas] .xdec{width:58px;inset-inline-end:14px;bottom:14px}:root[data-accent=xmas] .hero-chip:not(.xchip){display:none}}
@media(prefers-reduced-motion:no-preference){
@keyframes xTw{0%,100%{opacity:.3;transform:scale(.6)}50%{opacity:1;transform:scale(1)}}
@keyframes xSt{0%,100%{transform:scale(1) rotate(0)}50%{transform:scale(1.14) rotate(45deg)}}
@keyframes xGw{50%{opacity:.55;transform:scale(.85)}}
@keyframes xRay{to{transform:rotate(360deg)}}
:root[data-accent=xmas] .xst{animation:xSt 6s ease-in-out infinite}
:root[data-accent=xmas] .xgw{animation:xGw 6s ease-in-out infinite}
:root[data-accent=xmas] .xsp,:root[data-accent=xmas] .xdt{animation:xTw 3.6s ease-in-out infinite}
:root[data-accent=xmas] .xs1,:root[data-accent=xmas] .xd1{animation-delay:-1.2s}:root[data-accent=xmas] .xs2,:root[data-accent=xmas] .xd2{animation-delay:-2.4s}
:root[data-accent=xmas]:not(.gl-lite) .xb-ray{animation:xRay 300s linear infinite}
}
/* theme-card thumbnail in Settings */
.tc[data-a=xmas] i{background:repeating-conic-gradient(from 0deg at 50% 0%,rgba(243,226,184,.07) 0 .5deg,transparent .5deg 9deg),radial-gradient(120% 90% at 50% 0%,#1c5a45,#06180f 72%)}
.tc[data-a=xmas] i::after{width:42px;height:54px;bottom:7px;inset-inline-end:12px;opacity:1;filter:drop-shadow(0 0 7px rgba(243,226,184,.55));background:url("data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 120 150%27%3E%3Cdefs%3E%3ClinearGradient id=%27g%27 x1=%270%27 y1=%270%27 x2=%271%27 y2=%271%27%3E%3Cstop offset=%270%27 stop-color=%27%23f6e7c1%27/%3E%3Cstop offset=%27.55%27 stop-color=%27%23d8b878%27/%3E%3Cstop offset=%271%27 stop-color=%27%23a8823f%27/%3E%3C/linearGradient%3E%3C/defs%3E%3Cg fill=%27none%27 stroke=%27url(%23g)%27 stroke-width=%273%27 stroke-linecap=%27round%27%3E%3Cpath d=%27M60 36L38 68M60 36L82 68M60 54L30 96M60 54L90 96M60 74L22 126M60 74L98 126%27/%3E%3Cpath d=%27M60 126V137M47 140H73%27 opacity=%27.6%27/%3E%3Cpath d=%27M60 36V126%27 opacity=%27.22%27/%3E%3C/g%3E%3Cg fill=%27url(%23g)%27%3E%3Cpath d=%27M60 7C62.86 17.14 62.86 17.14 73 20C62.86 22.86 62.86 22.86 60 33C57.14 22.86 57.14 22.86 47 20C57.14 17.14 57.14 17.14 60 7Z%27/%3E%3C/g%3E%3C/svg%3E") 0 0/100% 100% no-repeat}
@media(prefers-contrast:more){:root[data-accent=xmas]{--gl-bd:rgba(243,226,184,.55)}:root[data-theme=light][data-accent=xmas]{--gl-bd:rgba(10,60,44,.55)}}
/* ===== Yalda theme: longest night of the year. Moonlit starry sky, a skyline of domes and windcatchers with lit windows,
   a pomegranate-seed garland under the header, and a watermelon, pomegranate and candle on the hero. All CSS, no canvas. ===== */
:root[data-accent=yalda]{--ygo:#f2c06d;--ygo2:#ffe2a8;--yc1:rgba(92,26,58,.55);--yc2:#1c0714}
:root[data-theme=light][data-accent=yalda]{--ygo:#b9801a;--ygo2:#d9a440;--yc1:rgba(190,120,130,.28);--yc2:rgba(130,52,74,.42)}
:root[data-accent=yalda] body{background:radial-gradient(1100px 620px at 50% -20%,rgba(70,30,110,.42),transparent 70%),linear-gradient(180deg,#0b0312 0%,var(--bg) 50%,#1d0612 100%)}
:root[data-theme=light][data-accent=yalda] body{background:radial-gradient(1100px 600px at 50% -18%,rgba(255,206,160,.45),transparent 70%),linear-gradient(180deg,#f6ece8 0%,var(--bg) 50%,#f6e6dc 100%)}
:root[data-accent=yalda]::before{background:radial-gradient(closest-side,rgba(120,50,170,.24),transparent 72%)}
:root[data-accent=yalda] body::before{background:radial-gradient(closest-side,rgba(200,20,60,.2),transparent 72%)}
:root[data-accent=yalda] body::after{background:radial-gradient(closest-side,rgba(245,185,85,.14),transparent 72%)}
:root[data-theme=light][data-accent=yalda]::before{background:radial-gradient(closest-side,rgba(230,150,120,.22),transparent 72%)}
:root[data-accent=yalda] .logo{position:relative;background:linear-gradient(135deg,#d0143a,#7a0a24);box-shadow:inset 0 1px 0 rgba(255,255,255,.3),0 8px 18px -8px rgba(208,20,58,.7)}
:root[data-accent=yalda] .logo::after{content:"";position:absolute;top:-9px;left:-6px;width:20px;height:22px;transform:rotate(-14deg);pointer-events:none;filter:drop-shadow(0 2px 2px rgba(0,0,0,.3));background:url("data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 width=%2722%27 height=%2724%27 viewBox=%270 0 22 24%27%3E%3Cdefs%3E%3CradialGradient id=%27p%27 cx=%27.36%27 cy=%27.32%27 r=%27.8%27%3E%3Cstop offset=%270%27 stop-color=%27%23ff9a9a%27/%3E%3Cstop offset=%27.45%27 stop-color=%27%23d0143a%27/%3E%3Cstop offset=%271%27 stop-color=%27%235c0614%27/%3E%3C/radialGradient%3E%3C/defs%3E%3Cpath d=%27M7.5 6.5l1-5 1.4 3 1.1-3.5 1.1 3.5 1.4-3 1 5z%27 fill=%27%238f0a20%27/%3E%3Ccircle cx=%2711%27 cy=%2714%27 r=%279%27 fill=%27url(%23p)%27/%3E%3Cellipse cx=%277.8%27 cy=%2710.6%27 rx=%272.6%27 ry=%271.5%27 fill=%27%23fff%27 opacity=%27.45%27 transform=%27rotate(-32 7.8 10.6)%27/%3E%3C/svg%3E") 0 0/100% 100% no-repeat}
/* sky layer behind the page */
#ybg{display:none}
:root[data-accent=yalda] #ybg{display:block;position:fixed;inset:0;z-index:-1;pointer-events:none;overflow:hidden}
#ybg i{position:absolute;display:block}
.yb-s1,.yb-s2{inset:0 0 30%;-webkit-mask-image:linear-gradient(#000 45%,transparent);mask-image:linear-gradient(#000 45%,transparent)}
.yb-s1{background:radial-gradient(1px 1px at 18px 26px,#fff,transparent),radial-gradient(1px 1px at 92px 64px,#ffe9c4,transparent),radial-gradient(1.4px 1.4px at 150px 18px,#fff,transparent),radial-gradient(1px 1px at 200px 120px,#fff,transparent),radial-gradient(1px 1px at 46px 150px,#ffe9c4,transparent),radial-gradient(1.2px 1.2px at 126px 190px,#fff,transparent),radial-gradient(1px 1px at 230px 210px,#fff,transparent) 0 0/240px 240px;opacity:.8}
.yb-s2{background:radial-gradient(1.6px 1.6px at 60px 40px,#fff,transparent),radial-gradient(1.3px 1.3px at 250px 110px,#ffe2a8,transparent),radial-gradient(1.8px 1.8px at 170px 230px,#fff,transparent),radial-gradient(1.2px 1.2px at 320px 300px,#fff,transparent),radial-gradient(1.5px 1.5px at 30px 280px,#ffe2a8,transparent) 0 0/360px 360px}
[data-theme=light] .yb-s1,[data-theme=light] .yb-s2{display:none}
.yb-mo{bottom:150px;left:max(28px,calc(50% - 560px));width:92px;height:92px;border-radius:50%;background:radial-gradient(circle at 64% 30%,rgba(190,150,100,.28) 0 7px,transparent 8px),radial-gradient(circle at 34% 62%,rgba(190,150,100,.22) 0 10px,transparent 11px),radial-gradient(circle at 70% 70%,rgba(190,150,100,.2) 0 5px,transparent 6px),radial-gradient(circle at 40% 36%,#fffaf0,#f6e2b8 58%,#e2c08a);box-shadow:0 0 36px 8px rgba(255,214,150,.28),0 0 140px 50px rgba(255,190,120,.12)}
[data-theme=light] .yb-mo{opacity:.55;box-shadow:0 0 40px 14px rgba(255,190,120,.3)}
.yb-c1,.yb-c2,.yb-wn{left:0;right:0;bottom:0;height:110px;-webkit-mask-repeat:repeat-x;mask-repeat:repeat-x;-webkit-mask-position:0 100%;mask-position:0 100%;-webkit-mask-image:url("data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 width=%27480%27 height=%27110%27 viewBox=%270 0 480 110%27%3E%3Cpath fill-rule=%27evenodd%27 d=%27M0 110V70H40V30H58V66H60A30 30 0 0 1 120 66V74H170V40H184V62H240V70A20 20 0 0 1 280 70V78H330V22H350V68H410V72A25 25 0 0 1 460 72V76H480V110ZM44 34h2v12h-2zM50 34h2v12h-2zM174 44h2v10h-2zM178 44h2v10h-2zM334 26h2v14h-2zM338 26h2v14h-2zM342 26h2v14h-2z%27/%3E%3C/svg%3E");mask-image:url("data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 width=%27480%27 height=%27110%27 viewBox=%270 0 480 110%27%3E%3Cpath fill-rule=%27evenodd%27 d=%27M0 110V70H40V30H58V66H60A30 30 0 0 1 120 66V74H170V40H184V62H240V70A20 20 0 0 1 280 70V78H330V22H350V68H410V72A25 25 0 0 1 460 72V76H480V110ZM44 34h2v12h-2zM50 34h2v12h-2zM174 44h2v10h-2zM178 44h2v10h-2zM334 26h2v14h-2zM338 26h2v14h-2zM342 26h2v14h-2z%27/%3E%3C/svg%3E")}
.yb-c1{height:88px;bottom:18px;background:var(--yc1);-webkit-mask-size:384px 88px;mask-size:384px 88px;-webkit-mask-position:150px 100%;mask-position:150px 100%}
.yb-c2{background:var(--yc2)}
.yb-wn{-webkit-mask:none;mask:none;background:url("data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 width=%27480%27 height=%27110%27 viewBox=%270 0 480 110%27%3E%3Cg fill=%27%23ffc964%27%3E%3Crect x=%2712%27 y=%2782%27 width=%276%27 height=%278%27 rx=%271.2%27/%3E%3Crect x=%2778%27 y=%2778%27 width=%277%27 height=%2711%27 rx=%271.2%27/%3E%3Crect x=%2797%27 y=%2778%27 width=%277%27 height=%2711%27 rx=%271.2%27/%3E%3Crect x=%27197%27 y=%2774%27 width=%276%27 height=%278%27 rx=%271.2%27/%3E%3Crect x=%27221%27 y=%2774%27 width=%276%27 height=%278%27 rx=%271.2%27/%3E%3Crect x=%27255%27 y=%2782%27 width=%275%27 height=%277%27 rx=%271.2%27/%3E%3Crect x=%27301%27 y=%2788%27 width=%276%27 height=%278%27 rx=%271.2%27/%3E%3Crect x=%27363%27 y=%2780%27 width=%276%27 height=%278%27 rx=%271.2%27/%3E%3Crect x=%27389%27 y=%2780%27 width=%276%27 height=%278%27 rx=%271.2%27/%3E%3Crect x=%27431%27 y=%2784%27 width=%276%27 height=%279%27 rx=%271.2%27/%3E%3C/g%3E%3C/svg%3E") repeat-x 0 100%/480px 110px;opacity:.85;filter:drop-shadow(0 0 4px rgba(255,190,90,.8))}
[data-theme=light] .yb-wn{opacity:.5;filter:none}
@media(max-width:640px){.yb-mo{width:52px;height:52px;bottom:118px;left:7vw}.yb-c1{height:62px;bottom:12px;-webkit-mask-size:270px 62px;mask-size:270px 62px}.yb-c2{height:77px;-webkit-mask-size:336px 77px;mask-size:336px 77px}.yb-wn{height:77px;background-size:336px 77px}}
@media(min-width:900px){:root[data-accent=yalda] .main{padding-bottom:140px}}
/* header: gold hairline and a garland of pomegranate seeds */
:root[data-accent=yalda] .top::after{height:1px;background:linear-gradient(90deg,transparent,var(--ygo) 20%,var(--ygo2) 50%,var(--ygo) 80%,transparent)}
:root[data-theme=light][data-accent=yalda] .top{box-shadow:0 14px 32px -22px rgba(110,20,45,.4)}
:root[data-accent=yalda] .gar{display:block;position:absolute;inset:100% 0 auto;height:28px;margin-top:-3px;pointer-events:none;z-index:2;background:url("data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 width=%27120%27 height=%2728%27 viewBox=%270 0 120 28%27%3E%3Cpath d=%27M0 3Q60 17 120 3%27 fill=%27none%27 stroke=%27%23d4a45a%27 stroke-width=%271.1%27 opacity=%27.85%27/%3E%3C/svg%3E") repeat-x 0 0/120px 28px}
:root[data-accent=yalda] .gar i:nth-child(1){background-image:url("data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 width=%27120%27 height=%2728%27 viewBox=%270 0 120 28%27%3E%3Cdefs%3E%3CradialGradient id=%27a%27 cx=%27.4%27 cy=%27.35%27 r=%27.75%27%3E%3Cstop offset=%270%27 stop-color=%27%23ff8fa0%27/%3E%3Cstop offset=%27.5%27 stop-color=%27%23e01d44%27/%3E%3Cstop offset=%271%27 stop-color=%27%237a0718%27/%3E%3C/radialGradient%3E%3C/defs%3E%3Cpath d=%27M20 7v4%27 stroke=%27%23d4a45a%27 stroke-width=%27.8%27/%3E%3Cellipse cx=%2720%27 cy=%2714.4%27 rx=%272.7%27 ry=%273.6%27 fill=%27url(%23a)%27/%3E%3Cellipse cx=%2719.1%27 cy=%2713%27 rx=%27.8%27 ry=%271.1%27 fill=%27%23fff%27 opacity=%27.75%27/%3E%3Cpath d=%27M60 10v4%27 stroke=%27%23d4a45a%27 stroke-width=%27.8%27/%3E%3Cellipse cx=%2760%27 cy=%2717.4%27 rx=%272.7%27 ry=%273.6%27 fill=%27url(%23a)%27/%3E%3Cellipse cx=%2759.1%27 cy=%2716%27 rx=%27.8%27 ry=%271.1%27 fill=%27%23fff%27 opacity=%27.75%27/%3E%3Cpath d=%27M100 7v4%27 stroke=%27%23d4a45a%27 stroke-width=%27.8%27/%3E%3Cellipse cx=%27100%27 cy=%2714.4%27 rx=%272.7%27 ry=%273.6%27 fill=%27url(%23a)%27/%3E%3Cellipse cx=%2799.1%27 cy=%2713%27 rx=%27.8%27 ry=%271.1%27 fill=%27%23fff%27 opacity=%27.75%27/%3E%3C/svg%3E")}
:root[data-accent=yalda] .gar i:nth-child(2){background-image:url("data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 width=%27120%27 height=%2728%27 viewBox=%270 0 120 28%27%3E%3Cdefs%3E%3CradialGradient id=%27g%27%3E%3Cstop offset=%270%27 stop-color=%27%23ff5a78%27 stop-opacity=%27.7%27/%3E%3Cstop offset=%271%27 stop-color=%27%23ff5a78%27 stop-opacity=%270%27/%3E%3C/radialGradient%3E%3C/defs%3E%3Ccircle cx=%2720%27 cy=%2714.4%27 r=%278%27 fill=%27url(%23g)%27/%3E%3Ccircle cx=%27100%27 cy=%2714.4%27 r=%278%27 fill=%27url(%23g)%27/%3E%3Ccircle cx=%2760%27 cy=%2717.4%27 r=%275%27 fill=%27url(%23g)%27 opacity=%27.5%27/%3E%3C/svg%3E");opacity:.6}
/* surfaces */
:root[data-accent=yalda] .card:not(.hero):not(.qc):not(.nxc){background:linear-gradient(145deg,var(--gl-f1),var(--gl-f2)),color-mix(in srgb,var(--card) 90%,transparent)}
:root[data-accent=yalda] .card.hero{background:radial-gradient(110% 160% at 100% 0%,rgba(245,185,85,.12),transparent 60%),radial-gradient(80% 120% at 0% 100%,rgba(200,20,60,.16),transparent 60%),linear-gradient(145deg,var(--gl-f1),var(--gl-f2)),color-mix(in srgb,var(--card) 90%,transparent)}
:root[data-accent=yalda] .side{background:transparent;border-color:transparent}
:root[data-accent=yalda] .main{padding-top:34px}
:root[data-accent=yalda] .card{box-shadow:inset 0 1px 0 var(--gl-hl),inset 0 -1px 0 rgba(0,0,0,.12),0 30px 60px -38px rgba(0,0,0,.85),0 0 0 1px rgba(245,185,85,.03)}
:root[data-theme=light][data-accent=yalda] .card:not(.ok){box-shadow:inset 0 1px 0 #fff,0 26px 46px -30px rgba(110,20,45,.36),0 2px 8px -4px rgba(110,20,45,.14)}
:root[data-accent=yalda] .ico{color:var(--ygo2);background:linear-gradient(150deg,rgba(192,20,60,.55),rgba(110,10,34,.25));box-shadow:inset 0 0 0 1px rgba(245,185,85,.35),0 10px 20px -12px rgba(192,20,60,.9)}
:root[data-theme=light][data-accent=yalda] .ico{color:var(--acc);background:linear-gradient(150deg,rgba(var(--ar),.16),rgba(var(--ar),.05));box-shadow:inset 0 0 0 1px rgba(var(--ar),.26)}
:root[data-accent=yalda] .ok .ico{color:var(--grn);background:linear-gradient(150deg,rgba(34,230,176,.32),rgba(34,230,176,.07));box-shadow:inset 0 0 0 1px rgba(34,230,176,.42)}
:root[data-accent=yalda] .bad .ico{color:#ff7b8a;background:linear-gradient(150deg,rgba(255,123,138,.32),rgba(255,123,138,.07));box-shadow:inset 0 0 0 1px rgba(255,123,138,.42)}
:root[data-accent=yalda] .card.qc{background:radial-gradient(90% 60% at 50% 0%,rgba(245,185,85,.13),transparent 70%),linear-gradient(145deg,var(--gl-f1),var(--gl-f2)),color-mix(in srgb,var(--card) 90%,transparent)}
:root[data-theme=light][data-accent=yalda] .card.qc{background:radial-gradient(90% 60% at 50% 0%,rgba(201,138,26,.1),transparent 70%),linear-gradient(145deg,var(--gl-f1),var(--gl-f2)),color-mix(in srgb,var(--card) 90%,transparent)}
:root[data-accent=yalda] .qf{background:linear-gradient(135deg,#8f0a28,#d8264c 45%,var(--ygo) 100%);box-shadow:0 18px 44px -10px rgba(192,20,60,.55),0 0 0 1px rgba(255,226,170,.25) inset}
:root[data-accent=yalda] .hero-nm{background:linear-gradient(100deg,var(--ygo2),var(--ygo) 45%,#ff6f86);-webkit-background-clip:text;background-clip:text}
:root[data-theme=light][data-accent=yalda] .hero-nm{background:linear-gradient(100deg,#9a5f0c,var(--acc) 70%);-webkit-background-clip:text;background-clip:text}
:root[data-accent=yalda] .hero-chip{color:var(--ygo2);background:rgba(245,185,85,.1);border-color:rgba(245,185,85,.28)}
:root[data-theme=light][data-accent=yalda] .hero-chip{color:#8a5200;background:rgba(201,138,26,.1);border-color:rgba(201,138,26,.3)}
/* chart: pomegranate bars with a gold rim */
:root[data-accent=yalda] .bars i{background:linear-gradient(to top,#6e0820,#c8143c 58%,#ff6a84);box-shadow:inset 0 2px 0 var(--ygo2),0 0 14px -4px rgba(200,20,60,.7)}
:root[data-accent=yalda] .bars{background:repeating-linear-gradient(to top,rgba(245,185,85,.13) 0 1px,transparent 1px 25%)}
/* hero: countdown chip and the Yalda still life */
.ychip,.ydec{display:none}
:root[data-accent=yalda] .ychip{display:inline-flex;color:#fff;background:linear-gradient(135deg,rgba(192,20,60,.92),rgba(226,60,94,.92));border-color:rgba(255,220,160,.35);box-shadow:0 8px 18px -10px rgba(192,20,60,.9)}
:root[data-theme=light][data-accent=yalda] .ychip{color:#fff;background:linear-gradient(135deg,#a8102f,#d0284a);border-color:transparent}
.ychip svg{width:14px;height:14px;flex:none}
:root[data-accent=yalda] .ydec{display:block;position:absolute;bottom:8px;inset-inline-end:14px;width:158px;pointer-events:none;z-index:1}
.ydec svg{display:block;width:100%;height:auto;overflow:visible;filter:drop-shadow(0 8px 10px rgba(0,0,0,.3))}
:root[data-accent=yalda] .card.hero{padding-inline-end:184px}
.yfl,.ygw{transform-box:fill-box;transform-origin:50% 100%}.ygw{transform-origin:50% 50%}
@media(max-width:520px){:root[data-accent=yalda] .card.hero{padding-inline-end:96px}:root[data-accent=yalda] .ydec{width:92px;inset-inline-end:8px;bottom:10px}:root[data-accent=yalda] .hero-chip:not(.ychip){display:none}:root[data-accent=yalda] .main{padding-top:30px}}
@media(prefers-reduced-motion:no-preference){
@keyframes yTw{0%,100%{opacity:.2}50%{opacity:1}}
@keyframes yGl{0%,100%{opacity:.3}50%{opacity:.85}}
@keyframes yFl{0%,100%{transform:scale(1,1) skewX(0)}25%{transform:scale(.94,1.06) skewX(2deg)}50%{transform:scale(1.03,.96) skewX(-1.5deg)}75%{transform:scale(.97,1.04) skewX(1deg)}}
@keyframes yGw{0%,100%{opacity:.85;transform:scale(1)}50%{opacity:1;transform:scale(1.08)}}
:root[data-accent=yalda]:not(.gl-lite) .yb-s2{animation:yTw 4.5s ease-in-out infinite}
:root[data-accent=yalda]:not(.gl-lite) .gar i:nth-child(2){animation:yGl 3.4s ease-in-out infinite}
:root[data-accent=yalda] .yfl{animation:yFl 1.6s ease-in-out infinite}
:root[data-accent=yalda] .ygw{animation:yGw 2.4s ease-in-out infinite}
}
/* theme-card thumbnail in Settings: starry night, moon, watermelon and pomegranate */
.tc[data-a=yalda] i{background:radial-gradient(circle at 50% 30%,#fffaf0 0 9px,rgba(255,214,150,.35) 10px,transparent 20px),radial-gradient(circle at 14% 20%,#fff 0 1px,transparent 1.6px),radial-gradient(circle at 32% 12%,#fff 0 1.1px,transparent 1.8px),radial-gradient(circle at 52% 26%,#ffe9c4 0 1px,transparent 1.6px),radial-gradient(circle at 62% 10%,#fff 0 1.2px,transparent 1.9px),radial-gradient(circle at 24% 42%,#fff 0 1px,transparent 1.6px),radial-gradient(circle at 92% 58%,#fff 0 1px,transparent 1.6px),linear-gradient(160deg,#1a0624,#3a0c22 55%,#5c0f2c)}
.tc[data-a=yalda] i::after{width:54px;height:34px;bottom:6px;inset-inline-end:10px;opacity:1;filter:drop-shadow(0 3px 5px rgba(0,0,0,.35));background:url("data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 width=%2754%27 height=%2734%27 viewBox=%270 0 54 34%27%3E%3Cdefs%3E%3CradialGradient id=%27p%27 cx=%27.36%27 cy=%27.32%27 r=%27.8%27%3E%3Cstop offset=%270%27 stop-color=%27%23ff9a9a%27/%3E%3Cstop offset=%27.45%27 stop-color=%27%23d0143a%27/%3E%3Cstop offset=%271%27 stop-color=%27%235c0614%27/%3E%3C/radialGradient%3E%3C/defs%3E%3Cpath d=%27M10 34a20 20 0 0 1 40 0z%27 fill=%27%232f8f3a%27/%3E%3Cpath d=%27M12 34a18 18 0 0 1 36 0z%27 fill=%27%23c3e8a4%27/%3E%3Cpath d=%27M14 34a16 16 0 0 1 32 0z%27 fill=%27%23ef2e4b%27/%3E%3Cg fill=%27%232a0d0d%27%3E%3Cellipse cx=%2724%27 cy=%2727%27 rx=%27.9%27 ry=%271.5%27/%3E%3Cellipse cx=%2730%27 cy=%2723%27 rx=%27.9%27 ry=%271.5%27/%3E%3Cellipse cx=%2736%27 cy=%2727%27 rx=%27.9%27 ry=%271.5%27/%3E%3C/g%3E%3Cpath d=%27M7 13.5l1-4 1.2 2.4 1-3 1 3 1.2-2.4 1 4z%27 fill=%27%238f0a20%27/%3E%3Ccircle cx=%2710.2%27 cy=%2722%27 r=%2710%27 fill=%27url(%23p)%27/%3E%3Cellipse cx=%276.8%27 cy=%2718%27 rx=%272.8%27 ry=%271.6%27 fill=%27%23fff%27 opacity=%27.45%27 transform=%27rotate(-32 6.8 18)%27/%3E%3C/svg%3E") 0 0/100% 100% no-repeat}
@media(prefers-contrast:more){:root[data-accent=yalda]{--gl-bd:rgba(255,226,170,.55)}:root[data-theme=light][data-accent=yalda]{--gl-bd:rgba(110,20,45,.55)}}
/* ===== usage forecast ===== */
.bento #fc{grid-column:1/-1}
#fc{--nr:34,230,176;display:flex;align-items:center;gap:16px}
#fc[hidden]{display:none}
#fc[data-tone=warn]{--nr:255,200,87}
#fc .ico{color:rgb(var(--nr));background:linear-gradient(150deg,rgba(var(--nr),.3),rgba(var(--nr),.07));box-shadow:inset 0 0 0 1px rgba(var(--nr),.4)}
[data-theme=light] #fc{--nr:6,122,92}
[data-theme=light] #fc[data-tone=warn]{--nr:168,106,0}
.fc-tx{flex:1;min-width:0;display:grid;gap:7px}
.fc-tx h2{font-size:15px;font-weight:700;line-height:1.4}
.fc-m{font-size:14px;line-height:1.8}
.fc-bar{position:relative;height:8px;border-radius:999px;overflow:hidden;background:rgba(var(--ar),.14)}
.fc-bar i{position:absolute;top:0;bottom:0;inset-inline-start:0;border-radius:inherit}
.fc-bar .fp{background:repeating-linear-gradient(135deg,rgba(var(--nr),.6) 0 5px,rgba(var(--nr),.28) 5px 10px)}
.fc-bar .fu{background:linear-gradient(90deg,var(--acc),var(--acc2))}
html[dir=rtl] .fc-bar .fu{background:linear-gradient(270deg,var(--acc),var(--acc2))}
.fc-k{font-size:12px;color:var(--mut)}
.fc-ft{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:4px 14px}
.fc-lg{display:flex;gap:12px;font-size:11.5px;color:var(--mut)}.fc-lg[hidden]{display:none}
.fc-lg>span{display:inline-flex;align-items:center;gap:5px}
.fc-lg i{width:14px;height:6px;border-radius:9px}
.fc-lg .u{background:linear-gradient(90deg,var(--acc),var(--acc2))}
.fc-lg .p{background:repeating-linear-gradient(135deg,rgba(var(--nr),.7) 0 3px,rgba(var(--nr),.3) 3px 6px)}
@media(min-width:641px){
.bento.fcv #fc{grid-row:2}
.bento.fcv #stats{grid-row:3}
.bento.fcv #sub{grid-row:4}
.bento.fcv #qrs{grid-row:3/5}
.bento.fcv #os{grid-row:5}
}
@media(max-width:640px){#fc{align-items:flex-start;gap:12px}}
/* ===== load errors ===== */
.errb{--nr:255,123,138;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px 16px;padding:16px 18px;border-radius:18px;font-size:14.5px;line-height:1.8;color:var(--tx);background:rgba(var(--nr),.08);border:1px solid rgba(var(--nr),.4)}
.errb[data-k=down],.errb[data-k=busy]{--nr:255,200,87}
.errb>span{flex:1 1 260px}
.errb .btn{border:0;cursor:pointer;padding:9px 18px;font-size:14px}
/* ===== offline: last saved info ===== */
.offl{display:flex;align-items:center;gap:10px;margin:0 0 14px;padding:10px 14px;border-radius:14px;font-size:13.5px;line-height:1.7;color:#ffc857;background:rgba(255,200,87,.1);border:1px solid rgba(255,200,87,.35)}
.offl[hidden]{display:none}
.offl .material-icons{font-size:20px;flex:none}
[data-theme=light] .offl{color:#8a5a00;background:rgba(240,150,10,.1);border-color:rgba(200,130,0,.35)}
/* ===== settings: lite-mode switch + install card ===== */
.ltr{flex-wrap:nowrap;margin-top:18px;padding-top:16px;border-top:1px solid var(--bd)}
.ltr>span{display:grid;gap:3px;min-width:0}
.ltr small{font-weight:450;line-height:1.7}
.sw{position:relative;flex:none;width:52px;height:30px;padding:0;border:1px solid var(--bd);border-radius:999px;background:rgba(var(--ar),.12);cursor:pointer;transition:background .25s,border-color .25s}
.sw i{position:absolute;top:3px;inset-inline-start:3px;width:22px;height:22px;border-radius:50%;background:var(--mut);transition:transform .3s cubic-bezier(.3,1.4,.5,1),background .25s}
.sw[aria-checked=true]{background:linear-gradient(135deg,var(--acc),var(--acc2));border-color:transparent}
.sw[aria-checked=true] i{background:var(--on);transform:translateX(22px)}
html[dir=rtl] .sw[aria-checked=true] i{transform:translateX(-22px)}
#ins[hidden]{display:none}
#ins .btn{border:0;cursor:pointer;margin-top:12px;padding:9px 20px;font-size:14px}
#ins .btn .material-icons{font-size:18px}
#ini{margin-top:10px}
/* ===== lite mode: everything still, no snow, no glass blur ===== */
html.calm *,html.calm *::before,html.calm *::after{animation-duration:1ms!important;animation-delay:0s!important;animation-iteration-count:1!important;transition-duration:1ms!important;transition-delay:0s!important}
html.calm::before,html.calm::after{animation:none!important}
html.calm #snow{display:none!important}
</style>
<noscript><style>#ldg{display:none}</style></noscript>
</head>
<body>
<div id="ldg" role="status" aria-live="polite" aria-label="<?= $brandHtml ?>"><div class="ldg-box"><div class="ldg-ico"><span class="ldg-glow"></span><span class="ldg-track"></span><span class="ldg-ring"></span><img class="ldg-mk" src="<?= $iconHtml ?>mark" alt="" width="54" height="54"></div><p class="ldg-line"><span class="ldg-tx">Load <?= $brandHtml ?> information</span><span class="ldg-dots" aria-hidden="true"><span>.</span><span>.</span><span>.</span></span></p></div></div>
<svg width="0" height="0" style="position:absolute" aria-hidden="true" focusable="false"><defs><symbol id="f-fa" viewBox="0 0 24 24"><clipPath id="fc-fa"><circle cx="12" cy="12" r="12"/></clipPath><g clip-path="url(#fc-fa)"><rect width="24" height="8" fill="#239f40"/><rect y="8" width="24" height="8" fill="#fff"/><rect y="16" width="24" height="8" fill="#da0000"/><g transform="translate(3.15 4.1) scale(0.16)"><path d="M74.95,33.67L91,35L74.95,36.33ZM74.72,38.1L84.08,41.99L74.02,40.67ZM73.34,42.32L86.58,51.5L72.01,44.63ZM70.93,46.04L77.09,54.09L69.04,47.93ZM67.63,49.01L74.5,63.58L65.32,50.34ZM63.67,51.02L64.99,61.08L61.1,51.72ZM59.33,51.95L58,68L56.67,51.95ZM54.9,51.72L51.01,61.08L52.33,51.02ZM50.68,50.34L41.5,63.58L48.37,49.01ZM46.96,47.93L38.91,54.09L45.07,46.04ZM43.99,44.63L29.42,51.5L42.66,42.32ZM41.98,40.67L31.92,41.99L41.28,38.1ZM41.05,36.33L25,35L41.05,33.67ZM41.28,31.9L31.92,28.01L41.98,29.33ZM42.66,27.68L29.42,18.5L43.99,25.37ZM45.07,23.96L38.91,15.91L46.96,22.07ZM48.37,20.99L41.5,6.42L50.68,19.66ZM52.33,18.98L51.01,8.92L54.9,18.28ZM56.67,18.05L58,2L59.33,18.05ZM61.1,18.28L64.99,8.92L63.67,18.98ZM65.32,19.66L74.5,6.42L67.63,20.99ZM69.04,22.07L77.09,15.91L70.93,23.96ZM72.01,25.37L86.58,18.5L73.34,27.68ZM74.02,29.33L84.08,28.01L74.72,31.9Z" fill="#ffd84a" stroke="#b87a00" stroke-width=".9" stroke-linejoin="round"/><circle cx="58" cy="35" r="16.8" fill="#ffd84a" stroke="#b87a00" stroke-width=".9"/><circle cx="58" cy="35" r="12.4" fill="none" stroke="#b87a00" stroke-width=".7" opacity=".7"/><g fill="#4d2b00" stroke="#4d2b00" stroke-width="1.8" stroke-linejoin="round"><ellipse cx="42" cy="56" rx="14" ry="14.5"/><ellipse cx="65" cy="54" rx="21" ry="10.5"/><ellipse cx="78" cy="57" rx="10.5" ry="13"/><path d="M74.5,64L85.5,64L85.25,87L78.75,87ZM85.25,83Q85.75,89.6 83.25,89.6L75.55,89.6Q74.95,86.2 79.25,83Z"/><path d="M61.5,64L70.5,64L69,87L63,87ZM69,83Q69.5,89.6 67,89.6L59.8,89.6Q59.2,86.2 63.5,83Z"/><path d="M39,62L49,62L46.4,87L39.6,87ZM46.4,83Q46.9,89.6 44.4,89.6L36.4,89.6Q35.8,86.2 40.1,83Z"/></g><path d="M84,55C100,57 100,38 90,32" fill="none" stroke="#4d2b00" stroke-width="6.2" stroke-linecap="round"/><path d="M39,60C32,60 25,58 18,54" fill="none" stroke="#4d2b00" stroke-width="9" stroke-linecap="round"/><circle cx="17.5" cy="54" r="5" fill="#4d2b00" stroke="#4d2b00" stroke-width="1.8"/><ellipse cx="89" cy="30" rx="4.2" ry="6.4" transform="rotate(-28 89 30)" fill="#4d2b00" stroke="#4d2b00" stroke-width="1.8"/><g fill="#f3a915"><ellipse cx="42" cy="56" rx="14" ry="14.5"/><ellipse cx="65" cy="54" rx="21" ry="10.5"/><ellipse cx="78" cy="57" rx="10.5" ry="13"/><path d="M74.5,64L85.5,64L85.25,87L78.75,87ZM85.25,83Q85.75,89.6 83.25,89.6L75.55,89.6Q74.95,86.2 79.25,83Z"/><path d="M61.5,64L70.5,64L69,87L63,87ZM69,83Q69.5,89.6 67,89.6L59.8,89.6Q59.2,86.2 63.5,83Z"/><path d="M39,62L49,62L46.4,87L39.6,87ZM46.4,83Q46.9,89.6 44.4,89.6L36.4,89.6Q35.8,86.2 40.1,83Z"/></g><path d="M84,55C100,57 100,38 90,32" fill="none" stroke="#f3a915" stroke-width="4.4" stroke-linecap="round"/><path d="M39,60C32,60 25,58 18,54" fill="none" stroke="#f3a915" stroke-width="7.2" stroke-linecap="round"/><circle cx="17.5" cy="54" r="5" fill="#f3a915"/><ellipse cx="89" cy="30" rx="4.2" ry="6.4" transform="rotate(-28 89 30)" fill="#c47608"/><path d="M51.5,50L53.2,51.26L53.27,52.54L51.57,53.49L49.47,54.15L48.62,54.96L49.43,56.39L50.74,58.26L50.97,59.8L49.52,60.37L47.25,60.16L45.61,60.18L45.32,61.32L45.81,63.47L45.83,65.42L44.69,66L42.75,65.16L40.97,64.13L39.95,64.38L39.49,66.18L38.91,68.34L37.82,69.18L36.39,68.15L35.07,66.3L34,65.4L32.93,66.3L31.61,68.15L30.18,69.18L29.09,68.34L28.51,66.18L28.05,64.38L27.03,64.13L25.25,65.16L23.31,66L22.17,65.42L22.19,63.47L22.68,61.32L22.39,60.18L20.75,60.16L18.48,60.37L17.03,59.8L17.26,58.26L18.57,56.39L19.38,54.96L18.53,54.15L16.43,53.49L14.73,52.54L14.8,51.26L16.5,50L18.28,48.97L18.57,47.97L17.24,46.67L15.66,45.09L15.48,43.71L17.09,43L19.35,42.78L20.66,42.3L20.42,40.93L19.48,38.86L19.29,37.1L20.58,36.58L22.73,37.15L24.53,37.66L25.25,36.9L25.25,34.84L25.49,32.74L26.56,32.04L28.24,33.04L29.85,34.53L30.99,34.86L31.82,33.45L32.78,31.37L34,30.4L35.22,31.37L36.18,33.45L37.01,34.86L38.15,34.53L39.76,33.04L41.44,32.04L42.51,32.74L42.75,34.84L42.75,36.9L43.47,37.66L45.27,37.15L47.42,36.58L48.71,37.1L48.52,38.86L47.58,40.93L47.34,42.3L48.65,42.78L50.91,43L52.52,43.71L52.34,45.09L50.76,46.67L49.43,47.97L49.72,48.97Z" fill="#c47608" stroke="#4d2b00" stroke-width="1.8" stroke-linejoin="round"/><circle cx="29" cy="47" r="9.4" fill="#f3a915" stroke="#4d2b00" stroke-width="1"/><rect x="13.5" y="45.2" width="12" height="9.4" rx="3.8" fill="#f3a915" stroke="#4d2b00" stroke-width="1"/><circle cx="32.5" cy="38.6" r="2.9" fill="#c47608" stroke="#4d2b00" stroke-width=".9"/><path d="M22.2,41.2L28.4,42.6" stroke="#4d2b00" stroke-width="1.3" stroke-linecap="round"/><circle cx="26.6" cy="44.6" r="1.35" fill="#4d2b00"/><ellipse cx="14.6" cy="47.2" rx="1.7" ry="1.4" fill="#4d2b00"/><path d="M15.5,53.2Q20,55.2 25,52.6" fill="none" stroke="#4d2b00" stroke-width=".9" stroke-linecap="round"/><path d="M17.5,52C9,37 13,19 33,8" fill="none" stroke="#4d2b00" stroke-width="4.4" stroke-linecap="round"/><path d="M17.5,52C9,37 13,19 33,8" fill="none" stroke="#fff2bd" stroke-width="2.4" stroke-linecap="round"/><path d="M11.6,50.2L23.6,52.8" stroke="#4d2b00" stroke-width="3.4" stroke-linecap="round"/><path d="M11.6,50.2L23.6,52.8" stroke="#f3a915" stroke-width="1.6" stroke-linecap="round"/></g></g><circle cx="12" cy="12" r="11.8" fill="none" stroke="currentColor" stroke-opacity=".22" stroke-width=".4"/></symbol><symbol id="f-en" viewBox="0 0 24 24"><clipPath id="fc-en"><circle cx="12" cy="12" r="12"/></clipPath><clipPath id="fk-en"><path d="M12,12h12v12zv12h-12zh-12v-12zv-12h12z"/></clipPath><g clip-path="url(#fc-en)"><rect width="24" height="24" fill="#012169"/><path d="M0,0L24,24M24,0L0,24" stroke="#fff" stroke-width="4.8"/><path d="M0,0L24,24M24,0L0,24" clip-path="url(#fk-en)" stroke="#c8102e" stroke-width="3.2"/><path d="M12,0V24M0,12H24" stroke="#fff" stroke-width="8"/><path d="M12,0V24M0,12H24" stroke="#c8102e" stroke-width="4.8"/></g><circle cx="12" cy="12" r="11.8" fill="none" stroke="currentColor" stroke-opacity=".22" stroke-width=".4"/></symbol></defs></svg>
<svg width="0" height="0" style="position:absolute" aria-hidden="true" focusable="false"><defs>
<symbol id="os-apple" viewBox="0 0 24 24"><path fill="currentColor" d="M12.152 6.896c-.948 0-2.415-1.078-3.96-1.04-2.04.027-3.91 1.183-4.961 3.014-2.117 3.675-.546 9.103 1.519 12.09 1.013 1.454 2.208 3.09 3.792 3.039 1.52-.065 2.09-.987 3.935-.987 1.831 0 2.35.987 3.96.948 1.637-.026 2.676-1.48 3.676-2.948 1.156-1.688 1.636-3.325 1.662-3.415-.039-.013-3.182-1.221-3.22-4.857-.026-3.04 2.48-4.494 2.597-4.559-1.429-2.09-3.623-2.324-4.39-2.376-2-.156-3.675 1.09-4.61 1.09zM15.53 3.83c.843-1.012 1.4-2.427 1.245-3.83-1.207.052-2.662.805-3.532 1.818-.78.896-1.454 2.338-1.273 3.714 1.338.104 2.715-.688 3.559-1.701z"/></symbol>
<symbol id="os-windows" viewBox="0 0 24 24"><path fill="currentColor" d="M3 3h8.4v8.4H3zM12.6 3H21v8.4h-8.4zM3 12.6h8.4V21H3zM12.6 12.6H21V21h-8.4z"/></symbol>
<symbol id="os-android" viewBox="0 0 24 24"><g fill="currentColor"><path fill-rule="evenodd" d="M5.8 9.6a6.2 6.2 0 0 1 12.4 0zM8.35 6.9a.85.85 0 1 0 1.7 0 .85.85 0 1 0-1.7 0zM13.95 6.9a.85.85 0 1 0 1.7 0 .85.85 0 1 0-1.7 0z"/><path d="M5.8 10.6h12.4v6.4a1.6 1.6 0 0 1-1.6 1.6H7.4a1.6 1.6 0 0 1-1.6-1.6z"/><rect x="8.2" y="16" width="2.6" height="5.8" rx="1.3"/><rect x="13.2" y="16" width="2.6" height="5.8" rx="1.3"/><rect x="2.2" y="10.6" width="2.7" height="6.8" rx="1.35"/><rect x="19.1" y="10.6" width="2.7" height="6.8" rx="1.35"/></g><path d="M8.3 4.7 7 2.3M15.7 4.7 17 2.3" stroke="currentColor" stroke-width="1.1" stroke-linecap="round" fill="none"/></symbol>
<symbol id="os-linux" viewBox="0 0 48 48"><g fill="#1d1f2b"><ellipse cx="24" cy="14.6" rx="8.4" ry="11.4"/><ellipse cx="24" cy="30.2" rx="14.4" ry="14.6"/><ellipse cx="9.4" cy="30.5" rx="3.3" ry="9.6" transform="rotate(13 9.4 30.5)"/><ellipse cx="38.6" cy="30.5" rx="3.3" ry="9.6" transform="rotate(-13 38.6 30.5)"/></g><ellipse cx="24" cy="32.6" rx="9.9" ry="11.6" fill="#fff"/><ellipse cx="24" cy="19.4" rx="6.5" ry="7.3" fill="#fff"/><g fill="#f5a524"><path d="M4.8 44.6c-1.2-2.2.4-4.6 3.6-5.4 3.2-.8 7 .2 8.6 2.2 1.1 1.5-.4 3.2-3.3 3.6-3 .4-7.4.3-8.9-.4z"/><path transform="matrix(-1 0 0 1 48 0)" d="M4.8 44.6c-1.2-2.2.4-4.6 3.6-5.4 3.2-.8 7 .2 8.6 2.2 1.1 1.5-.4 3.2-3.3 3.6-3 .4-7.4.3-8.9-.4z"/><path d="M19.4 21.1c1.6-1.9 7.6-1.9 9.2 0 .9 1.1-1.5 3.6-4.6 3.6s-5.5-2.5-4.6-3.6z"/></g><path d="M20.6 22.8c2 1.2 4.8 1.2 6.8 0" fill="none" stroke="#d98a0f" stroke-width=".7" stroke-linecap="round"/><g fill="#1d1f2b"><ellipse cx="21.2" cy="17.4" rx="1.25" ry="1.8"/><ellipse cx="26.8" cy="17.4" rx="1.25" ry="1.8"/></g></symbol>
<symbol id="os-device" viewBox="0 0 24 24"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="2.5" y="4" width="14" height="10" rx="1.8"/><path d="M6.5 18h6M9.5 14v4"/><rect x="15.5" y="8.5" width="6" height="11" rx="1.6"/></g></symbol>
</defs></svg>
<header class="top">
<div class="brand"><span class="logo"><img src="<?= $iconHtml ?>mark" alt="<?= $brandHtml ?>" width="30" height="30" decoding="async"></span><div class="bt"><b data-t="bt1"><?= $brandHtml ?> اطلاعات سرویس</b><small data-t="bt2">تجربه‌ای متفاوت در اتصال و مدیریت.</small></div></div>
<div class="ctl">
<div class="lg" id="lg"><button type="button" class="lgb" id="lgb" aria-haspopup="listbox" aria-expanded="false" aria-controls="lgm" aria-label="Language"><svg class="fl f-fa" viewBox="0 0 24 24" aria-hidden="true"><use href="#f-fa"/></svg><svg class="fl f-en" viewBox="0 0 24 24" aria-hidden="true"><use href="#f-en"/></svg><span id="lgt">فارسی</span><svg class="cv" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></button>
<ul class="lgm" id="lgm" role="listbox" aria-label="Language" hidden>
<li role="option" tabindex="-1" data-l="fa" aria-selected="true"><span class="ln"><svg class="fl" viewBox="0 0 24 24" aria-hidden="true"><use href="#f-fa"/></svg>فارسی</span><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7"/></svg></li>
<li role="option" tabindex="-1" data-l="en" aria-selected="false"><span class="ln"><svg class="fl" viewBox="0 0 24 24" aria-hidden="true"><use href="#f-en"/></svg>English</span><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7"/></svg></li>
</ul></div>
<span class="av" id="av" role="img" aria-label="User information" title="User information"><svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 20.6c0-3.8 3.6-6.2 8-6.2s8 2.4 8 6.2c0 .3-.2.4-.5.4h-15c-.3 0-.5-.1-.5-.4z"/></svg><span class="avb"><svg viewBox="0 0 16 16" fill="#fff" aria-hidden="true"><circle cx="8" cy="4.2" r="1.5"/><rect x="6.8" y="7" width="2.4" height="6" rx="1.2"/></svg></span></span>
</div>
<div class="gar" aria-hidden="true"><i></i><i></i></div>
</header>
<div class="app">
<nav class="side"><a class="on" href="#home"><span class="material-icons">home</span><span data-t="n1"></span></a><a href="#support"><span class="material-icons">headset_mic</span><span data-t="n3"></span></a><a href="#settings"><span class="material-icons">settings</span><span data-t="n2"></span></a></nav>
<main class="main" id="home">
<p class="mut ldr" id="ld" role="status"><img src="<?= $iconHtml ?>mark" alt="..." width="72" height="72"></p>
<div id="ui" hidden>
<p class="offl" id="offl" role="status" hidden><span class="material-icons">cloud_off</span><span id="offt"></span></p>
<section class="card hero"><span class="hero-bg" aria-hidden="true"><i></i></span><span class="xdec" aria-hidden="true"><svg viewBox="0 0 120 150"><defs><linearGradient id="xgl" x1="0" y1="0" x2="1" y2="1"><stop offset="0" style="stop-color:var(--xg2)"/><stop offset=".55" style="stop-color:var(--xg1)"/><stop offset="1" style="stop-color:var(--xg3)"/></linearGradient><radialGradient id="xgw"><stop offset="0" style="stop-color:var(--xg2);stop-opacity:.55"/><stop offset="1" style="stop-color:var(--xg2);stop-opacity:0"/></radialGradient></defs><circle class="xgw" cx="60" cy="20" r="20" fill="url(#xgw)"/><g fill="none" stroke="url(#xgl)" stroke-width="1.2" stroke-linecap="round" vector-effect="non-scaling-stroke"><path vector-effect="non-scaling-stroke" d="M60 36L38 68M60 36L82 68M60 54L30 96M60 54L90 96M60 74L22 126M60 74L98 126"/><path vector-effect="non-scaling-stroke" d="M60 126V137M47 140H73" opacity=".6"/><path vector-effect="non-scaling-stroke" d="M60 36V126" opacity=".22"/></g><g fill="url(#xgl)"><path class="xst" d="M60 9C62.42 17.58 62.42 17.58 71 20C62.42 22.42 62.42 22.42 60 31C57.58 22.42 57.58 22.42 49 20C57.58 17.58 57.58 17.58 60 9Z"/><circle class="xdt xd0" cx="46.8" cy="53.2" r="1.9"/><circle class="xdt xd1" cx="78.7" cy="61.2" r="1.9"/><circle class="xdt xd2" cx="37.5" cy="83.5" r="1.9"/><circle class="xdt xd0" cx="73.5" cy="70.9" r="1.9"/><circle class="xdt xd1" cx="39.1" cy="100.6" r="1.9"/><circle class="xdt xd2" cx="90.4" cy="113.6" r="1.9"/><circle class="xdt xd0" cx="28" cy="118" r="1.9"/><path class="xsp xs0" d="M16 41.5C16.99 45.01 16.99 45.01 20.5 46C16.99 46.99 16.99 46.99 16 50.5C15.01 46.99 15.01 46.99 11.5 46C15.01 45.01 15.01 45.01 16 41.5Z"/><path class="xsp xs1" d="M104 56.4C104.792 59.208 104.792 59.208 107.6 60C104.792 60.792 104.792 60.792 104 63.6C103.208 60.792 103.208 60.792 100.4 60C103.208 59.208 103.208 59.208 104 56.4Z"/><path class="xsp xs2" d="M100 23.2C100.616 25.384 100.616 25.384 102.8 26C100.616 26.616 100.616 26.616 100 28.8C99.384 26.616 99.384 26.616 97.2 26C99.384 25.384 99.384 25.384 100 23.2Z"/><path class="xsp xs1" d="M14 101C14.66 103.34 14.66 103.34 17 104C14.66 104.66 14.66 104.66 14 107C13.34 104.66 13.34 104.66 11 104C13.34 103.34 13.34 103.34 14 101Z"/></g></svg></span><span class="ydec" aria-hidden="true"><svg viewBox="0 0 160 100"><defs><radialGradient id="ypg" cx=".36" cy=".3" r=".8"><stop offset="0" stop-color="#ff9a9a"/><stop offset=".45" stop-color="#d0143a"/><stop offset="1" stop-color="#5c0614"/></radialGradient><linearGradient id="ywm" x1="0" y1="1" x2="0" y2="0"><stop offset="0" stop-color="#d8183a"/><stop offset="1" stop-color="#ff5a6c"/></linearGradient><linearGradient id="ycd" x1="0" x2="1"><stop offset="0" stop-color="#e6cfae"/><stop offset=".5" stop-color="#fff7e8"/><stop offset="1" stop-color="#d4b58a"/></linearGradient><linearGradient id="yfg" x1="0" y1="1" x2="0" y2="0"><stop offset="0" stop-color="#ff7a1a"/><stop offset=".55" stop-color="#ffc24a"/><stop offset="1" stop-color="#fff2c2"/></linearGradient><radialGradient id="ygl"><stop offset="0" stop-color="#ffcf70" stop-opacity=".6"/><stop offset="1" stop-color="#ffcf70" stop-opacity="0"/></radialGradient></defs><ellipse cx="78" cy="98" rx="74" ry="3" fill="#000" opacity=".22"/><circle class="ygw" cx="134" cy="22" r="28" fill="url(#ygl)"/><rect x="125" y="38" width="18" height="60" rx="3" fill="url(#ycd)"/><path d="M125 42q0-4 4-4h10q4 0 4 4v3q-1.6 0-1.6 3.6t-1.8-.6q-1.4 4.4-3-.4t-2.6 1.4q-1.6-4.2-3.2-1.6t-1.8-2.4q-2 1.6-2.8-1.4z" fill="#fffaf0"/><path d="M134 38v-6" stroke="#3a2a20" stroke-width="1.4" stroke-linecap="round"/><g class="yfl"><path d="M134 8C138 15 140 19 140 23.5A6 6 0 0 1 128 23.5C128 19 130 15 134 8Z" fill="url(#yfg)"/><ellipse cx="134" cy="25" rx="2.2" ry="3.6" fill="#fffbe6"/></g><path d="M36 98A42 42 0 0 1 120 98Z" fill="#2f8f3a"/><path d="M39 98A39 39 0 0 1 117 98Z" fill="#c3e8a4"/><path d="M42 98A36 36 0 0 1 114 98Z" fill="url(#ywm)"/><g fill="#2a0d0d"><ellipse cx="62" cy="86" rx="1.5" ry="2.6" transform="rotate(-30 62 86)"/><ellipse cx="78" cy="78" rx="1.5" ry="2.6"/><ellipse cx="94" cy="86" rx="1.5" ry="2.6" transform="rotate(30 94 86)"/><ellipse cx="70" cy="93" rx="1.5" ry="2.6" transform="rotate(-15 70 93)"/><ellipse cx="86" cy="93" rx="1.5" ry="2.6" transform="rotate(15 86 93)"/><ellipse cx="78" cy="68" rx="1.4" ry="2.4"/></g><path d="M33 61l2-8 2.4 4.6 2.1-6 2.1 6 2.4-4.6 2 8z" fill="#8f0a20"/><circle cx="39.5" cy="78" r="19" fill="url(#ypg)"/><ellipse cx="33" cy="70.5" rx="5.6" ry="3.2" fill="#fff" opacity=".4" transform="rotate(-32 33 70.5)"/><g fill="#e8244a"><ellipse cx="14" cy="95" rx="2.4" ry="3"/><ellipse cx="21" cy="96.4" rx="2.4" ry="3" transform="rotate(25 21 96.4)"/><ellipse cx="9" cy="97" rx="2.2" ry="2.8" transform="rotate(-20 9 97)"/></g><g fill="#fff" opacity=".7"><circle cx="13.2" cy="93.8" r=".8"/><circle cx="20.2" cy="95.2" r=".8"/></g></svg></span>
<div class="hero-av" aria-hidden="true"><b id="hini"></b></div>
<div class="hero-tx"><div class="hero-chips"><span class="hero-chip"><i class="hero-wave" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 11V6a2 2 0 0 0-2-2a2 2 0 0 0-2 2"/><path d="M14 10V4a2 2 0 0 0-2-2a2 2 0 0 0-2 2v2"/><path d="M10 10.5V6a2 2 0 0 0-2-2a2 2 0 0 0-2 2v8"/><path d="M18 8a2 2 0 1 1 4 0v6a8 8 0 0 1-8 8h-2c-2.8 0-4.5-.86-5.99-2.34l-3.6-3.6a2 2 0 0 1 2.83-2.82L7 15"/></svg></i><span data-t="hk"></span></span><span class="hero-chip xchip"><svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 2c.7 5.6 2.9 7.8 8.5 8.5-5.6.7-7.8 2.9-8.5 8.5-.7-5.6-2.9-7.8-8.5-8.5C9.1 9.8 11.3 7.6 12 2z"/><path d="M19 15.5c.3 2.2 1.1 3 3.3 3.3-2.2.3-3 1.1-3.3 3.3-.3-2.2-1.1-3-3.3-3.3 2.2-.3 3-1.1 3.3-3.3z" opacity=".7"/></svg><span id="xct"></span></span><span class="hero-chip ychip"><svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M20.5 14.6A8.6 8.6 0 1 1 9.4 3.5a7 7 0 0 0 11.1 11.1z"/></svg><span id="yct"></span></span></div>
<h1 id="hello" tabindex="-1"></h1><p class="mut" data-t="welcome"></p></div></section>
<section class="card" id="rm" role="status" aria-labelledby="rmt" hidden><span class="ico material-icons" aria-hidden="true">notifications_active</span><div class="rm-tx"><h2 id="rmt" data-t="rm_t"></h2><p class="mut" data-t="rm_d"></p>
<div class="rm-r" id="rmv" hidden><span><span class="mut" data-t="vol"></span><b></b></span><span class="rm-bar" aria-hidden="true"><i></i></span></div>
<div class="rm-r" id="rmd" hidden><span><span class="mut" data-t="time"></span><b></b></span><span class="rm-bar" aria-hidden="true"><i></i></span></div>
<a class="btn" id="rma" target="_blank" rel="noopener noreferrer"><span data-t="rm_b"></span><span class="material-icons fl" aria-hidden="true">send</span></a></div>
<button type="button" class="ib" id="rmx"><span class="material-icons" aria-hidden="true">close</span></button></section>
<div class="bento">
<section class="c3">
<div class="card" id="c1"><span class="ico material-icons">power_settings_new</span><div><small data-t="svc"></small><b id="v1"></b><small id="s1"></small></div></div>
<div class="card"><span class="ico material-icons">all_inclusive</span><div><small data-t="vol"></small><b id="v2"></b><small id="s2"></small></div></div>
<div class="card"><span class="ico material-icons">event</span><div><small data-t="time"></small><b id="v3"></b><small id="s3"></small></div></div>
</section>
<section class="card" id="fc" hidden><span class="ico material-icons">insights</span><div class="fc-tx"><h2 data-t="fc_t"></h2><p class="fc-m" id="fcm"></p><div class="fc-bar" aria-hidden="true"><i class="fp" id="fcp"></i><i class="fu" id="fcu"></i></div><div class="fc-ft"><small class="fc-k" id="fck"></small><span class="fc-lg" id="fcl" aria-hidden="true"><span><i class="u"></i><span data-t="fc_lu"></span></span><span><i class="p"></i><span data-t="fc_lp"></span></span></span></div></div></section>
<section class="card" id="stats">
<div class="hd"><h2 data-t="chart"></h2><div class="pills"><button data-r="24H" class="on"></button><button data-r="7D"></button><button data-r="30D"></button><button data-r="12M"></button><button data-r="All"></button></div></div>
<div class="plot"><div class="yl" id="yl"></div><div class="cw"><div class="bars" id="bars"></div><div class="xl" id="xl"></div></div></div>
<div class="sts"><div><small data-t="total"></small><b id="t1"></b></div><div><small id="l2"></small><b id="t2"></b></div><div><small id="l3"></small><b id="t3"></b></div></div>
</section>
<section class="card" id="os"><div class="hd"><h2 data-t="os"></h2></div><div id="ol"></div></section>
<section class="card" id="sub"><div class="hd"><h2 data-t="conn"></h2></div>
<div class="lk"><code id="sl"></code><button class="ib" id="cs" aria-label="Copy"><span class="material-icons">content_copy</span></button></div>
<p class="mut" style="margin-top:10px"><span data-t="used"></span>: <b id="used"></b></p>
</section>
<section class="card qc" id="qrs"><div class="hd"><h2 data-t="qrt"></h2></div>
<div class="qf"><i></i><i></i><i></i><i></i><div id="qp"></div></div>
<small data-t="scan"></small>
<button type="button" class="btn" id="qs"><span class="material-icons">zoom_out_map</span><span data-t="big"></span></button>
</section>
</div>
</div>
<div id="sp" hidden>
<h1 data-t="sp_t"></h1><p class="mut" data-t="sp_d"></p>
<section class="card qc" id="spc">
<div class="spb" id="spb" role="status"><i></i><span id="spl"></span></div>
<p class="spm" id="spm"></p>
<small id="spr"></small>
<a class="btn big" id="spa" target="_blank" rel="noopener noreferrer"><span data-t="sp_go"></span><span class="material-icons fl">send</span></a>
</section>
<section class="c3 t2">
<div class="card"><span class="ico material-icons">schedule</span><div><small data-t="sp_h"></small><b id="sph"></b><small data-t="sp_tz"></small></div></div>
<div class="card"><span class="ico material-icons">public</span><div><small data-t="sp_n"></small><b id="spn"></b><small data-t="sp_c"></small></div></div>
</section>
</div>
<div id="st" hidden>
<section class="card"><div class="hd"><h2 data-t="stt"></h2></div>
<h3 data-t="thm"></h3><p class="mut" data-t="thd"></p>
<div class="mdr"><span class="mdt" data-t="md"></span><div class="seg" role="group" aria-label="Appearance"><button type="button" class="sg" data-m="dark" aria-pressed="false"><span class="material-icons">dark_mode</span><span data-t="mdd"></span></button><button type="button" class="sg" data-m="light" aria-pressed="false"><span class="material-icons">light_mode</span><span data-t="mdl"></span></button></div></div>
<div class="ths">
<button type="button" class="tc" data-a="mono" style="--p1:#000;--p2:#6b6b6b;--p3:#bdbdbd"><i></i><span data-t="tm"></span><span class="material-icons ck">check_circle</span></button>
<button type="button" class="tc" data-a="violet" style="--p1:#03024E;--p2:#0135FC;--p3:#5aa2ff"><i></i><span data-t="tv"></span><span class="material-icons ck">check_circle</span></button>
<button type="button" class="tc" data-a="green" style="--p1:#2d531a;--p2:#477023;--p3:#6e8649"><i></i><span data-t="tg"></span><span class="material-icons ck">check_circle</span></button>
<button type="button" class="tc" data-a="yellow" style="--p1:#f59e0b;--p2:#ffc247;--p3:#ff7a21"><i></i><span data-t="ty"></span><span class="material-icons ck">check_circle</span></button>
<button type="button" class="tc" data-a="purple" style="--p1:#320850;--p2:#8230C0;--p3:#B078D8"><i></i><span data-t="tp"></span><span class="material-icons ck">check_circle</span></button>
<button type="button" class="tc" data-a="xmas" style="--p1:#0b2a20;--p2:#1f6e55;--p3:#d8b878"><i></i><span data-t="tx"></span><span class="material-icons ck">check_circle</span></button>
<button type="button" class="tc" data-a="yalda" style="--p1:#3a0c22;--p2:#c0143c;--p3:#f5b955"><i></i><span data-t="tyl"></span><span class="material-icons ck">check_circle</span></button>
</div>
<div class="mdr ltr"><span><span id="ltl" data-t="lt_t"></span><small class="mut" data-t="lt_d"></small></span><button type="button" class="sw" id="ltb" role="switch" aria-checked="false" aria-labelledby="ltl"><i></i></button></div></section>
<section class="card" id="ins" hidden><div class="hd"><h2 data-t="in_t"></h2></div><p class="mut" data-t="in_d"></p><button type="button" class="btn" id="inb" hidden><span class="material-icons">install_mobile</span><span data-t="in_b"></span></button><p class="mut" id="ini" data-t="in_ios" hidden></p></section>
</div>
</main>
</div>
<nav class="bot"><a class="on" href="#home"><span class="material-icons">home</span><span data-t="n1"></span></a><a href="#support"><span class="material-icons">headset_mic</span><span data-t="n3"></span></a><a href="#settings"><span class="material-icons">settings</span><span data-t="n2"></span></a></nav>
<div class="qm" id="qm" hidden><div id="qrb"></div></div>
<div class="nx" id="nx" data-k="exp" hidden>
<section class="card nxc" role="alertdialog" aria-modal="true" aria-labelledby="nxt" aria-describedby="nxd">
<span class="nxi" aria-hidden="true">
<svg class="i-e" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="18" rx="3"/><path d="M16 2v4M8 2v4M3 10h18M9.5 13.5l5 5M14.5 13.5l-5 5"/></svg>
<svg class="i-v" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5.5" rx="8.5" ry="3"/><path d="M3.5 5.5v13c0 1.66 3.8 3 8.5 3s8.5-1.34 8.5-3v-13"/><path d="M12 10.5v4.2M12 17.6h.01"/></svg>
</span>
<h2 id="nxt"></h2>
<p class="nxd mut" id="nxd"></p>
<p class="nxm" id="nxm"></p>
<a class="nxb" id="nxa" target="_blank" rel="noopener noreferrer"><span class="nxl"><span id="nxb"></span><span class="nxbi" id="nxid" dir="ltr"></span></span><svg class="fl" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg></a>
<button type="button" class="nxk" id="nxk" data-t="nx_c"></button>
</section></div>
<div id="xbg" aria-hidden="true"><i class="xb-glow"></i><i class="xb-ray"></i><i class="xb-ring"></i></div>
<canvas id="snow" aria-hidden="true"></canvas>
<div id="ybg" aria-hidden="true"><i class="yb-s1"></i><i class="yb-s2"></i><i class="yb-mo"></i><i class="yb-c1"></i><i class="yb-c2"></i><i class="yb-wn"></i></div>
<div id="toast"></div>
<script>
const BT0=Date.now();
const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)];
let BD=0;const bootEnd=()=>{if(BD)return;BD=1;const h=document.documentElement,b=$('#ldg'),r=()=>{h.classList.remove('ld');h.classList.add('ent');setTimeout(()=>h.classList.remove('ent'),1600)};if(!b)return r();setTimeout(()=>{r();b.classList.add('out');setTimeout(()=>b.remove(),600)},Math.max(0,300-(Date.now()-BT0)))};setTimeout(bootEnd,8e3);
const ls=(k,v)=>{try{if(v===undefined)return localStorage.getItem(k);localStorage.setItem(k,v)}catch(e){}};
const jget=(u,ms,c)=>{c=c||new AbortController();const tm=setTimeout(()=>c.abort(),ms);return fetch(u,{signal:c.signal,cache:'no-store'}).then(r=>{if(!r.ok)throw r.status;return r.json()}).finally(()=>clearTimeout(tm))};
const T={fa:{nx_t:'تاریخ سرویس شما تمام شده است',nx_d:'مدت زمان سرویس شما به پایان رسیده است. برای خرید سرویس جدید یا تمدید سرویس، در تلگرام به پشتیبانی پیام بدهید.',nx_b:'خرید یا تمدید سرویس',nx_m:'تاریخ پایان:',nl_t:'حجم سرویس شما تمام شده است',nl_d:'حجم مصرفی سرویس شما به پایان رسیده است. برای خرید حجم یا تمدید سرویس، در تلگرام به پشتیبانی پیام بدهید.',nl_b:'خرید حجم و تمدید سرویس',nl_m:'مصرف:',nx_c:'بستن',n3:'پشتیبانی',sp_t:'پشتیبانی',sp_d:'برای هر سؤال یا مشکل در مورد سرویس، مستقیم در تلگرام به پشتیبانی پیام بدهید.',sp_open:'پشتیبانی باز است',sp_closed:'پشتیبانی بسته است',sp_mo:'الان در ساعت پشتیبانی هستیم؛ می‌توانید همین حالا پیام بدهید.',sp_mc:'الان خارج از ساعت پشتیبانی هستیم. لطفاً بعد از ساعت {o} (به وقت ایران) پیام بدهید.',sp_co:'{d} تا پایان ساعت پشتیبانی',sp_cc:'{d} تا شروع ساعت پشتیبانی',sp_go:'ارسال پیام در تلگرام',sp_h:'ساعات پشتیبانی',sp_ot:'۹ صبح',sp_ct:'۱۲ شب',sp_to:' تا ',sp_tz:'به وقت ایران',sp_n:'ساعت فعلی ایران',sp_c:'تهران',sp_hr:'ساعت',sp_mn:'دقیقه',sp_and:' و ',hello:'سلام، ',welcome:'به پنل کاربری سرویس خود خوش آمدید.',hk:'پنل کاربری',rm_t:'سرویس شما رو به پایان است',rm_d:'برای اینکه اتصال شما قطع نشود، پیش از تمام شدن سرویس آن را تمدید کنید.',rm_b:'تمدید سرویس',rm_x:'بستن یادآوری',fc_t:'پیش‌بینی مصرف',fc_ok:'با همین روند، حجم شما تا پایان سرویس کافی است و حدود {m} هم باقی می‌ماند.',fc_bad:'با همین روند، حجم شما حدود {n} دیگر تمام می‌شود؛ یعنی {d} زودتر از پایان سرویس.',fc_nolim:'با همین روند، حجم شما حدود {n} دیگر تمام می‌شود.',fc_idle:'در ۷ روز اخیر مصرفی نداشته‌اید؛ حجم شما فعلاً کافی است.',fc_avg:'میانگین مصرف روزانه در ۷ روز اخیر: {r}',fc_less:'کمتر از یک روز',er_gone:'این لینک اشتراک معتبر نیست یا سرویس آن حذف شده است. لینک را بررسی کنید یا به پشتیبانی پیام بدهید.',er_down:'سرور فعلاً پاسخ نمی‌دهد. چند دقیقه دیگر دوباره تلاش کنید.',er_busy:'تعداد درخواست‌ها زیاد بود. یک دقیقهٔ دیگر دوباره تلاش کنید.',er_sup:'پیام به پشتیبانی',fc_lu:'مصرف‌شده',fc_lp:'پیش‌بینی تا پایان سرویس',of_m:'اتصال به سرور برقرار نشد؛ آخرین اطلاعات ذخیره‌شده ({t}) نمایش داده می‌شود.',lt_t:'حالت سبک',lt_d:'انیمیشن‌ها، ذرات تزئینی و افکت‌های شیشه‌ای خاموش می‌شوند تا صفحه روی گوشی‌های ضعیف روان‌تر باشد.',in_t:'نصب روی گوشی',in_d:'این صفحه را مثل یک اپ به صفحهٔ اصلی گوشی اضافه کنید تا با یک لمس باز شود و آخرین اطلاعات سرویس، حتی بدون اینترنت، در دسترس باشد.',in_b:'نصب اپ',in_ios:'در Safari دکمهٔ «اشتراک‌گذاری» را بزنید و «Add to Home Screen» را انتخاب کنید.',xc_d:'{n} روز تا کریسمس',xc_1:'فردا کریسمس است!',xc_m:'کریسمس مبارک!',xc_n:'سال نو مبارک!',bt1:'{b} اطلاعات سرویس',bt2:'تجربه‌ای متفاوت در اتصال و مدیریت.',svc:'وضعیت سرویس',vol:'حجم باقی‌مانده',time:'زمان باقی‌مانده',unl:'نامحدود',nlv:'بدون محدودیت حجم',nlt:'بدون محدودیت زمانی',of:'از',days:'روز',active:'فعال',disabled:'غیرفعال',limited:'حجم تمام شده',expired:'منقضی شده',on_hold:'در انتظار اتصال',ok:'سرویس شما در حال حاضر فعال است.',no:'سرویس شما فعال نیست.',chart:'نمودار مصرف',total:'کل مصرف',avg:'میانگین',peak:'پیک',hour:'ساعتی',day:'روزانه',month:'ماهانه',os:'انتخاب سیستم‌عامل',conn:'کد اتصال / کانفیگ',qrt:'کد QR اشتراک',big:'نمایش بزرگ',scan:'اسکن برای اتصال',copied:'کپی شد',used:'ترافیک مصرفی',dl:'دانلود',cfg:'افزودن کانفیگ',tut:'آموزش',err:'خطا در دریافت اطلاعات اشتراک.',retry:'تلاش دوباره',n2:'تنظیمات',stt:'تنظیمات صفحه',thm:'تم',md:'حالت نمایش',mdd:'تیره',mdl:'روشن',thd:'رنگ‌بندی صفحه را انتخاب کنید. همه تم‌ها با حالت تیره و روشن سازگارند.',tm:'سیاه و سفید',df:'پیش‌فرض',tv:'رویای کیهانی',tg:'سبز',ty:'زرد',tp:'بنفش',tx:'کریسمس',tyl:'شب یلدا',yc_d:'{n} روز تا شب یلدا',yc_1:'فردا شب، شب یلداست',yc_0:'شب یلدا مبارک!',yc_w:'زمستان‌تان گرم و روشن',n1:'داشبورد',ui:'اطلاعات کاربر',lg:'زبان',r:['۲۴ ساعت','۷ روز','۳۰ روز','۱۲ ماه','همه'],u:['بایت','کیلوبایت','مگ','گیگ','ترابایت']},
en:{nx_t:'Your service has expired',nx_d:'Your service period has ended. To buy a new service or renew your current one, message our support on Telegram.',nx_b:'Buy or renew service',nx_m:'Ended on',nl_t:'Your data is used up',nl_d:'You have used all the data in your plan. To buy more data or renew your service, message our support on Telegram.',nl_b:'Buy data & renew service',nl_m:'Used',nx_c:'Close',n3:'Support',sp_t:'Support',sp_d:'Have a question or a problem with your service? Message our Telegram support directly.',sp_open:'Support is open',sp_closed:'Support is closed',sp_mo:'We are within support hours — you can message us right now.',sp_mc:'We are outside support hours right now. Please message us after {o} (Iran time).',sp_co:'Closes in {d}',sp_cc:'Opens in {d}',sp_go:'Message on Telegram',sp_h:'Support hours',sp_ot:'9:00 AM',sp_ct:'midnight',sp_to:' – ',sp_tz:'Iran time',sp_n:'Current time in Iran',sp_c:'Tehran',sp_hr:'h',sp_mn:'min',sp_and:' ',hello:'Hello, ',welcome:'Welcome to your service user panel.',hk:'User panel',rm_t:'Your plan is running low',rm_d:'Renew before it runs out so your connection is not cut off.',rm_b:'Renew service',rm_x:'Dismiss reminder',fc_t:'Usage forecast',fc_ok:'At this rate your data lasts until your service ends, with about {m} left over.',fc_bad:'At this rate your data runs out in about {n}, {d} before your service ends.',fc_nolim:'At this rate your data runs out in about {n}.',fc_idle:'No usage in the last 7 days; your data is fine for now.',fc_avg:'Average daily use over the last 7 days: {r}',fc_less:'less than a day',er_gone:'This subscription link is not valid, or its service was removed. Check the link or message support.',er_down:'The server is not responding right now. Try again in a few minutes.',er_busy:'Too many requests. Try again in a minute.',er_sup:'Message support',fc_lu:'Used',fc_lp:'Projected by service end',of_m:'Could not reach the server; showing your last saved info ({t}).',lt_t:'Lite mode',lt_d:'Turns off animations, decorative particles and glass effects so the page runs smoothly on slower phones.',in_t:'Install on your phone',in_d:'Add this page to your home screen like an app: it opens with one tap and shows your latest service info, even offline.',in_b:'Install app',in_ios:'In Safari, tap Share and choose “Add to Home Screen”.',xc_d:'{n} days until Christmas',xc_1:'Christmas is tomorrow!',xc_m:'Merry Christmas!',xc_n:'Happy New Year!',bt1:'{b} Service information',bt2:'A Different Experience in Connectivity and Management.',svc:'Service status',vol:'Remaining data',time:'Time left',unl:'Unlimited',nlv:'No data limit',nlt:'No time limit',of:'of',days:'days',active:'Active',disabled:'Disabled',limited:'Data used up',expired:'Expired',on_hold:'On hold',ok:'Your service is active.',no:'Your service is not active.',chart:'Usage chart',total:'Total',avg:'Average',peak:'Peak',hour:'hourly',day:'daily',month:'monthly',os:'Choose your OS',conn:'Connection / config',scan:'Scan to connect',qrt:'Subscription QR code',big:'Enlarge',copied:'Copied',used:'Used traffic',dl:'Download',cfg:'Add config',tut:'Tutorial',err:'Could not load subscription info.',retry:'Retry',n1:'Dashboard',n2:'Settings',stt:'Page settings',thm:'Theme',md:'Appearance',mdd:'Dark',mdl:'Light',thd:'Pick a color scheme. Every theme works in dark and light mode.',tm:'Black & White',df:'default',tv:'Cosmic Dream',tg:'Green',ty:'Yellow',tp:'Purple',tx:'Christmas',tyl:'Yalda Night',yc_d:'{n} days until Yalda Night',yc_1:'Yalda Night is tomorrow',yc_0:'Happy Yalda Night!',yc_w:'Have a warm, bright winter',ui:'User information',lg:'Language',r:['24 hours','7 days','30 days','12 months','All'],u:['B','KB','MB','GB','TB']}};
// support: Telegram ID + hours (24h clock, Iran time); keep texts sp_ot/sp_ct in sync with from/to
const SUP=CFG.sup,BR=CFG.brand;
// support hours text follows the settings: 9 -> "۹ صبح" / "9:00 AM", 24 -> "۱۲ شب" / "midnight"
{const fa=h=>{h%=24;const n=x=>(+x).toLocaleString('fa-IR');return h==0?'۱۲ شب':h<12?n(h)+' صبح':h==12?'۱۲ ظهر':h<18?n(h-12)+' بعدازظهر':n(h-12)+' شب'},en=h=>{h%=24;return h==0?'midnight':h==12?'noon':(h%12)+':00 '+(h<12?'AM':'PM')};T.fa.sp_ot=fa(SUP.from);T.fa.sp_ct=fa(SUP.to);T.en.sp_ot=en(SUP.from);T.en.sp_ct=en(SUP.to)}
const LN={fa:'فارسی',en:'English'};
const P=location.pathname.split('#')[0].replace(/\/info\/?$/,'').replace(/\/$/,''),SUB=location.origin+P;
let EK='',L=ls('lang')||'fa',R='24H',PD='hour',D=null,OS=[],U=[];
const t=k=>{const v=T[L][k];return typeof v=='string'?v.replace(/\{b\}/g,BR):v||k},LC=()=>L=='fa'?'fa-IR':'en-US',nf=(n,m=1)=>(+n).toLocaleString(LC(),{maximumFractionDigits:m});
const fmt=b=>{b=+b||0;let i=0;while(b>=1024&&i<4){b/=1024;i++}return nf(b,i>2?2:i==2?0:1)+' '+T[L].u[i]};
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
// panel dates: Unix seconds or ms (number or numeric string), or a date string; ISO without a zone is UTC. Missing/invalid/unlimited -> 0
const exp=v=>{if(typeof v=='string'){v=v.trim();if(!/^[+-]?\d+(\.\d+)?$/.test(v)){const x=Date.parse(/^\d{4}-\d\d-\d\dT[\d:.]+$/.test(v)?v+'Z':v);return x>0?x:0}v=+v}
if(typeof v!='number'||!(v>0))return 0;v=v<1e12?v*1e3:v;return v<=864e13?v:0};
const toast=m=>{const x=$('#toast');x.textContent=m;x.classList.add('s');setTimeout(()=>x.classList.remove('s'),1500)};
function cp(x){const f=()=>{const a=document.createElement('textarea');a.value=x;document.body.appendChild(a);a.select();try{document.execCommand('copy')}catch(e){}a.remove()};navigator.clipboard?navigator.clipboard.writeText(x).catch(f):f();toast(t('copied'))}
function qrInto(el,x,s){el.innerHTML='';if(window.QRCode){try{new QRCode(el,{text:x,width:s,height:s,correctLevel:QRCode.CorrectLevel.L});return}catch(e){}}el.textContent=x}
function qr(x){$('#qm').hidden=false;qrInto($('#qrb'),x,260)}
const p2=n=>(+n).toLocaleString(LC(),{minimumIntegerDigits:2,useGrouping:false});
const dur=m=>{const h=Math.floor(m/60),n=m%60,a=[];if(h)a.push(nf(h,0)+' '+t('sp_hr'));if(n||!h)a.push(nf(n,0)+' '+t('sp_mn'));return a.join(t('sp_and'))};
let IF;function irn(){const n=new Date();try{const q=(IF=IF||new Intl.DateTimeFormat('en-US',{timeZone:SUP.tz,hour12:false,hour:'numeric',minute:'numeric'})).formatToParts(n),g=k=>+q.find(x=>x.type==k).value;return g('hour')%24*60+g('minute')}catch(e){const z=new Date(n.getTime()+126e5);return z.getUTCHours()*60+z.getUTCMinutes()}}
function sup(){const m=irn(),a=SUP.from*60,b=SUP.to*60,op=m>=a&&m<b,w=op?b-m:m<a?a-m:1440-m+a,set=(s,v)=>{const e=$(s);if(e.textContent!==v)e.textContent=v};
$('#spb').classList.toggle('off',!op);
set('#spl',t(op?'sp_open':'sp_closed'));
set('#spm',t(op?'sp_mo':'sp_mc').replace('{o}',t('sp_ot')));
set('#spr',t(op?'sp_co':'sp_cc').replace('{d}',dur(w)));
set('#sph',t('sp_ot')+t('sp_to')+t('sp_ct'));
set('#spn',p2(Math.floor(m/60))+':'+p2(m%60))}
function tr(){document.documentElement.lang=L;document.documentElement.dir=L=='fa'?'rtl':'ltr';
$$('[data-t]').forEach(e=>e.textContent=t(e.dataset.t));{const d=$('.tc[data-a="'+CFG.theme+'"] [data-t]');if(d)d.textContent+=' ('+t('df')+')'}$$('.pills button').forEach((b,i)=>b.textContent=T[L].r[i]);lgUI();sup();xc();yc();if(D)view();else if(EK)showErr(EK)}
function view(){const d=D,s=d.status||'active',ok=s=='active',lim=d.data_limit>0,ex=exp(d.expire),dl=ex?Math.ceil((ex-Date.now())/864e5):0;
document.title=d.username+' Sub Info';{const h=$('#hello'),n=document.createElement('span');h.textContent=t('hello');n.className='hero-nm';n.textContent=d.username;h.appendChild(n);$('#hini').textContent=([...String(d.username||'?')][0]||'?').toUpperCase()}
$('#c1').className='card '+(ok?'ok':'bad');$('#v1').textContent=t(s);$('#s1').textContent=t(ok?'ok':'no');
$('#v2').textContent=lim?fmt(Math.max(d.data_limit-(d.used_traffic||0),0)):t('unl');$('#s2').textContent=lim?t('of')+' '+fmt(d.data_limit):t('nlv');
$('#v3').textContent=ex?(dl>0?nf(dl,0)+' '+t('days'):t('expired')):t('unl');$('#s3').textContent=ex?new Date(ex).toLocaleDateString(LC()):t('nlt');
$('#c1').dataset.s=s;document.documentElement.dataset.svc=ok?'ok':'bad';
{const rm=lim?Math.max(d.data_limit-(d.used_traffic||0),0)/d.data_limit:1;$('#s2').dataset.tone=lim?(rm>.3?'ok':rm>.1?'warn':'bad'):'mute';$('#s3').dataset.tone=ex?(dl>7?'ok':dl>3?'warn':'bad'):'mute'}
$('#used').textContent=fmt(d.lifetime_used_traffic||d.used_traffic);$('#sl').textContent=SUB;
oses();draw();notice();rmView();fcView();offView()}
// ----- expiry / data-limit notice: text follows the page language (view() re-runs on every language switch); colors follow the theme CSS variables -----
let NX=0;
const nxClose=()=>{$('#nx').hidden=true};
function notice(){const d=D,s=d.status||'active',ex=exp(d.expire),u=d.used_traffic||0,m=$('#nx'),
k=s=='on_hold'?'':(s=='expired'||(ex>0&&ex<=Date.now()))?'exp':(s=='limited'||(d.data_limit>0&&u>=d.data_limit))?'vol':'';
if(!k){m.hidden=true;return}
const e=k=='exp';m.dataset.k=k;
$('#nxt').textContent=t(e?'nx_t':'nl_t');$('#nxd').textContent=t(e?'nx_d':'nl_d');$('#nxb').textContent=t(e?'nx_b':'nl_b');
$('#nxm').textContent=e?(ex>0?t('nx_m')+' '+new Date(ex).toLocaleDateString(LC()):''):t('nl_m')+' '+fmt(u)+' '+t('of')+' '+fmt(d.data_limit);
$('#nxid').textContent='@'+SUP.id;$('#nxa').href='https://t.me/'+SUP.id;
if(NX)return;NX=1;
const go=()=>{m.hidden=false;try{$('#nxa').focus({preventScroll:true})}catch(x){}};
document.documentElement.classList.contains('ld')?setTimeout(go,550):go()}
$('#nxk').onclick=nxClose;
$('#nx').addEventListener('click',e=>{if(e.target.id=='nx')nxClose()});
document.addEventListener('keydown',e=>{if($('#nx').hidden)return;if(e.key=='Escape'){nxClose();return}if(e.key=='Tab'){const f=[$('#nxa'),$('#nxk')],i=f.indexOf(document.activeElement);e.preventDefault();f[(i+(e.shiftKey?-1:1)+f.length)%f.length].focus()}});
// ----- running-low reminder: data <=30% or <=7 days left (the same points where the chips turn amber; <=10% / <=3 days is red).
// Closing it hides it in this browser until something gets worse or the plan changes (renewal, new data limit, data reset).
const rmT=(x,w,b)=>x<=b?'bad':x<=w?'warn':'';
function rmGet(d,now){const ex=exp(d.expire),lim=+d.data_limit>0?+d.data_limit:0,used=Math.max(+d.used_traffic||0,0);
if((d.status||'active')!='active'||ex&&ex<=now||lim&&used>=lim)return null;
const st=ex&&(exp(d.period_started_at)||(CFG.planDays>0?ex-CFG.planDays*864e5:0)||exp(d.created_at)),
v=lim?{t:rmT((lim-used)/lim,.3,.1),f:(lim-used)/lim,n:lim-used,of:lim}:null,
y=ex?{t:rmT((ex-now)/864e5,7,3),f:st&&st<now?(ex-now)/(ex-st):null,n:Math.ceil((ex-now)/864e5)}:null;
if(!(v&&v.t||y&&y.t))return null;
return{v:v&&v.t?v:null,d:y&&y.t?y:null,t:v&&v.t=='bad'||y&&y.t=='bad'?'bad':'warn',k:[ex,lim,Math.max((+d.lifetime_used_traffic||0)-used,0),v&&v.t,y&&y.t].join('|')}}
let RM='';
function rmView(){const e=$('#rm'),m=D&&!OFF&&rmGet(D,Date.now());RM=m?m.k:'';
if(!m||ls('rm:'+P)==m.k){e.hidden=true;return}
e.dataset.tone=m.t;
for(const[id,x,s]of[['#rmv',m.v,m.v&&fmt(m.v.n)+' '+t('of')+' '+fmt(m.v.of)],['#rmd',m.d,m.d&&nf(m.d.n,0)+' '+t('days')]]){const r=$(id);r.hidden=!x;if(!x)continue;
r.dataset.tone=x.t;r.querySelector('b').textContent=s;const b=r.querySelector('.rm-bar');b.hidden=x.f==null;b.firstChild.style.width=Math.min(Math.max(x.f,0),1)*100+'%'}
$('#rma').href='https://t.me/'+SUP.id;$('#rmx').setAttribute('aria-label',t('rm_x'));e.hidden=false}
$('#rmx').onclick=()=>{ls('rm:'+P,RM);rmView();$('#hello').focus({preventScroll:true})};
const su=u=>/^\s*(javascript|data|vbscript):/i.test(u)?'#':u;
const oi=n=>/ios|iphone|ipad|apple|mac/i.test(n)?'apple':/android/i.test(n)?'android':/win/i.test(n)?'windows':/linux/i.test(n)?'linux':'device';
function oses(){$('#ol').innerHTML=OS.map(o=>`<details><summary><span class="osi" data-os="${oi(o.engName||'')}"><svg viewBox="0 0 24 24" aria-hidden="true"><use href="#os-${oi(o.engName||'')}"/></svg></span>${esc(L=='fa'?o.name:o.engName)}</summary><div class="in">${(o.apps||[]).map(a=>`<div class="a1"><b>${esc(a.name)}</b><p class="mut">${esc((L=='fa'?a.faDescription:a.description)||'')}</p><div class="acts">${a.downloadLink&&!a.isAd?`<a class="btn dl" target="_blank" rel="noopener" href="${esc(su(a.downloadLink))}">${t('dl')}</a>`:''}${a.configLink?`<a class="btn cfg" href="${esc(su(a.configLink.replace('{url}',SUB)))}">${t('cfg')}</a>`:''}${a.videoLink?`<a class="btn tut" target="_blank" rel="noopener" href="${esc(su(a.videoLink))}">${t('tut')}</a>`:''}</div></div>`).join('')}</div></details>`).join('')}
const lbl=d=>d.toLocaleString(LC(),PD=='hour'?{hour:'2-digit',minute:'2-digit'}:PD=='day'?{month:'short',day:'numeric'}:{year:'2-digit',month:'short'});
let BK='';
function draw(an){const n=U.length,mx=Math.max(...U.map(x=>x.v),0),tot=U.reduce((a,x)=>a+x.v,0),m=mx||1,bk=PD+L+'|'+n+'|'+tot+'|'+mx,B=$('#bars');
if(bk!==BK||an){BK=bk;B.classList.toggle('g',!!an);B.innerHTML=U.map((x,i)=>`<i title="${lbl(x.d)} — ${fmt(x.v)}" style="height:${Math.max(x.v/m*100,1.5)}%;--i:${i}"></i>`).join('')}
const w=$('#bars').clientWidth||240,k=Math.max(2,Math.min(6,Math.floor(w/70))),st=Math.max(1,Math.ceil(n/k));
$('#xl').innerHTML=U.map((x,i)=>{if(i%st)return'';const p=(i+.5)/n;return`<span style="left:${p*100}%;transform:translateX(${p<.1?0:p>.9?-100:-50}%)">${lbl(x.d)}</span>`}).join('')
$('#yl').innerHTML=[1,.75,.5,.25,0].map(k=>`<span>${fmt(m*k)}</span>`).join('');
$('#t1').textContent=fmt(tot);$('#t2').textContent=fmt(n?tot/n:0);$('#t3').textContent=fmt(mx);
$('#l2').textContent=t('avg')+' '+t(PD);$('#l3').textContent=t('peak')+' '+t(PD)}
let UQ=0,UC;
async function usage(){const q=++UQ,n=new Date(),s=new Date(n);let pd='day';UC&&UC.abort();
if(R=='24H'){s.setTime(n-864e5);pd='hour'}else if(R=='7D'){s.setDate(n.getDate()-6);s.setHours(0,0,0,0)}else if(R=='30D'){s.setDate(n.getDate()-29);s.setHours(0,0,0,0)}else if(R=='12M'){s.setDate(1);s.setMonth(n.getMonth()-11);s.setHours(0,0,0,0);pd='month'}else{s.setTime(0);pd='month'}
let u=[],ok=true;
if(D.lifetime_used_traffic||D.used_traffic){for(let i=0;i<2;i++){try{const c=UC=new AbortController(),j=await jget(P+'/usage?'+new URLSearchParams({period:pd,start:s.toISOString(),end:n.toISOString()}),1e4,c),st=j.stats||{};u=(st[-1]||Object.values(st)[0]||[]).map(x=>({d:new Date(exp(x.period_start)),v:x.total_traffic||0})).filter(x=>x.d.getTime()>0);ok=true;break}catch(e){if(q!=UQ)return;ok=false;if(!i){await new Promise(f=>setTimeout(f,700));if(q!=UQ)return}}}}
if(q!=UQ)return;
U=u;PD=pd;const sc=$('#stats');
if(ok)sc.dataset.ok=1;else if(sc.dataset.ok)toast(t('err'));else sc.hidden=true;
draw(ok&&u.length)}
document.addEventListener('click',e=>{const b=e.target.closest('button');
if(e.target.id=='qm')$('#qm').hidden=true;if(!b)return;
if(b.dataset.r){R=b.dataset.r;$$('.pills button').forEach(x=>x.classList.toggle('on',x==b));usage()}
else if(b.dataset.a){const a=b.dataset.a;if(document.documentElement.dataset.accent!=a)reveal(()=>{ls('ac',a);ac()},b)}else if(b.id=='cs')cp(SUB);else if(b.id=='qs')qr(SUB)});
function lgUI(){$('#lgt').textContent=LN[L];$$('#lgm [data-l]').forEach(o=>o.setAttribute('aria-selected',o.dataset.l==L));$('#lgb').setAttribute('aria-label',t('lg'));const a=$('#av'),x=t('ui')+(D?': '+D.username:'');a.title=x;a.setAttribute('aria-label',x)}
const lgOpen=o=>{const m=$('#lgm'),b=$('#lgb');m.hidden=!o;b.classList.toggle('open',o);b.setAttribute('aria-expanded',o);if(o){const x=m.querySelector('[aria-selected=true]');if(x)x.focus()}};
$('#lgb').onclick=()=>lgOpen($('#lgm').hidden);
$('#lgm').onclick=e=>{const o=e.target.closest('[data-l]');if(!o)return;L=o.dataset.l;ls('lang',L);tr();lgOpen(false);$('#lgb').focus()};
document.addEventListener('click',e=>{if(!e.target.closest('#lg'))lgOpen(false)});
$('#lg').addEventListener('keydown',e=>{const m=$('#lgm'),it=[...m.querySelectorAll('[data-l]')],i=it.indexOf(document.activeElement);
if(e.key=='Escape'){lgOpen(false);$('#lgb').focus()}
else if(e.key=='ArrowDown'||e.key=='ArrowUp'){e.preventDefault();if(m.hidden)lgOpen(true);else it[(i+(e.key=='ArrowDown'?1:-1)+it.length)%it.length].focus()}
else if((e.key=='Enter'||e.key==' ')&&i>=0){e.preventDefault();it[i].click()}
else if(e.key=='Tab')lgOpen(false)});
let rz,lw=innerWidth;addEventListener('resize',()=>{if(innerWidth==lw)return;lw=innerWidth;clearTimeout(rz);rz=setTimeout(()=>D&&draw(),120)});
// ----- Christmas theme: hero countdown chip + canvas gold dust (runs only while the Christmas theme is active) -----
function xc(){const e=$('#xct');if(!e)return;const n=new Date(),m=n.getMonth(),d=n.getDate(),y=n.getFullYear();let k='xc_d',c=0;
if(m==11&&d>=25&&d<=26)k='xc_m';else if(m==11&&d>26||m==0&&d<=7)k='xc_n';else{c=Math.round((new Date(y,11,25)-new Date(y,m,d))/864e5);if(c==1)k='xc_1'}
e.textContent=t(k).replace('{n}',nf(c,0))}
// ----- Yalda: the night of 30 Azar (Persian calendar, about Dec 20-21); the chip counts down to it, then wishes a warm winter for a week -----
const yDay=y=>{try{const f=new Intl.DateTimeFormat('en-u-ca-persian',{month:'numeric',day:'numeric'});for(let d=18;d<=23;d++)if(f.format(new Date(y,11,d,12))=='9/30')return new Date(y,11,d)}catch(e){}return new Date(y,11,21)};
function yc(){const e=$('#yct');if(!e)return;const n=new Date(),td=new Date(n.getFullYear(),n.getMonth(),n.getDate());let y=yDay(td.getFullYear()),c=Math.round((y-td)/864e5),k;
if(c<-7){y=yDay(td.getFullYear()+1);c=Math.round((y-td)/864e5)}
k=c>1?'yc_d':c==1?'yc_1':c==0?'yc_0':'yc_w';e.textContent=t(k).replace('{n}',nf(c,0))}
const SNOW=(()=>{const cv=$('#snow'),cx=cv&&cv.getContext&&cv.getContext('2d',{alpha:true});if(!cx)return{sync(){}};
// one low-resolution canvas (1 canvas px per CSS px, never x2/x3: the flakes are soft, so nothing is lost) above the blurred header/nav,
// so it never forces their backdrop blur to recompute; ~45 sprites per frame, paused in background tabs, still for reduced motion
let F=[],raf=0,w=0,h=0,lt=0,ld=0,on=false,spr=null,col='';
// phones and low-power devices draw 30 frames a second (movement is time-based, so the speed stays the same)
const FPS=()=>document.documentElement.classList.contains('gl-lite')||matchMedia('(pointer:coarse)').matches?30:60;let fps=60;
const mk=top=>{const z=Math.random()**1.7;return{x:Math.random()*w,y:top?-8-Math.random()*40:Math.random()*h,r:.5+z*1.6,v:.12+z*.42,p:Math.random()*6.28,s:.4+Math.random()*.9,a:.4+z*.55}};
const sprite=c=>{const s=document.createElement('canvas');s.width=s.height=16;const g=s.getContext('2d'),r=g.createRadialGradient(8,8,0,8,8,8);r.addColorStop(0,c);r.addColorStop(.42,c);r.addColorStop(1,'rgba(255,255,255,0)');g.fillStyle=r;g.fillRect(0,0,16,16);return s};
const size=()=>{w=innerWidth;h=innerHeight;cv.width=w;cv.height=h;const lite=document.documentElement.classList.contains('gl-lite');
const n=Math.round(Math.min(lite?18:46,w*h/(lite?40000:20000)));while(F.length<n)F.push(mk());F.length=n};
const paint=()=>{cx.clearRect(0,0,w,h);for(const f of F){const s=f.r*2.6;cx.globalAlpha=f.a*(.55+.45*Math.sin(f.p*3));cx.drawImage(spr,f.x-s/2,f.y-s/2,s,s)}cx.globalAlpha=1};
const step=t=>{raf=requestAnimationFrame(step);if(t-ld<1000/fps-3)return;ld=t;const k=lt?Math.min(t-lt,50)/16.7:1;lt=t;
for(const f of F){f.p+=.02*k*f.s;f.y+=f.v*k;f.x+=(Math.sin(f.p)*.35*f.s+.06)*k;if(f.y>h+8)Object.assign(f,mk(1));if(f.x>w+8)f.x=-8;else if(f.x<-8)f.x=w+8}paint()};
const stop=()=>{cancelAnimationFrame(raf);raf=0;lt=0;ld=0};
const sync=()=>{const c=getComputedStyle(document.documentElement).getPropertyValue('--sn').trim()||'#fff';if(c!=col){col=c;spr=sprite(c)}
if(document.documentElement.dataset.accent!='xmas'||document.documentElement.classList.contains('calm')){if(on){stop();on=false;F=[];cx.clearRect(0,0,w,h)}return}
if(!on){on=true;fps=FPS();size()}if(rm()){stop();paint()}else if(document.hidden)stop();else if(!raf)raf=requestAnimationFrame(step)};
let rz;addEventListener('resize',()=>{if(!on)return;clearTimeout(rz);rz=setTimeout(()=>{size();if(!raf)paint()},150)});
document.addEventListener('visibilitychange',()=>on&&sync());
return{sync}})();
const AC=['mono','violet','green','yellow','purple','xmas','yalda'];
const metaTheme=()=>{const m=document.querySelector('meta[name=theme-color]');if(m)m.content=getComputedStyle(document.documentElement).getPropertyValue('--bg').trim()};
const ac=()=>{const a=AC.includes(ls('ac'))?ls('ac'):CFG.theme;document.documentElement.dataset.accent=a;$$('.tc').forEach(b=>b.setAttribute('aria-pressed',b.dataset.a==a));metaTheme();SNOW.sync()};
const nav=()=>{const h=location.hash,s=h=='#settings',p=h=='#support',o=s||p;$('#st').hidden=!s;$('#sp').hidden=!p;$('#ui').hidden=o||!D;$('#ld').hidden=o||!!D;$$('.side a,.bot a').forEach(a=>a.classList.toggle('on',a.hash==(o?h:'#home')));if(o)scrollTo(0,0);else if(D)draw();if(p)sup()};
const rm=()=>document.documentElement.classList.contains('calm')||matchMedia('(prefers-reduced-motion:reduce)').matches;let VQ=0;
const FX=()=>{const c=document.documentElement.classList;return !!document.startViewTransition&&!rm()&&matchMedia('(hover:hover) and (pointer:fine)').matches&&!c.contains('gl-lite')&&!c.contains('ld')};
const vt=(fn,cls)=>{const h=document.documentElement;if(!FX()){fn();return}const q=++VQ;h.classList.remove('vt-theme');h.classList.add(cls);const x=document.startViewTransition(fn);x.ready.catch(()=>{});x.finished.catch(()=>{}).then(()=>{if(q==VQ)h.classList.remove(cls)});return x};
const reveal=(fn,el)=>{const r=el.getBoundingClientRect(),x=r.left+r.width/2,y=r.top+r.height/2,R=Math.hypot(Math.max(x,innerWidth-x),Math.max(y,innerHeight-y)),v=vt(fn,'vt-theme'),c='circle('+'0px at '+x+'px '+y+'px)';
v&&v.ready.then(()=>document.documentElement.animate({clipPath:[c,'circle('+R+'px at '+x+'px '+y+'px)']},{duration:600,easing:'cubic-bezier(.2,.8,.2,1)',pseudoElement:'::view-transition-new(root)'})).catch(()=>{})};
addEventListener('hashchange',nav);
const th=()=>{const m=ls('th')||CFG.mode;document.documentElement.dataset.theme=m;$$('.sg').forEach(b=>b.setAttribute('aria-pressed',b.dataset.m==m));metaTheme();SNOW.sync()};
$$('.sg').forEach(b=>b.onclick=()=>{if((ls('th')||CFG.mode)==b.dataset.m)return;reveal(()=>{ls('th',b.dataset.m);th();const i=b.querySelector('.material-icons');if(i&&!rm())i.animate({transform:['rotate(-100deg) scale(.3)','none'],opacity:[0,1]},{duration:520,easing:'cubic-bezier(.3,1.5,.5,1)'})},b)});th();ac();tr();nav();$('#spa').href='https://t.me/'+SUP.id;setInterval(()=>{if(!document.hidden)sup()},1e4);document.addEventListener('visibilitychange',()=>{if(!document.hidden)sup()});
let QD=0;window.__qr=()=>{if(QD||!window.QRCode)return;QD=1;qrInto($('#qp'),SUB,184)};if(window.QRCode)__qr();addEventListener('load',()=>{if(!QD){QD=1;qrInto($('#qp'),SUB,184)}});
if(matchMedia('(hover:hover) and (pointer:fine)').matches){let f=0,a;document.addEventListener('pointermove',e=>{const c=e.target.closest&&e.target.closest('.card');if(!c)return;a=[c,e.clientX,e.clientY];f||(f=requestAnimationFrame(()=>{f=0;const r=a[0].getBoundingClientRect();a[0].style.setProperty('--mx',a[1]-r.left+'px');a[0].style.setProperty('--my',a[2]-r.top+'px')}))},{passive:true})}
(()=>{const K='os_v1',c=(()=>{try{return JSON.parse(ls(K)||'null')}catch(e){return null}})();
if(c&&c.j){OS=c.j;oses()}if(c&&Date.now()-c.t<432e5)return;
const ac=new AbortController(),tm=setTimeout(()=>ac.abort(),6e3);
fetch('https://raw.githubusercontent.com/MatinDehghanian/public-assets/refs/heads/main/json/os.json',{signal:ac.signal}).then(r=>{if(!r.ok)throw 0;return r.json()}).then(j=>{const a=j.operatingSystems||[];if(!a.length)return;OS=a;oses();ls(K,JSON.stringify({t:Date.now(),j:a}))}).catch(()=>{}).finally(()=>clearTimeout(tm))})();
// ----- usage forecast: average daily use (last 7 days) against the data and days that are left -----
let FC=null;
const dys=n=>n<1?t('fc_less'):nf(Math.floor(n),0)+' '+(L=='en'&&Math.floor(n)==1?'day':t('days'));
async function fcLoad(){if(!(D&&D.data_limit>0)||OFF)return;const n=new Date(),s=new Date(n);s.setDate(n.getDate()-6);s.setHours(0,0,0,0);
try{const j=await jget(P+'/usage?'+new URLSearchParams({period:'day',start:s.toISOString(),end:n.toISOString()}),1e4),st=j.stats||{},
a=(st[-1]||Object.values(st)[0]||[]).map(x=>({d:new Date(exp(x.period_start)),v:+x.total_traffic||0})).filter(x=>x.d.getTime()>0),f=a.find(x=>x.v>0);
FC={r:f?a.reduce((q,x)=>q+(x.d>=f.d?x.v:0),0)/Math.max((n-f.d)/864e5,1):0};fcView()}catch(e){}}
function fcView(){const e=$('#fc'),d=D;if(!e)return;let show=false;
if(FC&&d&&d.data_limit>0){const lim=d.data_limit,used=d.used_traffic||0,rem=Math.max(lim-used,0),ex=exp(d.expire),dl=ex?(ex-Date.now())/864e5:0,r=FC.r;
if(rem>0&&!(ex&&dl<=0)){show=true;let k='fc_idle',tone='ok',proj=used,msg;
if(r>0){const n=rem/r;if(ex){proj=used+r*dl;if(n>=dl)k='fc_ok';else{k='fc_bad';tone='warn'}}else{k='fc_nolim';tone=n<7?'warn':'ok'}
msg=t(k).replace('{n}',dys(n)).replace('{d}',dys(dl-n)).replace('{m}',fmt(Math.max(lim-proj,0)))}else msg=t(k);
$('#fcm').textContent=msg;$('#fck').textContent=r>0?t('fc_avg').replace('{r}',fmt(r)):'';e.dataset.tone=tone;
$('#fcl').hidden=!(r>0&&ex);$('#fcu').style.width=Math.min(used/lim*100,100)+'%';$('#fcp').style.width=Math.min(proj/lim*100,100)+'%'}}
e.hidden=!show;$('.bento').classList.toggle('fcv',show)}
// ----- offline: show the last saved info when the server cannot be reached -----
let OFF=0;
const ago=ts=>{const s=(ts-Date.now())/1e3,f=new Intl.RelativeTimeFormat(LC(),{numeric:'auto'});return Math.abs(s)<3600?f.format(Math.round(s/60),'minute'):Math.abs(s)<86400?f.format(Math.round(s/3600),'hour'):f.format(Math.round(s/86400),'day')};
const offView=()=>{const b=$('#offl');if(!b)return;b.hidden=!OFF;if(OFF)$('#offt').textContent=t('of_m').replace('{t}',ago(OFF))};
// ----- install as an app (PWA) -----
let DP=null;
const SA=()=>matchMedia('(display-mode: standalone)').matches||navigator.standalone===true,IOS=/iphone|ipad|ipod/i.test(navigator.userAgent)||(navigator.platform=='MacIntel'&&navigator.maxTouchPoints>1);
const insUI=()=>{const s=$('#ins');if(!s)return;s.hidden=SA()||!(DP||IOS);$('#inb').hidden=!DP;$('#ini').hidden=!!DP||!IOS};
addEventListener('beforeinstallprompt',e=>{e.preventDefault();DP=e;insUI()});
addEventListener('appinstalled',()=>{DP=null;insUI()});
$('#inb').onclick=()=>{if(!DP)return;DP.prompt();Promise.resolve(DP.userChoice).finally(()=>{DP=null;insUI()})};insUI();
if('serviceWorker' in navigator&&(location.protocol=='https:'||/^(localhost|127\.0\.0\.1)$/.test(location.hostname)))addEventListener('load',()=>navigator.serviceWorker.register(P+'?xpn=sw',{scope:P||'/'}).catch(()=>{}));
// ----- lite mode: no animations, snow, glass blur or view transitions (devices detected as weak keep their light glass) -----
const lite=()=>{const h=document.documentElement,on=ls('lite')=='1';h.classList.toggle('calm',on);h.classList.toggle('gl-lite',on||h.dataset.weak=='1');$('#ltb').setAttribute('aria-checked',on);SNOW.sync()};
$('#ltb').onclick=()=>{ls('lite',ls('lite')=='1'?'0':'1');lite()};lite();
// gone = the panel says this link does not exist (4xx): a dead link never shows saved info and points to support;
// down / busy = server unreachable, 5xx or 429: worth a retry
const showErr=k=>{EK=k;const l=$('#ld');l.className='errb';l.dataset.k=k;l.textContent='';
const m=document.createElement('span'),a=document.createElement(k=='gone'?'a':'button');m.textContent=t('er_'+k);a.className='btn';
if(k=='gone'){a.href='https://t.me/'+SUP.id;a.target='_blank';a.rel='noopener noreferrer';a.textContent=t('er_sup')}
else{a.type='button';a.textContent=t('retry');a.onclick=()=>{EK='';l.className='mut ldr';l.textContent='';const g=$('.logo img').cloneNode();g.alt='...';l.append(g);boot()}}
l.append(m,a)};
async function boot(){let es=0;for(let i=0;i<2&&!D;i++){try{const j=await jget(P+'/info',1e4);if(!j||typeof j!='object')throw 0;D=j}catch(e){es=typeof e=='number'?e:0;if(es>=400&&es<500&&es!=408&&es!=429)break;if(!i)await new Promise(f=>setTimeout(f,600))}}
const gone=!D&&es>=400&&es<500&&es!=408&&es!=429;
// keep the last good answer so the page still shows something when the server cannot be reached
const IK='inf:'+P;if(D){OFF=0;ls(IK,JSON.stringify({t:Date.now(),d:D}))}else if(gone){try{localStorage.removeItem(IK)}catch(e){}}else try{const c=JSON.parse(ls(IK)||'null');if(c&&c.d&&typeof c.d=='object'){D=c.d;OFF=+c.t||Date.now()}}catch(e){}
if(!D){showErr(gone?'gone':es==429?'busy':'down');bootEnd();return}
try{nav();tr()}finally{bootEnd()}usage();fcLoad()}
boot();
document.addEventListener('keydown',e=>{if(e.key=='Escape')$('#qm').hidden=true});
</script>
</body>
</html>
<?php
        return;
    }

    // ------------------------------------------------------------------
    // Everything else (VPN clients, /info, /usage ...) is proxied to the panel
    // ------------------------------------------------------------------
    $requestUrl = rtrim((string) $CONFIG['base_url'], '/') . ($_SERVER['REQUEST_URI'] ?? '');

    function upstreamFail($code, $msg)
    {
        http_response_code($code);
        header('Content-Type: text/plain; charset=UTF-8');
        echo $msg;
        exit();
    }

    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL => $requestUrl,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HEADER => true,
        CURLOPT_CONNECTTIMEOUT => 5,            // fail fast when the panel is unreachable
        CURLOPT_TIMEOUT => 15,
        CURLOPT_USERAGENT => $_SERVER['HTTP_USER_AGENT'],
        CURLOPT_CUSTOMREQUEST => 'GET',
        CURLOPT_ENCODING => '',                 // accept gzip from the panel
        CURLOPT_IPRESOLVE => CURL_IPRESOLVE_V4, // avoid stalls on broken IPv6 routes
    ]);

    $response = curl_exec($ch);
    if ($response === false) {
        upstreamFail(502, 'Upstream error');
    }

    $status       = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $headerSize   = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    $headerText   = substr($response, 0, $headerSize);
    $responseBody = substr($response, $headerSize);

    // Forward the necessary headers from the cURL response
    $isValidHeader = false;
    foreach (explode("\r\n", $headerText) as $i => $line) {
        if ($i === 0) continue;
        if (strpos($line, ': ') !== false) {
            list($key, $value) = explode(': ', $line, 2);
            if (in_array(strtolower($key), ['content-disposition', 'content-type', 'subscription-userinfo', 'profile-update-interval'])) {
                header("$key: $value");
                $isValidHeader = true;
            }
        }
    }

    if (!$isValidHeader) {
        upstreamFail(502, 'Error! No valid headers found.');
    }

    // Pass the panel's status through (404 for a bad token, etc.) so the page can detect errors
    if ($status >= 100 && $status < 600) {
        http_response_code($status);
    }

    echo $responseBody;
