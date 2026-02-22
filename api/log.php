<?php
// Enable error logging
error_reporting(E_ALL);
ini_set('display_errors', 0);
ini_set('log_errors', 1);

// CORS headers
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, GET, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

// Handle preflight requests
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit();
}

// Create logs directory
$logDir = __DIR__ . '/../logs';
if (!file_exists($logDir)) {
    mkdir($logDir, 0777, true);
}

// Advanced IP detection function
function getRealIP() {
    $ipSources = [
        'HTTP_CLIENT_IP',
        'HTTP_X_FORWARDED_FOR',
        'HTTP_X_FORWARDED',
        'HTTP_X_CLUSTER_CLIENT_IP',
        'HTTP_FORWARDED_FOR',
        'HTTP_FORWARDED',
        'HTTP_CF_CONNECTING_IP', // Cloudflare
        'HTTP_X_REAL_IP', // Nginx proxy
        'REMOTE_ADDR'
    ];
    
    foreach ($ipSources as $key) {
        if (isset($_SERVER[$key])) {
            $ipList = explode(',', $_SERVER[$key]);
            foreach ($ipList as $ip) {
                $ip = trim($ip);
                // Validate IP (both IPv4 and IPv6)
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                    return $ip;
                }
            }
        }
    }
    
    return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
}

// Advanced VPN/Proxy detection
function detectVPNProxy($ip) {
    $indicators = [
        'is_vpn' => false,
        'is_proxy' => false,
        'is_tor' => false,
        'is_datacenter' => false,
        'confidence' => 0,
        'reasons' => []
    ];
    
    // Check if IP is from known datacenter ranges (common for VPNs)
    $datacenterRanges = [
        'AWS' => ['13.', '52.', '54.', '18.', '3.'],
        'Google Cloud' => ['34.', '35.', '8.', '108.'],
        'Azure' => ['13.', '20.', '40.', '52.'],
        'DigitalOcean' => ['138.', '159.', '165.'],
        'Linode' => ['45.', '50.', '66.', '97.']
    ];
    
    foreach ($datacenterRanges as $provider => $ranges) {
        foreach ($ranges as $range) {
            if (strpos($ip, $range) === 0) {
                $indicators['is_datacenter'] = true;
                $indicators['reasons'][] = "IP in {$provider} range";
                $indicators['confidence'] += 25;
                break;
            }
        }
    }
    
    // Check headers that might indicate proxy
    $proxyHeaders = [
        'HTTP_VIA',
        'HTTP_X_FORWARDED_FOR',
        'HTTP_X_FORWARDED',
        'HTTP_X_FORWARDED_HOST',
        'HTTP_X_FORWARDED_SERVER',
        'HTTP_X_CONNECTION_TYPE',
        'HTTP_X_REQUESTED_WITH',
        'HTTP_X_ATT_DEVICEID',
        'HTTP_X_WAP_PROFILE'
    ];
    
    foreach ($proxyHeaders as $header) {
        if (isset($_SERVER[$header]) && !empty($_SERVER[$header])) {
            $indicators['is_proxy'] = true;
            $indicators['reasons'][] = "Proxy header detected: {$header}";
            $indicators['confidence'] += 15;
        }
    }
    
    // Check for TOR exit nodes (simplified - in production use Tor exit list API)
    if (strpos($ip, '185.220.') === 0 || strpos($ip, '176.10.') === 0) {
        $indicators['is_tor'] = true;
        $indicators['reasons'][] = "IP matches TOR exit node pattern";
        $indicators['confidence'] += 90;
    }
    
    // Check for common VPN ports (browser behavior)
    if (isset($_SERVER['REMOTE_PORT'])) {
        $commonVPNPorts = [1194, 1723, 1701, 500, 4500];
        if (in_array($_SERVER['REMOTE_PORT'], $commonVPNPorts)) {
            $indicators['is_vpn'] = true;
            $indicators['reasons'][] = "Connection from common VPN port";
            $indicators['confidence'] += 30;
        }
    }
    
    // Check for mismatched timezone/language (common in VPNs)
    if (isset($_SERVER['HTTP_ACCEPT_LANGUAGE'])) {
        $browserLang = substr($_SERVER['HTTP_ACCEPT_LANGUAGE'], 0, 2);
        // This would need geolocation to check against IP location
        // We'll add this in the geolocation section
    }
    
    return $indicators;
}

// Enhanced geolocation with VPN detection
function getGeoLocation($ip) {
    // Skip geolocation for private IPs
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
        return [
            'status' => 'private',
            'message' => 'Private or reserved IP',
            'vpn_info' => detectVPNProxy($ip)
        ];
    }
    
    // Try multiple geolocation APIs for redundancy
    $geoData = null;
    
    // API 1: ip-api.com (free, no key needed)
    $url1 = "http://ip-api.com/json/{$ip}?fields=status,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,proxy,hosting,query";
    
    $ch = curl_init();
    curl_setopt($ch, CURLOPT_URL, $url1);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, 1);
    curl_setopt($ch, CURLOPT_TIMEOUT, 3);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
    
    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    
    if ($httpCode === 200 && $response) {
        $geoData = json_decode($response, true);
        if (isset($geoData['proxy']) || isset($geoData['hosting'])) {
            $geoData['vpn_detected'] = ($geoData['proxy'] || $geoData['hosting']);
        }
    }
    
    // API 2: ipapi.co (backup)
    if (!$geoData || ($geoData['status'] ?? '') !== 'success') {
        $url2 = "https://ipapi.co/{$ip}/json/";
        
        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, $url2);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, 1);
        curl_setopt($ch, CURLOPT_TIMEOUT, 3);
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
        
        $response = curl_exec($ch);
        curl_close($ch);
        
        if ($response) {
            $backupData = json_decode($response, true);
            if (!isset($backupData['error'])) {
                $geoData = $backupData;
            }
        }
    }
    
    // Add VPN detection
    $vpnInfo = detectVPNProxy($ip);
    
    return [
        'geo' => $geoData ?? ['status' => 'fail'],
        'vpn_analysis' => $vpnInfo
    ];
}

// Save to multiple formats for redundancy
function saveLog($data) {
    $date = date('Y-m-d');
    $timestamp = date('Y-m-d H:i:s');
    
    // Format for JSON log
    $jsonFile = __DIR__ . "/../logs/visitors_{$date}.json";
    $csvFile = __DIR__ . "/../logs/visitors_{$date}.csv";
    
    // Read existing JSON
    $jsonLog = [];
    if (file_exists($jsonFile)) {
        $jsonLog = json_decode(file_get_contents($jsonFile), true) ?? [];
    }
    
    // Add new entry
    $jsonLog[] = $data;
    
    // Save JSON (pretty print for readability)
    file_put_contents($jsonFile, json_encode($jsonLog, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
    
    // Save to CSV
    $isNewFile = !file_exists($csvFile);
    $fp = fopen($csvFile, 'a');
    
    if ($isNewFile) {
        fputcsv($fp, [
            'Timestamp', 'IP', 'Country', 'City', 'ISP', 'VPN/Proxy', 'Confidence',
            'User Agent', 'Referrer', 'Browser Data'
        ]);
    }
    
    fputcsv($fp, [
        $timestamp,
        $data['ip'] ?? 'Unknown',
        $data['geo']['geo']['country'] ?? $data['geo']['country_name'] ?? 'Unknown',
        $data['geo']['geo']['city'] ?? $data['geo']['city'] ?? 'Unknown',
        $data['geo']['geo']['isp'] ?? $data['geo']['org'] ?? 'Unknown',
        ($data['geo']['vpn_analysis']['is_vpn'] ?? false) ? 'Yes' : 'No',
        ($data['geo']['vpn_analysis']['confidence'] ?? 0) . '%',
        $data['user_agent'] ?? 'Unknown',
        $data['referrer'] ?? 'Unknown',
        json_encode($data['browser_data'] ?? [])
    ]);
    
    fclose($fp);
    
    // Also save to a master log for quick overview
    $masterLog = __DIR__ . "/../logs/all_visitors.csv";
    $masterExists = file_exists($masterLog);
    $fp = fopen($masterLog, 'a');
    
    if (!$masterExists) {
        fputcsv($fp, ['Date', 'IP', 'Location', 'VPN', 'Confidence', 'ISP']);
    }
    
    fputcsv($fp, [
        $timestamp,
        $data['ip'] ?? 'Unknown',
        ($data['geo']['geo']['city'] ?? '') . ', ' . ($data['geo']['geo']['country'] ?? ''),
        ($data['geo']['vpn_analysis']['is_vpn'] ?? false) ? 'YES' : 'NO',
        ($data['geo']['vpn_analysis']['confidence'] ?? 0) . '%',
        $data['geo']['geo']['isp'] ?? 'Unknown'
    ]);
    
    fclose($fp);
}

// Handle different request types
$method = $_SERVER['REQUEST_METHOD'];
$input = [];

// Get JSON input
if ($method === 'POST') {
    $jsonInput = file_get_contents('php://input');
    if (!empty($jsonInput)) {
        $input = json_decode($jsonInput, true) ?? [];
    }
}

// Get query parameters (for image/beacon requests)
if ($method === 'GET') {
    if (isset($_GET['beacon'])) {
        $input = json_decode(base64_decode($_GET['beacon']), true) ?? [];
    }
    if (isset($_GET['iframe'])) {
        $input['type'] = 'iframe';
    }
}

// Get real IP
$realIP = getRealIP();

// Get geolocation
$geoData = getGeoLocation($realIP);

// Prepare log data
$logData = [
    'timestamp' => date('Y-m-d H:i:s'),
    'ip' => $realIP,
    'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown',
    'referrer' => $_SERVER['HTTP_REFERER'] ?? 'Direct',
    'method' => $method,
    'geo' => $geoData,
    'headers' => [
        'accept' => $_SERVER['HTTP_ACCEPT'] ?? null,
        'accept_language' => $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? null,
        'accept_encoding' => $_SERVER['HTTP_ACCEPT_ENCODING'] ?? null,
        'connection' => $_SERVER['HTTP_CONNECTION'] ?? null,
        'cache_control' => $_SERVER['HTTP_CACHE_CONTROL'] ?? null
    ],
    'server' => [
        'remote_port' => $_SERVER['REMOTE_PORT'] ?? null,
        'request_time' => $_SERVER['REQUEST_TIME'] ?? null,
        'https' => isset($_SERVER['HTTPS']) ? 'on' : 'off'
    ],
    'browser_data' => $input
];

// Save the log
saveLog($logData);

// Return response based on request type
if ($method === 'POST') {
    header('Content-Type: application/json');
    echo json_encode(['status' => 'logged', 'ip' => $realIP]);
} else {
    // For GET requests, return a 1x1 transparent pixel (for image logging)
    header('Content-Type: image/gif');
    echo base64_decode('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7');
}

// Also log to error log for debugging
error_log("IP Logged: {$realIP} - VPN: " . ($geoData['vpn_analysis']['is_vpn'] ? 'Yes' : 'No'));
?>
